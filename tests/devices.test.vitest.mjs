/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/devices.test.vitest.mjs
 *	@Date: 2026-11-28T04:02:58-08:00 (1795867378)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { createTailscale } from "@cldmv/lib-tailscale";
import { mockFetch, TAILNET, DEVICE_ID, CLIENT_ID, CLIENT_SECRET, WRITE_CLIENT_ID, WRITE_CLIENT_SECRET } from "./helpers/routes.mjs";

const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["devices:core", "devices:routes"] };
const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["devices:core:read", "devices:routes:read"] };

describe("devices leaves", () => {
	test("devices.list answers the documented envelope's devices array", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const devices = await ts.devices.list();
		expect(devices.map((device) => device.id)).toEqual(["7000000000000001", "7000000000000002", "7000000000000003"]);
		// The shared-in node: isExternal is Tailscale's marker.
		const shared = devices.find((device) => device.isExternal);
		expect(shared.hostname).toBe("laptop-shared");
		// The default field set is what the mock served — no fields query.
		const listCall = fetch.calls.find((call) => call.pathname === `/api/v2/tailnet/${TAILNET}/devices`);
		expect(listCall.url).not.toContain("fields=");
		await ts.slothlet.shutdown();
	});

	test("devices.list({ fields: 'all' }) asks for the route/connectivity fields", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.devices.list({ fields: "all" });
		const listCall = fetch.calls.find((call) => call.pathname === `/api/v2/tailnet/${TAILNET}/devices`);
		expect(listCall.url).toContain("fields=all");
		await ts.slothlet.shutdown();
	});

	test("devices.get fetches one device; the shared-in node answers too", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const device = await ts.devices.get(DEVICE_ID);
		expect(device).toMatchObject({ id: DEVICE_ID, hostname: "gw-01" });
		await ts.slothlet.shutdown();
	});

	test("routes read and approve", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const before = await ts.devices.routes.get(DEVICE_ID);
		expect(before).toEqual({ advertised: ["192.0.2.0/24", "198.51.100.0/24"], enabled: [] });

		const after = await ts.devices.routes.approve(DEVICE_ID, ["192.0.2.0/24"]);
		expect(after).toEqual({ advertised: ["192.0.2.0/24", "198.51.100.0/24"], enabled: ["192.0.2.0/24"] });
		const approveCall = fetch.calls.find((call) => call.method === "POST" && call.pathname === `/api/v2/device/${DEVICE_ID}/routes`);
		expect(JSON.parse(approveCall.body)).toEqual({ routes: ["192.0.2.0/24"] });
		await ts.slothlet.shutdown();
	});

	test("routes.approve validates its input", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		await expect(ts.devices.routes.approve(DEVICE_ID, "192.0.2.0/24")).rejects.toMatchObject({ code: "ROUTES_INVALID" });
		await expect(ts.devices.routes.approve(DEVICE_ID, [42])).rejects.toMatchObject({ code: "ROUTES_INVALID" });
		expect(fetch.calls.filter((call) => call.method === "POST")).toHaveLength(0);
		await ts.slothlet.shutdown();
	});

	test("authorize, rename, tags and key state writes carry the documented bodies", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		await ts.devices.authorize(DEVICE_ID);
		await ts.devices.authorize(DEVICE_ID, false);
		await ts.devices.rename(DEVICE_ID, "gw-01-renamed.example.ts.net");
		await ts.devices.tags.set(DEVICE_ID, ["tag:gateway", "tag:server"]);
		await ts.devices.key.set(DEVICE_ID, { keyExpiryDisabled: true });

		const posts = fetch.calls.filter((call) => call.method === "POST" && call.pathname.startsWith(`/api/v2/device/${DEVICE_ID}/`));
		const bodyOf = (segment) => JSON.parse(posts.find((call) => call.pathname.endsWith(`/${segment}`)).body);
		expect(bodyOf("authorized")).toEqual({ authorized: true });
		expect(posts.filter((call) => call.pathname.endsWith("/authorized"))).toHaveLength(2);
		expect(bodyOf("name")).toEqual({ name: "gw-01-renamed.example.ts.net" });
		expect(bodyOf("tags")).toEqual({ tags: ["tag:gateway", "tag:server"] });
		expect(bodyOf("key")).toEqual({ keyExpiryDisabled: true });
		await ts.slothlet.shutdown();
	});

	test("bad input is rejected before the wire", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		await expect(ts.devices.rename(DEVICE_ID, "  ")).rejects.toMatchObject({ code: "DEVICE_NAME_INVALID" });
		await expect(ts.devices.tags.set(DEVICE_ID, "tag:gateway")).rejects.toMatchObject({ code: "TAGS_INVALID" });
		await expect(ts.devices.key.set(DEVICE_ID, { keyExpiryDisabled: "yes" })).rejects.toMatchObject({ code: "KEY_INVALID" });
		await expect(ts.devices.routes.get("a/b")).rejects.toMatchObject({ code: "DEVICE_ID_INVALID" });
		expect(fetch.calls.filter((call) => call.method === "POST")).toHaveLength(0);
		await ts.slothlet.shutdown();
	});
});
