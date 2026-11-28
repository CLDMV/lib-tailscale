/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/compose.test.vitest.mjs
 *	@Date: 2026-11-28T04:00:33-08:00 (1795867233)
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
import { isTailscaleError } from "../src/lib/errors.mjs";
import { mockFetch, TAILNET, CLIENT_ID, CLIENT_SECRET } from "./helpers/routes.mjs";

describe("createTailscale composition", () => {
	test("composes the library's own slothlet instance and returns it as the api", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });

		// The returned object IS the api: every leaf is reachable and callable.
		expect(typeof ts.capabilities).toBe("function");
		expect(typeof ts.devices.list).toBe("function");
		expect(typeof ts.devices.routes.get).toBe("function");
		expect(typeof ts.devices.routes.approve).toBe("function");
		expect(typeof ts.dns.get).toBe("function");
		expect(typeof ts.dns.split.routes.set).toBe("function");
		expect(typeof ts.dns.split.routes.replace).toBe("function");
		expect(typeof ts.local.ip.forwarding).toBe("function");
		expect(typeof ts.local.dns.query).toBe("function");
		expect(typeof ts.local.prefs.check).toBe("function");
		expect(typeof ts.policy.get).toBe("function");
		expect(typeof ts.policy.set).toBe("function");
		expect(typeof ts.local.status).toBe("function");
		expect(typeof ts.local.prefs.patch).toBe("function");

		// The slothlet management surface rides along.
		expect(typeof ts.slothlet.context.get).toBe("function");
		await ts.slothlet.shutdown();
	});

	test("leaves work end-to-end through the composed api", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });

		const devices = await ts.devices.list();
		expect(devices).toHaveLength(3);
		expect(devices[0]).toMatchObject({ id: "7000000000000001", hostname: "gw-01", addresses: ["100.64.0.1"] });
		// The shared-in node is the external one.
		const shared = devices.find((device) => device.isExternal);
		expect(shared).toMatchObject({ id: "7000000000000003", user: "friend@example.com" });

		const dns = await ts.dns.get();
		expect(dns).toEqual({
			nameservers: ["192.0.2.53", "198.51.100.53"],
			searchPaths: ["homelab.example.com"],
			magicDns: true,
			override: true,
			splitRoutes: { "homelab.example.com": ["100.64.0.53"], "iot.example.com": ["192.0.2.53"] }
		});

		await ts.slothlet.shutdown();
	});

	test("the capability report describes the factory's own configuration", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: {
				clientId: CLIENT_ID,
				clientSecret: CLIENT_SECRET,
				scopes: ["devices:core:read", "dns:read", "policy_file:read", "devices:routes:read"]
			},
			writeOauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns", "policy_file", "devices:routes"] }
		});
		const caps = await ts.capabilities();
		expect(caps).toMatchObject({
			tailnet: TAILNET,
			writes: "separate",
			rest: {
				devices: { read: "yes", write: "no" },
				routes: { read: "yes", write: "yes" },
				dns: { read: "yes", write: "yes" },
				policy: { read: "yes", write: "yes" }
			},
			localApi: { configured: false, socket: null }
		});
		await ts.slothlet.shutdown();
	});

	test("composing twice gives two isolated instances (no shared tokens or state)", async () => {
		const fetchA = mockFetch();
		const fetchB = mockFetch();
		const tsA = await createTailscale({ fetch: fetchA, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		const tsB = await createTailscale({ fetch: fetchB, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });

		await tsA.devices.list();
		await tsB.devices.list();

		// Each instance exchanged its own token on its own fetch — nothing shared.
		expect(fetchA.calls.filter((call) => call.pathname === "/api/v2/oauth/token")).toHaveLength(1);
		expect(fetchB.calls.filter((call) => call.pathname === "/api/v2/oauth/token")).toHaveLength(1);

		await tsA.slothlet.shutdown();
		await tsB.slothlet.shutdown();
	});

	test("no credentials compose; a leaf needing one answers with a typed ScopeError and sends nothing", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET });
		const caps = await ts.capabilities();
		expect(caps.writes).toBe("none");
		// No client at all: nothing can serve any family.
		expect(caps.rest.devices.read).toBe("no");
		expect(caps.rest.dns.write).toBe("no");

		await expect(ts.devices.list()).rejects.toMatchObject({ code: "SCOPE_CLIENT_MISSING" });
		// Nothing was sent: with no client there is nothing to send.
		expect(fetch.calls).toHaveLength(0);
		await ts.slothlet.shutdown();
	});

	test("factory validation: a missing fetch is a ConfigError", async () => {
		await expect(createTailscale({ tailnet: TAILNET })).rejects.toMatchObject({ code: "CONFIG_FETCH_REQUIRED" });
		await expect(createTailscale({ fetch: () => {}, oauth: { clientId: "x" } })).rejects.toMatchObject({
			code: "CONFIG_CLIENT_SECRET_REQUIRED"
		});
		await expect(createTailscale({ fetch: () => {}, oauth: { clientId: "x", clientSecret: "y" }, localApi: {} })).rejects.toMatchObject({
			code: "CONFIG_LOCALAPI_FETCH_REQUIRED"
		});
		await expect(createTailscale({ fetch: () => {}, tailnet: "" })).rejects.toMatchObject({ code: "CONFIG_TAILNET_INVALID" });
	});

	test("errors from the library are typed (isTailscaleError)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET });
		let thrown = null;
		try {
			await ts.devices.list();
		} catch (error) {
			thrown = error;
		}
		expect(isTailscaleError(thrown)).toBe(true);
		expect(thrown.code).toBe("SCOPE_CLIENT_MISSING");
		await ts.slothlet.shutdown();
	});
});
