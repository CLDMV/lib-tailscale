/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/scopes.test.vitest.mjs
 *	@Date: 2026-11-28T04:02:49-08:00 (1795867369)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:40-08:00 (1795867540)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { createTailscale } from "@cldmv/lib-tailscale";
import { scopeSatisfies } from "../src/lib/scopes.mjs";
import {
	mockFetch,
	createMockFetch,
	oauthTokenRoute,
	TAILNET,
	CLIENT_ID,
	CLIENT_SECRET,
	WRITE_CLIENT_ID,
	WRITE_CLIENT_SECRET,
	tokenRequestOf
} from "./helpers/routes.mjs";

describe("read/write scope separation", () => {
	test("a read-only client cannot drive a write leaf — refused before any request", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: {
				clientId: CLIENT_ID,
				clientSecret: CLIENT_SECRET,
				scopes: ["devices:core:read", "dns:read", "policy_file:read", "devices:routes:read"]
			}
		});
		for (const attempt of [
			() => ts.devices.routes.approve("7000000000000001", ["10.0.0.0/23"]),
			() => ts.dns.splitRoutes.set({ "homelab.example.com": ["100.64.178.1"] }),
			() => ts.policy.set({ acls: [] }),
			() => ts.devices.rename("7000000000000001", "renamed.example.ts.net"),
			() => ts.keys.create({})
		]) {
			await expect(attempt()).rejects.toMatchObject({ code: "SCOPE_WRITE_NOT_GRANTED" });
		}
		// Only the token exchange went out; no write reached the wire.
		const nonToken = fetch.calls.filter((call) => call.pathname !== "/api/v2/oauth/token");
		expect(nonToken).toHaveLength(0);
		await ts.slothlet.shutdown();
	});

	test("a write-scoped client serves its read too (write includes Read access)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns"] }
		});
		// dns (write scope) includes dns:read — the read leaf works.
		const dns = await ts.dns.get();
		expect(dns.nameservers).toHaveLength(2);
		// ...but a different family's read is refused.
		await expect(ts.devices.list()).rejects.toMatchObject({ code: "SCOPE_READ_NOT_GRANTED" });
		await ts.slothlet.shutdown();
	});

	test("the separate write client serves the writes; the read client serves the reads", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["devices:core:read"] },
			writeOauth: { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["devices:core"] }
		});
		const devices = await ts.devices.list();
		expect(devices).toHaveLength(3);
		await ts.devices.authorize("7000000000000001");

		// Two exchanges: one per client (different credentials, so different tokens).
		expect(fetch.calls.filter((call) => call.pathname === "/api/v2/oauth/token")).toHaveLength(2);
		const readToken = fetch.calls.find((call) => call.pathname === "/api/v2/tailnet/example.ts.net/devices").headers.Authorization;
		const writeCall = fetch.calls.find((call) => call.pathname === "/api/v2/device/7000000000000001/authorized");
		const writeToken = writeCall.headers.Authorization;
		expect(readToken).toMatch(/^Bearer tskey-01-/);
		expect(writeToken).toMatch(/^Bearer tskey-02-/);
		expect(readToken).not.toBe(writeToken);

		// The write exchange used the write client's credentials.
		const writeExchange = tokenRequestOf(fetch, 1);
		const basic = Buffer.from(`${WRITE_CLIENT_ID}:${WRITE_CLIENT_SECRET}`, "utf8").toString("base64");
		expect(writeExchange.call.headers.Authorization).toBe(`Basic ${basic}`);
		expect(writeExchange.params.get("scope")).toBe("devices:core");

		await ts.slothlet.shutdown();
	});

	test("a client with no declared scopes is not enforced locally — the server decides", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		// No scopes declared: the read goes through (the server's answer is the mock's).
		const devices = await ts.devices.list();
		expect(devices).toHaveLength(3);
		const write = await ts.dns.splitRoutes.set({ "homelab.example.com": ["100.64.178.1"] });
		expect(write).toMatchObject({ "homelab.example.com": ["100.64.178.1"] });
		await ts.slothlet.shutdown();
	});

	test("the scope matcher follows the published rules", () => {
		// Exact.
		expect(scopeSatisfies(["dns:read"], "dns:read")).toBe(true);
		// A write scope includes its read access.
		expect(scopeSatisfies(["dns"], "dns:read")).toBe(true);
		expect(scopeSatisfies(["policy_file"], "policy_file:read")).toBe(true);
		// A read scope does not include the write.
		expect(scopeSatisfies(["dns:read"], "dns")).toBe(false);
		// all / all:read.
		expect(scopeSatisfies(["all"], "dns")).toBe(true);
		expect(scopeSatisfies(["all"], "auth_keys")).toBe(true);
		expect(scopeSatisfies(["all:read"], "dns:read")).toBe(true);
		expect(scopeSatisfies(["all:read"], "dns")).toBe(false);
		// Unrelated scopes do not satisfy.
		expect(scopeSatisfies(["users:read"], "dns:read")).toBe(false);
		expect(scopeSatisfies([], "dns:read")).toBe(false);
		expect(scopeSatisfies(null, "dns:read")).toBe(false);
	});
});

describe("ScopeError surfaces name the leaf and the scope, never a credential", () => {
	test("the error text carries the scope and the declared list only", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] }
		});
		let thrown = null;
		try {
			await ts.devices.list();
		} catch (error) {
			thrown = error;
		}
		expect(thrown.code).toBe("SCOPE_READ_NOT_GRANTED");
		expect(thrown.message).toContain("devices:core:read");
		expect(JSON.stringify(thrown)).not.toContain(CLIENT_ID);
		expect(JSON.stringify(thrown)).not.toContain(CLIENT_SECRET);
		await ts.slothlet.shutdown();
	});
});

describe("write leaves with only a write-scoped client configured", () => {
	test("writeOauth alone serves writes; reads fall back to it (write includes read)", async () => {
		const routes = [
			oauthTokenRoute(),
			{
				method: "PUT",
				path: "/api/v2/tailnet/example.ts.net/dns/split-dns",
				status: 200,
				body: { "homelab.example.com": ["100.64.178.1"] }
			},
			// dns.get composes four reads — all four must answer.
			{ method: "GET", path: "/api/v2/tailnet/example.ts.net/dns/nameservers", status: 200, body: { dns: ["192.0.2.53"] } },
			{ method: "GET", path: "/api/v2/tailnet/example.ts.net/dns/searchpaths", status: 200, body: { searchPaths: [] } },
			{ method: "GET", path: "/api/v2/tailnet/example.ts.net/dns/preferences", status: 200, body: { magicDNS: false } },
			{
				method: "GET",
				path: "/api/v2/tailnet/example.ts.net/dns/split-dns",
				status: 200,
				body: { "homelab.example.com": ["100.64.178.1"] }
			}
		];
		const fetch = createMockFetch(routes);
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			writeOauth: { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["dns"] }
		});
		await ts.dns.splitRoutes.set({ "homelab.example.com": ["100.64.178.1"] });
		const dns = await ts.dns.get();
		expect(dns.nameservers).toEqual(["192.0.2.53"]);
		// One exchange served both (the same client).
		expect(fetch.calls.filter((call) => call.pathname === "/api/v2/oauth/token")).toHaveLength(1);
		await ts.slothlet.shutdown();
	});
});
