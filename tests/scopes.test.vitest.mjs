/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/scopes.test.vitest.mjs
 *	@Date: 2026-11-28T04:02:49-08:00 (1795867369)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:33-08:00 (1795907493)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { createTailscale } from "@cldmv/lib-tailscale";
import { scopeSatisfies, LEAF_SCOPES } from "../src/lib/scopes.mjs";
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

const READ = {
	clientId: CLIENT_ID,
	clientSecret: CLIENT_SECRET,
	scopes: ["devices:core:read", "devices:routes:read", "dns:read", "policy_file:read", "auth_keys:read"]
};
const DEVICE_ID = "7000000000000001";

/** Every REST write leaf with one valid call. The LocalAPI writes (local.prefs.patch)
 * are local-trust — no OAuth client, no scopes — so they are not in this table. */
const WRITE_LEAVES = [
	["devices.authorize", (ts) => ts.devices.authorize(DEVICE_ID)],
	["devices.rename", (ts) => ts.devices.rename(DEVICE_ID, "renamed.example.ts.net")],
	["devices.tags.set", (ts) => ts.devices.tags.set(DEVICE_ID, ["tag:gateway"])],
	["devices.key.set", (ts) => ts.devices.key.set(DEVICE_ID, { keyExpiryDisabled: true })],
	["devices.routes.approve", (ts) => ts.devices.routes.approve(DEVICE_ID, ["192.0.2.0/24"])],
	["dns.nameservers.set", (ts) => ts.dns.nameservers.set(["192.0.2.53"])],
	["dns.search.paths.set", (ts) => ts.dns.search.paths.set(["homelab.example.com"])],
	["dns.preferences.set", (ts) => ts.dns.preferences.set({ magicDns: true })],
	["dns.split.routes.set", (ts) => ts.dns.split.routes.set({ "homelab.example.com": ["100.64.0.53"] })],
	["dns.split.routes.replace", (ts) => ts.dns.split.routes.replace({ "homelab.example.com": ["100.64.0.53"] })],
	["policy.set", (ts) => ts.policy.set({ acls: [] })],
	["keys.create", (ts) => ts.keys.create({})],
	["keys.delete", (ts) => ts.keys.delete("k0123456789abcdef")]
];

describe("read/write scope separation", () => {
	test("a read-only client cannot drive any write leaf — refused before ANY request (S6)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		for (const [leaf, attempt] of WRITE_LEAVES) {
			await expect(attempt(ts), leaf).rejects.toMatchObject({ code: "SCOPE_WRITE_NOT_GRANTED" });
		}
		// Zero requests in total — the token exchange included (the scope
		// assertion runs before any wire traffic, the exchange too).
		expect(fetch.calls, JSON.stringify(fetch.calls)).toHaveLength(0);
		await ts.slothlet.shutdown();
	});

	test("every leaf's declared scope matches the published table", () => {
		// The write leaves the S6 loop covers are all in the table, and the
		// table only carries the families Tailscale's scope page publishes.
		for (const [leaf, attempt] of WRITE_LEAVES) {
			expect(LEAF_SCOPES[leaf], leaf).toMatchObject({ access: "write" });
			expect(typeof attempt).toBe("function");
		}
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

	test("a read leaf falls back to the write client when the primary's scopes lack the family (N7)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			// The primary declares only devices reads; the write client's devices:core
			// includes devices:core:read — the read leaf rides the write client.
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] },
			writeOauth: { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["devices:core"] }
		});
		const devices = await ts.devices.list();
		expect(devices).toHaveLength(3);
		// The read rode the write client's token — the only exchange (the read
		// client is never contacted; its declarations lack the family).
		expect(fetch.calls.filter((call) => call.pathname === "/api/v2/oauth/token")).toHaveLength(1);
		expect(tokenRequestOf(fetch, 0).call.headers.Authorization).toBe(
			`Basic ${Buffer.from(`${WRITE_CLIENT_ID}:${WRITE_CLIENT_SECRET}`, "utf8").toString("base64")}`
		);
		await ts.slothlet.shutdown();
	});

	test("a client with no declared scopes is not enforced locally — the server decides", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		// No scopes declared: the read goes through (the server's answer is the mock's).
		const devices = await ts.devices.list();
		expect(devices).toHaveLength(3);
		const write = await ts.dns.split.routes.replace({ "homelab.example.com": ["100.64.0.53"] });
		expect(write).toMatchObject({ "homelab.example.com": ["100.64.0.53"] });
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
				method: "PATCH",
				path: "/api/v2/tailnet/example.ts.net/dns/split-dns",
				status: 200,
				body: { "homelab.example.com": ["100.64.0.53"] }
			},
			// dns.get composes the granular reads — all of them must answer.
			{ method: "GET", path: "/api/v2/tailnet/example.ts.net/dns/nameservers", status: 200, body: { dns: ["192.0.2.53"] } },
			{ method: "GET", path: "/api/v2/tailnet/example.ts.net/dns/searchpaths", status: 200, body: { searchPaths: [] } },
			{ method: "GET", path: "/api/v2/tailnet/example.ts.net/dns/preferences", status: 200, body: { magicDNS: false } },
			{
				method: "GET",
				path: "/api/v2/tailnet/example.ts.net/dns/split-dns",
				status: 200,
				body: { "homelab.example.com": ["100.64.0.53"] }
			},
			{
				method: "GET",
				path: "/api/v2/tailnet/example.ts.net/dns/configuration",
				status: 404,
				body: { message: "not found" }
			}
		];
		const fetch = createMockFetch(routes);
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			writeOauth: { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["dns"] }
		});
		await ts.dns.split.routes.set({ "homelab.example.com": ["100.64.0.53"] });
		const dns = await ts.dns.get();
		expect(dns.nameservers).toEqual(["192.0.2.53"]);
		// One exchange served both (the same client).
		expect(fetch.calls.filter((call) => call.pathname === "/api/v2/oauth/token")).toHaveLength(1);
		await ts.slothlet.shutdown();
	});
});
