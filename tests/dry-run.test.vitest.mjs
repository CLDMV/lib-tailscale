/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/dry-run.test.vitest.mjs
 *	@Date: 2026-11-28T15:06:34-08:00 (1795907194)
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
import { createMockUnixFetch } from "./helpers/mock-unix-fetch.mjs";
import { mockFetch, TAILNET, DEVICE_ID, CLIENT_ID, CLIENT_SECRET, WRITE_CLIENT_ID, WRITE_CLIENT_SECRET } from "./helpers/routes.mjs";

const READ = {
	clientId: CLIENT_ID,
	clientSecret: CLIENT_SECRET,
	scopes: ["devices:core:read", "devices:routes:read", "dns:read", "policy_file:read", "auth_keys:read"]
};
const WRITE = {
	clientId: WRITE_CLIENT_ID,
	clientSecret: WRITE_CLIENT_SECRET,
	scopes: ["devices:core", "devices:routes", "dns", "policy_file", "auth_keys"]
};

/**
 * The write leaves (the review's 13, plus dns.split.routes.replace — the M8
 * full-replace leaf), each with a valid dry-run call, a valid real call and
 * an invalid call.
 */
const CASES = [
	{
		leaf: "devices.authorize",
		dry: (ts) => ts.devices.authorize(DEVICE_ID, true, { dryRun: true }),
		real: (ts) => ts.devices.authorize(DEVICE_ID, true),
		invalid: (ts) => ts.devices.authorize(" ", true, { dryRun: true })
	},
	{
		leaf: "devices.rename",
		dry: (ts) => ts.devices.rename(DEVICE_ID, "renamed.example.ts.net", { dryRun: true }),
		real: (ts) => ts.devices.rename(DEVICE_ID, "renamed.example.ts.net"),
		invalid: (ts) => ts.devices.rename(DEVICE_ID, "  ", { dryRun: true })
	},
	{
		leaf: "devices.tags.set",
		dry: (ts) => ts.devices.tags.set(DEVICE_ID, ["tag:gateway"], { dryRun: true }),
		real: (ts) => ts.devices.tags.set(DEVICE_ID, ["tag:gateway"]),
		invalid: (ts) => ts.devices.tags.set(DEVICE_ID, "tag:gateway", { dryRun: true })
	},
	{
		leaf: "devices.key.set",
		dry: (ts) => ts.devices.key.set(DEVICE_ID, { keyExpiryDisabled: true }, { dryRun: true }),
		real: (ts) => ts.devices.key.set(DEVICE_ID, { keyExpiryDisabled: true }),
		invalid: (ts) => ts.devices.key.set(DEVICE_ID, { keyExpiryDisabled: "yes" }, { dryRun: true })
	},
	{
		leaf: "devices.routes.approve",
		dry: (ts) => ts.devices.routes.approve(DEVICE_ID, ["192.0.2.0/24"], { dryRun: true }),
		real: (ts) => ts.devices.routes.approve(DEVICE_ID, ["192.0.2.0/24"]),
		invalid: (ts) => ts.devices.routes.approve(DEVICE_ID, "192.0.2.0/24", { dryRun: true })
	},
	{
		leaf: "dns.nameservers.set",
		dry: (ts) => ts.dns.nameservers.set(["192.0.2.53"], { dryRun: true }),
		real: (ts) => ts.dns.nameservers.set(["192.0.2.53"]),
		invalid: (ts) => ts.dns.nameservers.set("192.0.2.53", { dryRun: true })
	},
	{
		leaf: "dns.search.paths.set",
		dry: (ts) => ts.dns.search.paths.set(["homelab.example.com"], { dryRun: true }),
		real: (ts) => ts.dns.search.paths.set(["homelab.example.com"]),
		invalid: (ts) => ts.dns.search.paths.set([42], { dryRun: true })
	},
	{
		leaf: "dns.preferences.set",
		dry: (ts) => ts.dns.preferences.set({ magicDns: true }, { dryRun: true }),
		real: (ts) => ts.dns.preferences.set({ magicDns: true }),
		invalid: (ts) => ts.dns.preferences.set({}, { dryRun: true })
	},
	{
		leaf: "dns.split.routes.set",
		dry: (ts) => ts.dns.split.routes.set({ "homelab.example.com": ["100.64.0.53"] }, { dryRun: true }),
		real: (ts) => ts.dns.split.routes.set({ "homelab.example.com": ["100.64.0.53"] }),
		invalid: (ts) => ts.dns.split.routes.set("homelab.example.com", { dryRun: true })
	},
	{
		leaf: "dns.split.routes.replace",
		dry: (ts) => ts.dns.split.routes.replace({ "homelab.example.com": ["100.64.0.53"] }, { dryRun: true }),
		real: (ts) => ts.dns.split.routes.replace({ "homelab.example.com": ["100.64.0.53"] }),
		invalid: (ts) => ts.dns.split.routes.replace("homelab.example.com", { dryRun: true })
	},
	{
		leaf: "policy.set",
		dry: (ts) => ts.policy.set({ acls: [] }, { dryRun: true }),
		real: (ts) => ts.policy.set({ acls: [] }),
		invalid: (ts) => ts.policy.set(null, { dryRun: true })
	},
	{
		leaf: "keys.create",
		dry: (ts) => ts.keys.create({ tags: ["tag:gateway"] }, { dryRun: true }),
		real: (ts) => ts.keys.create({ tags: ["tag:gateway"] }),
		invalid: (ts) => ts.keys.create("key", { dryRun: true })
	},
	{
		leaf: "keys.delete",
		dry: (ts) => ts.keys.delete("k0123456789abcdef", { dryRun: true }),
		real: (ts) => ts.keys.delete("k0123456789abcdef"),
		invalid: (ts) => ts.keys.delete("a/b", { dryRun: true })
	},
	{
		leaf: "local.prefs.patch",
		dry: (ts) => ts.local.prefs.patch({ WantRunning: true }, { dryRun: true }),
		real: (ts) => ts.local.prefs.patch({ WantRunning: true }),
		invalid: (ts) => ts.local.prefs.patch({ Egg: true }, { dryRun: true })
	}
];

/** The read-only server validators a dry run MAY call (the orchestrator's decision). */
const ALLOWED_NON_GET = ["/api/v2/oauth/token", "/acl/validate", "/localapi/v0/check-prefs"];
/** True when a recorded call is one of the allowed non-GET validators. */
const isAllowedNonGet = (call) => ALLOWED_NON_GET.some((path) => call.pathname === path || call.pathname.endsWith(path));

function instances() {
	const fetch = mockFetch();
	const localFetch = createMockUnixFetch([
		{ method: "POST", path: "/localapi/v0/check-prefs", status: 200, body: { error: "" } },
		{ method: "PATCH", path: "/localapi/v0/prefs", status: 200, body: { WantRunning: true } }
	]);
	const tsPromise = createTailscale({
		fetch,
		tailnet: TAILNET,
		oauth: READ,
		writeOauth: WRITE,
		localApi: { fetch: localFetch, socket: "/var/run/tailscale/tailscaled.socket" }
	});
	return { fetch, localFetch, tsPromise };
}

describe("dryRun validates and returns what would be sent, and sends no write (M5)", () => {
	for (const { leaf, dry, real, invalid } of CASES) {
		test(`${leaf}: a dry run sends zero non-GET requests outside the two named validators`, async () => {
			const { fetch, localFetch, tsPromise } = instances();
			const ts = await tsPromise;
			const answer = await dry(ts);
			// The answer shape: what would have been sent, with no credential.
			expect(answer).toMatchObject({ dryRun: true });
			expect(typeof answer.method).toBe("string");
			expect(typeof answer.path).toBe("string");
			expect(answer.headers).toBeTruthy();
			const rendered = JSON.stringify(answer) ?? "";
			expect(rendered).not.toMatch(/tskey-/);
			expect(rendered).not.toContain(CLIENT_ID);
			expect(rendered).not.toContain(CLIENT_SECRET);
			expect(rendered).not.toContain(WRITE_CLIENT_ID);
			expect(rendered).not.toContain(WRITE_CLIENT_SECRET);
			expect(JSON.stringify(answer.headers)).not.toContain("Authorization");

			const sent = [...fetch.calls, ...localFetch.calls].filter((call) => call.method !== "GET" && !isAllowedNonGet(call));
			expect(sent, `${leaf}: dry run sent ${JSON.stringify(sent.map((c) => `${c.method} ${c.pathname}`))}`).toHaveLength(0);
			await ts.slothlet.shutdown();
		});

		test(`${leaf}: the same call without dryRun sends exactly one write`, async () => {
			const { fetch, localFetch, tsPromise } = instances();
			const ts = await tsPromise;
			await real(ts);
			const sent = [...fetch.calls, ...localFetch.calls].filter((call) => call.method !== "GET" && !isAllowedNonGet(call));
			expect(sent, JSON.stringify(sent.map((c) => `${c.method} ${c.pathname}`))).toHaveLength(1);
			await ts.slothlet.shutdown();
		});

		test(`${leaf}: invalid input throws the same typed error with zero requests`, async () => {
			const { fetch, localFetch, tsPromise } = instances();
			const ts = await tsPromise;
			let thrown = null;
			try {
				await invalid(ts);
			} catch (error) {
				thrown = error;
			}
			expect(thrown).toBeTruthy();
			expect(thrown.code).toBeTruthy();
			expect([...fetch.calls, ...localFetch.calls]).toHaveLength(0);
			await ts.slothlet.shutdown();
		});
	}

	test("a dry-run answer carries the If-Match header when one was given (policy.set)", async () => {
		const { fetch, tsPromise } = instances();
		const ts = await tsPromise;
		const answer = await ts.policy.set({ acls: [] }, { dryRun: true, ifMatch: "etag-abc123" });
		expect(answer.headers["If-Match"]).toBe('"etag-abc123"');
		// The validator (POST acl/validate) is the only non-GET that went out.
		const nonGet = fetch.calls.filter((call) => call.method !== "GET");
		expect(nonGet.map((call) => call.pathname)).toEqual(["/api/v2/oauth/token", `/api/v2/tailnet/${TAILNET}/acl/validate`]);
		await ts.slothlet.shutdown();
	});

	test("keys.create's dry-run answer carries no key material", async () => {
		const { tsPromise } = instances();
		const ts = await tsPromise;
		const answer = await ts.keys.create({ tags: ["tag:gateway"] }, { dryRun: true });
		expect(JSON.stringify(answer)).not.toMatch(/tskey-auth-/);
		await ts.slothlet.shutdown();
	});
});
