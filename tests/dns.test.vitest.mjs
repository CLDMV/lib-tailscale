/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/dns.test.vitest.mjs
 *	@Date: 2026-11-28T04:03:04-08:00 (1795867384)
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
import {
	mockFetch,
	createMockFetch,
	oauthTokenRoute,
	restRoutes,
	TAILNET,
	CLIENT_ID,
	CLIENT_SECRET,
	WRITE_CLIENT_ID,
	WRITE_CLIENT_SECRET
} from "./helpers/routes.mjs";

const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["dns", "dns:read"] };
const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] };

describe("dns leaves", () => {
	test("dns.get composes the granular reads plus the alpha configuration read", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const dns = await ts.dns.get();
		expect(dns).toEqual({
			nameservers: ["192.0.2.53", "198.51.100.53"],
			searchPaths: ["homelab.example.com"],
			magicDns: true,
			override: true,
			splitRoutes: { "homelab.example.com": ["100.64.0.53"], "iot.example.com": ["192.0.2.53"] }
		});
		for (const endpoint of ["nameservers", "searchpaths", "preferences", "split-dns", "configuration"]) {
			expect(fetch.calls.some((call) => call.pathname === `/api/v2/tailnet/${TAILNET}/dns/${endpoint}`)).toBe(true);
		}
		await ts.slothlet.shutdown();
	});

	test("dns.get answers override: null when the alpha endpoint refuses (M7)", async () => {
		const fetch = createMockFetch([
			oauthTokenRoute(),
			{ method: "GET", path: `/api/v2/tailnet/${TAILNET}/dns/configuration`, status: 404, body: { message: "not found" } },
			...restRoutes()
		]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const dns = await ts.dns.get();
		expect(dns.override).toBe(null);
		// The refusal does not fail the composition — the other four reads answered.
		expect(dns.nameservers).toHaveLength(2);
		await ts.slothlet.shutdown();
	});

	test("dns.split.routes.set merges — PATCH touching only the given domains (M8)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const result = await ts.dns.split.routes.set({ "new.example.com": ["192.0.2.10"] });
		const patch = fetch.calls.find((c) => c.pathname.endsWith("/dns/split-dns") && c.method === "PATCH");
		expect(patch).toBeTruthy();
		// PATCH semantics: only the passed domains ride the request — the other
		// tailnet routes are left alone server-side (upstream UpdateSplitDNS,
		// dns.go at f9e92a86: "Domains not included in the request will remain
		// unchanged"). A null value removes a domain.
		expect(JSON.parse(patch.body)).toEqual({ "new.example.com": ["192.0.2.10"] });
		// The answer is the merged map as the mock computed it.
		expect(result).toMatchObject({ "new.example.com": ["192.0.2.10"], "homelab.example.com": ["100.64.0.53"] });
		await ts.slothlet.shutdown();
	});

	test("dns.split.routes.set removes a domain with a null value", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		await ts.dns.split.routes.set({ "iot.example.com": null });
		const patch = fetch.calls.find((c) => c.method === "PATCH");
		expect(JSON.parse(patch.body)).toEqual({ "iot.example.com": null });
		await ts.slothlet.shutdown();
	});

	test("dns.split.routes.replace PUTs the full map (M8)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const result = await ts.dns.split.routes.replace({ "homelab.example.com": ["100.64.0.53"] });
		const put = fetch.calls.find((call) => call.method === "PUT");
		expect(put.pathname).toBe(`/api/v2/tailnet/${TAILNET}/dns/split-dns`);
		// The body is the bare map, not wrapped in { splitDNS: ... }, and it is
		// the WHOLE map — anything not in it is gone.
		expect(JSON.parse(put.body)).toEqual({ "homelab.example.com": ["100.64.0.53"] });
		expect(result).toMatchObject({ "homelab.example.com": ["100.64.0.53"] });
		await ts.slothlet.shutdown();
	});

	test("nameservers, search paths and MagicDNS writes carry the documented bodies", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const nameservers = await ts.dns.nameservers.set(["192.0.2.53", "198.51.100.53"]);
		expect(nameservers).toEqual({ nameservers: ["192.0.2.53", "198.51.100.53"], magicDns: true });
		const searchPaths = await ts.dns.search.paths.set(["homelab.example.com"]);
		expect(searchPaths).toEqual(["homelab.example.com"]);
		const magic = await ts.dns.preferences.set({ magicDns: true });
		expect(magic).toEqual({ magicDns: true });

		const posts = fetch.calls.filter((call) => call.method === "POST" && call.pathname.includes("/dns/"));
		const bodyOf = (endpoint) => JSON.parse(posts.find((call) => call.pathname.endsWith(`/${endpoint}`)).body);
		expect(bodyOf("nameservers")).toEqual({ dns: ["192.0.2.53", "198.51.100.53"] });
		expect(bodyOf("searchpaths")).toEqual({ searchPaths: ["homelab.example.com"] });
		expect(bodyOf("preferences")).toEqual({ magicDNS: true });
		await ts.slothlet.shutdown();
	});

	test("bad input is rejected before the wire", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		await expect(ts.dns.split.routes.set("homelab.example.com")).rejects.toMatchObject({ code: "SPLIT_ROUTES_INVALID" });
		await expect(ts.dns.split.routes.set({ "homelab.example.com": "100.64.0.53" })).rejects.toMatchObject({ code: "SPLIT_ROUTES_INVALID" });
		await expect(ts.dns.split.routes.replace({ "homelab.example.com": 1 })).rejects.toMatchObject({ code: "SPLIT_ROUTES_INVALID" });
		await expect(ts.dns.nameservers.set("192.0.2.53")).rejects.toMatchObject({ code: "NAMESERVERS_INVALID" });
		await expect(ts.dns.search.paths.set([1])).rejects.toMatchObject({ code: "SEARCH_PATHS_INVALID" });
		await expect(ts.dns.preferences.set({})).rejects.toMatchObject({ code: "PREFERENCES_INVALID" });
		expect(fetch.calls.filter((call) => call.method === "POST" || call.method === "PUT" || call.method === "PATCH")).toHaveLength(0);
		await ts.slothlet.shutdown();
	});
});
