/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/dns.test.vitest.mjs
 *	@Date: 2026-11-28T04:03:04-08:00 (1795867384)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { createTailscale } from "@cldmv/lib-tailscale";
import { mockFetch, TAILNET, CLIENT_ID, CLIENT_SECRET, WRITE_CLIENT_ID, WRITE_CLIENT_SECRET } from "./helpers/routes.mjs";

const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["dns", "dns:read"] };
const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] };

describe("dns leaves", () => {
	test("dns.get composes the four documented reads", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const dns = await ts.dns.get();
		expect(dns).toEqual({
			nameservers: ["192.0.2.53", "198.51.100.53"],
			searchPaths: ["homelab.example.com"],
			magicDns: true,
			splitRoutes: { "homelab.example.com": ["100.64.178.1"], "iot.example.com": ["192.0.2.53"] }
		});
		for (const endpoint of ["nameservers", "searchpaths", "preferences", "split-dns"]) {
			expect(fetch.calls.some((call) => call.pathname === `/api/v2/tailnet/${TAILNET}/dns/${endpoint}`)).toBe(true);
		}
		await ts.slothlet.shutdown();
	});

	test("dns.splitRoutes.set PUTs the bare map (a full replace)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const result = await ts.dns.splitRoutes.set({ "homelab.example.com": ["100.64.178.1"] });
		expect(result).toMatchObject({ "homelab.example.com": ["100.64.178.1"] });
		const put = fetch.calls.find((call) => call.method === "PUT");
		expect(put.pathname).toBe(`/api/v2/tailnet/${TAILNET}/dns/split-dns`);
		// The body is the bare map, not wrapped in { splitDNS: ... }.
		expect(JSON.parse(put.body)).toEqual({ "homelab.example.com": ["100.64.178.1"] });
		await ts.slothlet.shutdown();
	});

	test("an empty map unsets every split route", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const result = await ts.dns.splitRoutes.set({});
		expect(result).toEqual({ "homelab.example.com": ["100.64.178.1"] }); // the mock's answer
		const put = fetch.calls.find((call) => call.method === "PUT");
		expect(JSON.parse(put.body)).toEqual({});
		await ts.slothlet.shutdown();
	});

	test("nameservers, search paths and MagicDNS writes carry the documented bodies", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const nameservers = await ts.dns.nameservers.set(["192.0.2.53", "198.51.100.53"]);
		expect(nameservers).toEqual({ nameservers: ["192.0.2.53", "198.51.100.53"], magicDns: true });
		const searchPaths = await ts.dns.searchPaths.set(["homelab.example.com"]);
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
		await expect(ts.dns.splitRoutes.set("homelab.example.com")).rejects.toMatchObject({ code: "SPLIT_ROUTES_INVALID" });
		await expect(ts.dns.splitRoutes.set({ "homelab.example.com": "100.64.178.1" })).rejects.toMatchObject({ code: "SPLIT_ROUTES_INVALID" });
		await expect(ts.dns.nameservers.set("192.0.2.53")).rejects.toMatchObject({ code: "NAMESERVERS_INVALID" });
		await expect(ts.dns.searchPaths.set([1])).rejects.toMatchObject({ code: "SEARCH_PATHS_INVALID" });
		await expect(ts.dns.preferences.set({})).rejects.toMatchObject({ code: "PREFERENCES_INVALID" });
		expect(fetch.calls.filter((call) => call.method === "POST" || call.method === "PUT")).toHaveLength(0);
		await ts.slothlet.shutdown();
	});
});
