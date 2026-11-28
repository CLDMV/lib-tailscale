/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/dns/get.mjs
 *	@Date: 2026-11-28T03:56:53-08:00 (1795867013)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:38-08:00 (1795867538)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../lib/transport/rest.mjs";

/**
 * @fileoverview `dns.get()` — the tailnet's DNS configuration, composed from
 * the four documented, `dns:read`-scoped reads (the aggregate
 * `GET /tailnet/{tailnet}/dns` endpoint predates the granular scope table;
 * the four granular endpoints are what Tailscale's published scopes cover
 * exactly, so the library reads those and composes — "as far as the API
 * exposes it", per the plan):
 *
 *   GET /api/v2/tailnet/{tailnet}/dns/nameservers   → { dns: [...] }
 *   GET /api/v2/tailnet/{tailnet}/dns/searchpaths   → { searchPaths: [...] }
 *   GET /api/v2/tailnet/{tailnet}/dns/preferences   → { magicDNS: bool }
 *   GET /api/v2/tailnet/{tailnet}/dns/split-dns     → the split-DNS map
 *
 * Shapes grounded in the official Go client (tailscale/tailscale-client-go-v2,
 * dns.go at f9e92a86): split-DNS is a bare `map[domain] → [nameserver...]`
 * both ways; the split routes below are that map, under the plan's name.
 *
 *   `await ts.dns.get();`
 *   // { nameservers: ["10.0.1.166"], searchPaths: ["homelab.cldmv.net"],
 *   //   magicDns: true, splitRoutes: { "homelab.cldmv.net": ["100.64.178.1"] } }
 *
 * @returns {Promise<{ nameservers: string[], searchPaths: string[], magicDns: boolean, splitRoutes: Record<string, string[]> }>}
 * @throws {ScopeError} when no configured client serves dns:read
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function get() {
	const [nameservers, searchpaths, preferences, splitDns] = await Promise.all([
		restRequest({ url: tailnetUrl("dns", "nameservers"), access: "read", scope: "dns:read", leaf: "dns.get" }),
		restRequest({ url: tailnetUrl("dns", "searchpaths"), access: "read", scope: "dns:read", leaf: "dns.get" }),
		restRequest({ url: tailnetUrl("dns", "preferences"), access: "read", scope: "dns:read", leaf: "dns.get" }),
		restRequest({ url: tailnetUrl("dns", "split-dns"), access: "read", scope: "dns:read", leaf: "dns.get" })
	]);
	return {
		nameservers: Array.isArray(nameservers.json?.dns) ? nameservers.json.dns : [],
		searchPaths: Array.isArray(searchpaths.json?.searchPaths) ? searchpaths.json.searchPaths : [],
		magicDns: preferences.json?.magicDNS === true,
		splitRoutes: typeof splitDns.json === "object" && splitDns.json !== null && !Array.isArray(splitDns.json) ? splitDns.json : {}
	};
}
