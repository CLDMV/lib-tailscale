/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/dns/get.mjs
 *	@Date: 2026-11-28T03:56:53-08:00 (1795867013)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../lib/transport/rest.mjs";

/**
 * @fileoverview `dns.get()` — the tailnet's DNS configuration, composed from
 * the documented, `dns:read`-scoped reads (the aggregate
 * `GET /tailnet/{tailnet}/dns` endpoint predates the granular scope table;
 * the granular endpoints are what Tailscale's published scopes cover exactly,
 * so the library reads those and composes — "as far as the API exposes it",
 * per the plan):
 *
 *   GET /api/v2/tailnet/{tailnet}/dns/nameservers     → { dns: [...] }
 *   GET /api/v2/tailnet/{tailnet}/dns/searchpaths     → { searchPaths: [...] }
 *   GET /api/v2/tailnet/{tailnet}/dns/preferences     → { magicDNS: bool }
 *   GET /api/v2/tailnet/{tailnet}/dns/split-dns       → the split-DNS map
 *   GET /api/v2/tailnet/{tailnet}/dns/configuration   → { preferences: { overrideLocalDNS, magicDNS }, ... } (ALPHA)
 *
 * The fifth read is the alpha `dns/configuration` endpoint (the official Go
 * client's DNSResource.Configuration, dns.go at f9e92a86, marked "currently in
 * alpha and subject to change") — the only surface that exposes the plan's
 * Override DNS check (`overrideLocalDNS`, the October incident). The endpoint
 * is read tolerantly: when it refuses (an older API build, a not-yet-granted
 * alpha), `override` answers null instead of failing the composition.
 *
 * Shapes grounded in the official Go client (tailscale/tailscale-client-go-v2,
 * dns.go at f9e92a86): split-DNS is a bare `map[domain] → [nameserver...]`
 * both ways; the split routes below are that map, under the plan's name.
 *
 *   `await ts.dns.get();`
 *   // { nameservers: ["192.0.2.53"], searchPaths: ["homelab.example.com"],
 *   //   magicDns: true, override: false,
 *   //   splitRoutes: { "homelab.example.com": ["100.64.0.1"] } }
 *
 * @returns {Promise<{ nameservers: string[], searchPaths: string[], magicDns: boolean, override: boolean|null, splitRoutes: Record<string, string[]> }>}
 * @throws {ScopeError} when no configured client serves dns:read
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function get() {
	const [nameservers, searchpaths, preferences, splitDns, configuration] = await Promise.all([
		restRequest({ url: tailnetUrl("dns", "nameservers"), access: "read", scope: "dns:read", leaf: "dns.get" }),
		restRequest({ url: tailnetUrl("dns", "searchpaths"), access: "read", scope: "dns:read", leaf: "dns.get" }),
		restRequest({ url: tailnetUrl("dns", "preferences"), access: "read", scope: "dns:read", leaf: "dns.get" }),
		restRequest({ url: tailnetUrl("dns", "split-dns"), access: "read", scope: "dns:read", leaf: "dns.get" }),
		// The alpha endpoint is read tolerantly: a refusal answers null override.
		restRequest({ url: tailnetUrl("dns", "configuration"), access: "read", scope: "dns:read", leaf: "dns.get" }).catch(() => null)
	]);
	const overrideLocalDns = configuration?.json?.preferences?.overrideLocalDNS;
	return {
		nameservers: Array.isArray(nameservers.json?.dns) ? nameservers.json.dns : [],
		searchPaths: Array.isArray(searchpaths.json?.searchPaths) ? searchpaths.json.searchPaths : [],
		magicDns: preferences.json?.magicDNS === true,
		override: overrideLocalDns === true ? true : overrideLocalDns === false ? false : null,
		splitRoutes: typeof splitDns.json === "object" && splitDns.json !== null && !Array.isArray(splitDns.json) ? splitDns.json : {}
	};
}
