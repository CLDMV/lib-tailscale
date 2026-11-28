/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/dns/split-routes/set.mjs
 *	@Date: 2026-11-28T03:57:00-08:00 (1795867020)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:38-08:00 (1795867538)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../../lib/transport/rest.mjs";
import { TailscaleError } from "../../../lib/errors.mjs";

/**
 * @fileoverview `dns.splitRoutes.set(map)` — the tailnet's split-DNS map: one
 * domain (and its subdomains) answered by a specific set of nameservers. The
 * official client's SetSplitDNS (tailscale/tailscale-client-go-v2, dns.go at
 * f9e92a86): `PUT /api/v2/tailnet/{tailnet}/dns/split-dns` **fully replaces**
 * the underlying map — the body is the bare `domain → [nameserver...]` map,
 * an empty map unsets every mapping. (A PATCH variant performs a partial
 * update; the library exposes the replace, which is what an orchestrator
 * that owns the whole map wants — the plan's `dns.splitRoute.set`.)
 *
 * The write needs the `dns` scope.
 *
 *   `await ts.dns.splitRoutes.set({ "homelab.cldmv.net": ["100.64.178.1"] });`
 *   // { "homelab.cldmv.net": ["100.64.178.1"] }   (the map as the API now has it)
 *
 * @param {Record<string, string[]>} splitRoutes the full split-DNS map (replaces)
 * @returns {Promise<Record<string, string[]>>} the map as the API answers it
 *   (null when the API answers an empty body)
 * @throws {ScopeError} when no configured client serves dns
 * @throws {TailscaleError} SPLIT_ROUTES_INVALID on a bad map
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function set(splitRoutes) {
	if (typeof splitRoutes !== "object" || splitRoutes === null || Array.isArray(splitRoutes)) {
		throw new TailscaleError("SPLIT_ROUTES_INVALID", "dns.splitRoutes.set needs an object mapping domain → array of nameserver strings");
	}
	for (const [domain, servers] of Object.entries(splitRoutes)) {
		if (domain.trim() === "" || !Array.isArray(servers) || servers.some((server) => typeof server !== "string" || server.trim() === "")) {
			throw new TailscaleError(
				"SPLIT_ROUTES_INVALID",
				`each split route maps a domain to an array of nameserver strings; ${JSON.stringify(domain)} → ${JSON.stringify(servers)} is not`
			);
		}
	}
	const { json } = await restRequest({
		method: "PUT",
		url: tailnetUrl("dns", "split-dns"),
		body: splitRoutes,
		access: "write",
		scope: "dns",
		leaf: "dns.splitRoutes.set"
	});
	return typeof json === "object" && json !== null && !Array.isArray(json) ? json : null;
}
