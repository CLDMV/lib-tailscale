/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/dns/split/routes/replace.mjs
 *	@Date: 2026-11-28T15:03:20-08:00 (1795907000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../../../lib/transport/rest.mjs";
import { TailscaleError } from "../../../../lib/errors.mjs";

/**
 * @fileoverview `dns.split.routes.replace(map)` — fully replaces the tailnet's
 * split-DNS map. The official client's SetSplitDNS (tailscale/tailscale-client-go-v2,
 * dns.go at f9e92a86): `PUT /api/v2/tailnet/{tailnet}/dns/split-dns` **fully
 * replaces** the underlying map — the body is the bare `domain → [nameserver...]`
 * map, an empty map unsets every mapping. Domains the caller does not pass are
 * GONE — for a per-domain change use `dns.split.routes.set` (the PATCH), whose
 * call leaves the other domains alone.
 *
 * The write needs the `dns` scope.
 *
 *   `await ts.dns.split.routes.replace({ "homelab.example.com": ["100.64.0.1"] });`
 *   // { "homelab.example.com": ["100.64.0.1"] }   (the whole map, replaced)
 *
 * @param {Record<string, string[]>} splitRoutes the full split-DNS map (replaces)
 * @param {{ dryRun?: boolean }} [options] `dryRun: true` validates and returns
 *   what would be sent — `{ dryRun: true, method, path, body, headers }` — and
 *   sends no write
 * @returns {Promise<Record<string, string[]> | { dryRun: true, method: string, path: string, body: unknown, headers: object }>} the map as the
 *   API answers it (null when the API answers an empty body), or the dry-run answer
 * @throws {ScopeError} when no configured client serves dns
 * @throws {TailscaleError} SPLIT_ROUTES_INVALID on a bad map
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function replace(splitRoutes, options = {}) {
	if (typeof splitRoutes !== "object" || splitRoutes === null || Array.isArray(splitRoutes)) {
		throw new TailscaleError(
			"SPLIT_ROUTES_INVALID",
			"dns.split.routes.replace needs an object mapping domain → array of nameserver strings"
		);
	}
	for (const [domain, servers] of Object.entries(splitRoutes)) {
		if (domain.trim() === "" || !Array.isArray(servers) || servers.some((server) => typeof server !== "string" || server.trim() === "")) {
			throw new TailscaleError(
				"SPLIT_ROUTES_INVALID",
				`each split route maps a domain to an array of nameserver strings; ${JSON.stringify(domain)} → ${JSON.stringify(servers)} is not`
			);
		}
	}
	const result = await restRequest({
		method: "PUT",
		url: tailnetUrl("dns", "split-dns"),
		body: splitRoutes,
		access: "write",
		scope: "dns",
		leaf: "dns.split.routes.replace",
		dryRun: options?.dryRun === true
	});
	if (result.dryRun) return result;
	return typeof result.json === "object" && result.json !== null && !Array.isArray(result.json) ? result.json : null;
}
