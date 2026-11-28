/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/dns/split/routes/set.mjs
 *	@Date: 2026-11-28T03:57:00-08:00 (1795867020)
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
 * @fileoverview `dns.split.routes.set(map)` — merges split-DNS routes: the
 * domains passed are set (or, with a `null` value, removed) and the domains
 * NOT passed are left exactly as they are. The official client's UpdateSplitDNS
 * (tailscale/tailscale-client-go-v2, dns.go at f9e92a86): `PATCH
 * /api/v2/tailnet/{tailnet}/dns/split-dns` performs a partial update — "Values
 * provided for domains will overwrite the current value associated with the
 * domain. Domains not included in the request will remain unchanged", and
 * "Mapping a domain to a nil slice in the request will unset the nameservers
 * associated with that domain". The full replace is a different leaf,
 * `dns.split.routes.replace` (the PUT) — the plan's one-domain example must
 * not wipe the tailnet's other split routes.
 *
 * The write needs the `dns` scope.
 *
 *   `await ts.dns.split.routes.set({ "homelab.example.com": ["100.64.0.1"] });`
 *   // the map as the API now has it — the other domains untouched
 *
 * @param {Record<string, string[]|null>} splitRoutes the domains to set (or
 *   `null` to remove a domain's mapping); other domains are untouched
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
export default async function set(splitRoutes, options = {}) {
	if (typeof splitRoutes !== "object" || splitRoutes === null || Array.isArray(splitRoutes)) {
		throw new TailscaleError(
			"SPLIT_ROUTES_INVALID",
			"dns.split.routes.set needs an object mapping domain → array of nameserver strings (or null to remove a domain)"
		);
	}
	for (const [domain, servers] of Object.entries(splitRoutes)) {
		const isNull = servers === null;
		if (
			domain.trim() === "" ||
			(!isNull && (!Array.isArray(servers) || servers.some((server) => typeof server !== "string" || server.trim() === "")))
		) {
			throw new TailscaleError(
				"SPLIT_ROUTES_INVALID",
				`each split route maps a domain to an array of nameserver strings (or null to remove it); ${JSON.stringify(domain)} → ${JSON.stringify(servers)} is not`
			);
		}
	}
	const result = await restRequest({
		method: "PATCH",
		url: tailnetUrl("dns", "split-dns"),
		body: splitRoutes,
		access: "write",
		scope: "dns",
		leaf: "dns.split.routes.set",
		dryRun: options?.dryRun === true
	});
	if (result.dryRun) return result;
	return typeof result.json === "object" && result.json !== null && !Array.isArray(result.json) ? result.json : null;
}
