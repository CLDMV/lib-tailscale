/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/dns/search/paths/set.mjs
 *	@Date: 2026-11-28T04:01:56-08:00 (1795867316)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:38-08:00 (1795867538)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../../../lib/transport/rest.mjs";
import { TailscaleError } from "../../../../lib/errors.mjs";

/**
 * @fileoverview `dns.search.paths.set(paths)` — replaces the tailnet's DNS
 * search paths. The official Go client (tailscale/tailscale-client-go-v2,
 * dns.go at f9e92a86): `POST /api/v2/tailnet/{tailnet}/dns/searchpaths` with
 * `{ searchPaths: [...] }` — the full list (replaces, not merges).
 *
 * The write needs the `dns` scope.
 *
 * @param {string[]} paths the full search-path list
 * @param {{ dryRun?: boolean }} [options] `dryRun: true` validates and returns
 *   what would be sent — `{ dryRun: true, method, path, body, headers }` — and
 *   sends no write
 * @returns {Promise<string[] | { dryRun: true, method: string, path: string, body: unknown, headers: object }>} the new search paths, or the dry-run answer
 * @throws {ScopeError} when no configured client serves dns
 * @throws {TailscaleError} SEARCH_PATHS_INVALID on bad input
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function set(paths, options = {}) {
	if (!Array.isArray(paths) || paths.some((path) => typeof path !== "string" || path.trim() === "")) {
		throw new TailscaleError(
			"SEARCH_PATHS_INVALID",
			"dns.search.paths.set needs an array of search-path strings (the full list — the POST replaces it)"
		);
	}
	const result = await restRequest({
		method: "POST",
		url: tailnetUrl("dns", "searchpaths"),
		body: { searchPaths: paths },
		access: "write",
		scope: "dns",
		leaf: "dns.search.paths.set",
		dryRun: options?.dryRun === true
	});
	if (result.dryRun) return result;
	return Array.isArray(result.json?.searchPaths) ? result.json.searchPaths : [];
}
