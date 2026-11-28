/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/scope-match.mjs
 *	@Date: 2026-11-28T23:40:00-08:00 (1795934000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T23:40:00-08:00 (1795934000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The pure scope-matching rules — shared by the scope assertion
 * (lib/scopes.mjs) and the transport closure (lib/auth-client.mjs) so the two
 * can never disagree about which client serves a call.
 *
 * This module must stay free of the slothlet runtime import: it sits in the
 * entry's static `require(esm)` graph, and the packed runtime carries a
 * top-level await (it lazily picks the async/live runtime) — a static edge to
 * it would make `require("@cldmv/lib-tailscale")` fail with
 * ERR_REQUIRE_ASYNC_MODULE. Everything here is plain functions over plain
 * data.
 */

/**
 * True when a client's declared scopes satisfy the required scope.
 * @param {string[]|null} declared the client's declared scopes (null = undeclared)
 * @param {string} required the leaf's required scope
 * @returns {boolean}
 */
export function scopeSatisfies(declared, required) {
	if (!Array.isArray(declared)) return false;
	if (declared.includes("all")) return true;
	const readOnly = required.endsWith(":read");
	if (declared.includes(required)) return true;
	// A write scope includes its read access ("…includes Read access").
	if (readOnly && declared.includes(required.slice(0, -":read".length))) return true;
	// all:read includes every read-only scope.
	if (readOnly && declared.includes("all:read")) return true;
	return false;
}

/**
 * Picks which candidate serves a call, by the rules in lib/scopes.mjs's
 * header: the preferred candidate wins when it declares no scopes (the server
 * decides), else the first candidate whose declared scopes satisfy the
 * required scope, else null (every candidate declares scopes and none
 * satisfies).
 * @param {Array<{ scopes: string[]|null }>} candidates in preference order
 *   (a read leaf: primary then write; a write leaf: write then primary)
 * @param {string} requiredScope the leaf's required scope
 * @returns {object|null} the chosen candidate, or null when none can serve it
 */
export function pickClient(candidates, requiredScope) {
	const present = candidates.filter(Boolean);
	if (present.length === 0) return null;
	const first = present[0];
	if (!Array.isArray(first.scopes) || first.scopes.length === 0) return first;
	const satisfying = present.find((candidate) => scopeSatisfies(candidate.scopes, requiredScope));
	return satisfying ?? null;
}
