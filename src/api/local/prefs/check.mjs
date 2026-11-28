/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/local/prefs/check.mjs
 *	@Date: 2026-11-28T15:05:31-08:00 (1795907131)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { localRequest } from "../../../lib/transport/local.mjs";
import { buildMaskedPrefs } from "../../../lib/prefs.mjs";

/**
 * @fileoverview `local.prefs.check(patch)` — validates a prefs change on the
 * local node WITHOUT applying it: tailscaled's `POST /localapi/v0/check-prefs`
 * (ipn/localapi/localapi.go serveCheckPrefs, `LocalBackend.CheckPrefs`) decodes
 * a plain ipn.Prefs document and answers `{ error: string }` — empty when the
 * document validates, the validation message otherwise. `local.prefs.patch`'s
 * dry run rides the same validator; this leaf exposes it directly (the
 * plan's LAN-sharing step validates before it writes).
 *
 * The patch takes the same fields as `local.prefs.patch` (see lib/prefs.mjs
 * PATCHABLE_FIELDS); the masked body rides without its Set flags, which is
 * the ipn.Prefs shape check-prefs decodes.
 *
 * The LocalAPI is local-trust: no OAuth client, no scopes — gated on the
 * localApi config only.
 *
 *   `await ts.local.prefs.check({ AdvertiseRoutes: ["192.0.2.0/24"] });`
 *   // { valid: true, error: null }
 *   // or { valid: false, error: "the validation message" } — a failed check
 *   // is an answer, not an exception (the same shape policy.validate answers)
 *
 * @param {object} patch the fields to validate (see lib/prefs.mjs PATCHABLE_FIELDS)
 * @returns {Promise<{ valid: boolean, error: string|null }>}
 * @throws {TailscaleError} PREFS_* on a bad patch argument
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, LOCALAPI_ERROR
 */
export default async function check(patch) {
	const maskedPrefs = buildMaskedPrefs(patch);
	const prefs = {};
	for (const field of Object.keys(maskedPrefs)) {
		if (!field.endsWith("Set")) prefs[field] = maskedPrefs[field];
	}
	const { json } = await localRequest({
		method: "POST",
		segments: ["check-prefs"],
		body: prefs,
		leaf: "local.prefs.check"
	});
	const error = json && typeof json.error === "string" && json.error !== "" ? json.error : null;
	return { valid: error === null, error };
}
