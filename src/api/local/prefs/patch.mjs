/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/local/prefs/patch.mjs
 *	@Date: 2026-11-28T03:59:16-08:00 (1795867156)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:38-08:00 (1795867538)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { localRequest } from "../../../lib/transport/local.mjs";
import { buildMaskedPrefs, normalizePrefs } from "../../../lib/prefs.mjs";

/**
 * @fileoverview `local.prefs.patch(patch)` — applies a partial prefs change on
 * the local node through tailscaled's LocalAPI. tailscaled's prefs update is a
 * MaskedPrefs (ipn/prefs.go at d486755f): each patched field rides with a
 * `<Field>Set: true` flag, tailscale's own EditPrefs sends exactly the masked
 * fields, and tailscaled applies only those — so a patch is one
 * `PATCH /localapi/v0/prefs` whose body is the caller's fields plus their Set
 * flags, and whose answer is the updated ipn.Prefs (the Go field names, e.g.
 * AdvertiseRoutes, WantRunning). The plan's example — `local.prefs.patch({
 * AdvertiseRoutes: ["10.0.0.0/23"] })` — is the driver's `route.advertise`
 * write, which needs the operator step on the node, not a scope.
 *
 *   `await ts.local.prefs.patch({ AdvertiseRoutes: ["10.0.0.0/23"] });`
 *   // the updated ipn.Prefs (Config's internal profile blob dropped)
 *
 * @param {object} patch the fields to change (see lib/prefs.mjs PATCHABLE_FIELDS;
 *   opt.Bool fields take the string form "true" / "false" / "unset")
 * @returns {Promise<object>} the updated ipn.Prefs
 * @throws {TailscaleError} PREFS_* on a bad patch
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, LOCALAPI_ERROR
 */
export default async function patch(patch) {
	const maskedPrefs = buildMaskedPrefs(patch);
	const { json } = await localRequest({
		method: "PATCH",
		segments: ["prefs"],
		body: maskedPrefs,
		leaf: "local.prefs.patch"
	});
	return normalizePrefs(json);
}
