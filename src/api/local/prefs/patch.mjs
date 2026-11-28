/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/local/prefs/patch.mjs
 *	@Date: 2026-11-28T03:59:16-08:00 (1795867156)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { localRequest } from "../../../lib/transport/local.mjs";
import { buildMaskedPrefs, normalizePrefs } from "../../../lib/prefs.mjs";
import { LocalError } from "../../../lib/errors.mjs";

/**
 * @fileoverview `local.prefs.patch(patch, options)` — applies a partial prefs
 * change on the local node through tailscaled's LocalAPI. tailscaled's prefs
 * update is a MaskedPrefs (ipn/prefs.go at d486755f): each patched field rides
 * with a `<Field>Set: true` flag, tailscale's own EditPrefs sends exactly the
 * masked fields, and tailscaled applies only those — so a patch is one
 * `PATCH /localapi/v0/prefs` whose body is the caller's fields plus their Set
 * flags, and whose answer is the updated ipn.Prefs (the Go field names, e.g.
 * AdvertiseRoutes, WantRunning). The plan's example — `local.prefs.patch({
 * AdvertiseRoutes: ["192.0.2.0/24"] })` — is the driver's `route.advertise`
 * write, which needs the operator step on the node, not a scope.
 *
 * With `{ dryRun: true }` the leaf first validates the patch through the
 * read-only `POST /localapi/v0/check-prefs` server validator (tailscaled's
 * serveCheckPrefs — it validates without applying; the orchestrator's r2
 * decision names it the allowed non-GET for this leaf's dry run) and then
 * answers what would have been sent; the PATCH itself does not go out.
 *
 *   `await ts.local.prefs.patch({ AdvertiseRoutes: ["192.0.2.0/24"] });`
 *   // the updated ipn.Prefs (Config's internal profile blob dropped)
 *
 * @param {object} patch the fields to change (see lib/prefs.mjs PATCHABLE_FIELDS;
 *   opt.Bool fields take the string form "true" / "false" / "unset")
 * @param {{ dryRun?: boolean }} [options] `dryRun: true` validates through
 *   check-prefs and returns what would be sent — `{ dryRun: true, method,
 *   path, body, headers }` — and sends no write
 * @returns {Promise<object | { dryRun: true, method: string, path: string, body: unknown, headers: object }>} the updated ipn.Prefs, or the dry-run answer
 * @throws {TailscaleError} PREFS_* on a bad patch
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, LOCALAPI_ERROR
 */
export default async function patch(patch, options = {}) {
	const maskedPrefs = buildMaskedPrefs(patch);
	if (options?.dryRun === true) {
		// The read-only server validator — check-prefs decodes a plain
		// ipn.Prefs, so the masked fields ride without their Set flags.
		const prefs = {};
		for (const field of Object.keys(maskedPrefs)) {
			if (!field.endsWith("Set")) prefs[field] = maskedPrefs[field];
		}
		const check = await localRequest({
			method: "POST",
			segments: ["check-prefs"],
			body: prefs,
			leaf: "local.prefs.patch(dryRun)"
		});
		// serveCheckPrefs answers { error: string } — empty on success, the
		// validation message otherwise.
		if (check.json && typeof check.json.error === "string" && check.json.error !== "") {
			throw new LocalError("LOCALAPI_ERROR", `local.prefs.patch: the patch does not validate — ${check.json.error}`);
		}
		return localRequest({
			method: "PATCH",
			segments: ["prefs"],
			body: maskedPrefs,
			leaf: "local.prefs.patch",
			dryRun: true
		});
	}
	const { json } = await localRequest({
		method: "PATCH",
		segments: ["prefs"],
		body: maskedPrefs,
		leaf: "local.prefs.patch"
	});
	return normalizePrefs(json);
}
