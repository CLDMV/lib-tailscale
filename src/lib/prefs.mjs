/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/prefs.mjs
 *	@Date: 2026-11-28T03:56:05-08:00 (1795866965)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { TailscaleError } from "./errors.mjs";

/**
 * @fileoverview The prefs patch builder for the LocalAPI. tailscaled's prefs
 * update is a MaskedPrefs (ipn/prefs.go at d486755f): each patchable field
 * rides with a `<Field>Set` boolean that tells tailscaled which fields the
 * caller meant to change — tailscale's own EditPrefs sends exactly the masked
 * fields, and tailscaled applies only those. A patch therefore becomes one
 * `PATCH /localapi/v0/prefs` whose body is the caller's fields plus their
 * `<Field>Set: true` flags, and whose answer is the updated ipn.Prefs.
 *
 * The patchable fields and their Set flags are exactly ipn/prefs.go's
 * MaskedPrefs entries. Deliberately absent: the internal field
 * (`InternalExitNodePriorSet` — "can't be set by LocalAPI clients") and the
 * debug fields (`Egg`, `NotepadURLs`).
 *
 * Field values are passed through as given; `opt.Bool` fields
 * (NoStatefulFiltering) take the string form "true" / "false" / "unset".
 */

/** Patchable field name → its MaskedPrefs `<Field>Set` flag name. */
export const PATCHABLE_FIELDS = {
	ControlURL: "ControlURLSet",
	RouteAll: "RouteAllSet",
	ExitNodeID: "ExitNodeIDSet",
	ExitNodeIP: "ExitNodeIPSet",
	ExitNodeAllowLANAccess: "ExitNodeAllowLANAccessSet",
	CorpDNS: "CorpDNSSet",
	RunSSH: "RunSSHSet",
	RunWebClient: "RunWebClientSet",
	WantRunning: "WantRunningSet",
	LoggedOut: "LoggedOutSet",
	ShieldsUp: "ShieldsUpSet",
	AdvertiseTags: "AdvertiseTagsSet",
	Hostname: "HostnameSet",
	ForceDaemon: "ForceDaemonSet",
	AdvertiseRoutes: "AdvertiseRoutesSet",
	AdvertiseServices: "AdvertiseServicesSet",
	NoSNAT: "NoSNATSet",
	NoStatefulFiltering: "NoStatefulFilteringSet",
	NetfilterMode: "NetfilterModeSet",
	OperatorUser: "OperatorUserSet",
	ProfileName: "ProfileNameSet",
	PostureChecking: "PostureCheckingSet",
	NetfilterKind: "NetfilterKindSet"
};

/** Fields whose value is an opt.Bool — the string form is required. */
const OPT_BOOL_FIELDS = new Set(["NoStatefulFiltering"]);

/** Array-valued fields — a caller passing a non-array is a caller bug. */
const ARRAY_FIELDS = new Set(["AdvertiseRoutes", "AdvertiseTags", "AdvertiseServices"]);

/**
 * Builds the MaskedPrefs body for one patch. Pure: nothing here touches the
 * network.
 * @param {object} patch the caller's partial patch ({ AdvertiseRoutes: [...] })
 * @returns {object} the MaskedPrefs body (patched fields + their Set flags)
 * @throws {TailscaleError} PREFS_PATCH_INVALID, PREFS_FIELD_NOT_PATCHABLE,
 *   PREFS_FIELD_INVALID, PREFS_PATCH_EMPTY
 */
export function buildMaskedPrefs(patch) {
	if (typeof patch !== "object" || patch === null || Array.isArray(patch)) {
		throw new TailscaleError("PREFS_PATCH_INVALID", "local.prefs.patch needs an object of field → value");
	}
	const unknown = Object.keys(patch).filter((key) => !(key in PATCHABLE_FIELDS));
	if (unknown.length > 0) {
		throw new TailscaleError(
			"PREFS_FIELD_NOT_PATCHABLE",
			`not a patchable prefs field: ${unknown.map((key) => JSON.stringify(key)).join(", ")}`
		);
	}
	const body = {};
	for (const [field, setFlag] of Object.entries(PATCHABLE_FIELDS)) {
		if (!(field in patch)) continue;
		const value = patch[field];
		if (OPT_BOOL_FIELDS.has(field)) {
			if (value !== "true" && value !== "false" && value !== "unset" && value !== "") {
				throw new TailscaleError("PREFS_FIELD_INVALID", `${field} is an opt.Bool — pass the string "true", "false" or "unset"`);
			}
		} else if (ARRAY_FIELDS.has(field)) {
			if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
				throw new TailscaleError("PREFS_FIELD_INVALID", `${field} must be an array of strings`);
			}
		} else if (typeof value !== "string" && typeof value !== "boolean") {
			throw new TailscaleError("PREFS_FIELD_INVALID", `${field} must be a string or boolean`);
		}
		body[field] = value;
		body[setFlag] = true;
	}
	if (Object.keys(body).length === 0) {
		throw new TailscaleError("PREFS_PATCH_EMPTY", "local.prefs.patch needs at least one field to change");
	}
	return body;
}

/**
 * Normalizes one ipn.Prefs document to the shape the library returns. The
 * JSON field names are the Go field names (prefs and ipnstate marshal without
 * custom tags), so the normalization only drops tailscaled's internal profile
 * blob (`Config` — the persist.Persist, not a prefs field).
 * @param {object} prefs a parsed ipn.Prefs (or anything)
 * @returns {object}
 */
export function normalizePrefs(prefs) {
	if (typeof prefs !== "object" || prefs === null) return {};
	const { Config: _, ...rest } = prefs;
	return rest;
}
