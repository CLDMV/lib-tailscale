/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/local/prefs/get.mjs
 *	@Date: 2026-11-28T04:02:19-08:00 (1795867339)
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
import { normalizePrefs } from "../../../lib/prefs.mjs";

/**
 * @fileoverview `local.prefs.get()` — the local node's current ipn.Prefs from
 * tailscaled's LocalAPI: `GET /localapi/v0/prefs` (tailscale/tailscale at
 * d486755f, client/local/local.go GetPrefs; the fields marshal under their Go
 * names — ipn/prefs.go). The driver's route.advertise check reads the current
 * `AdvertiseRoutes` here; `local.prefs.patch` changes them.
 *
 *   `await ts.local.prefs.get();`
 *   // { WantRunning, CorpDNS, Hostname, AdvertiseRoutes, OperatorUser, ... }
 *
 * The LocalAPI is local-trust: no OAuth client, no scopes — gated on the
 * localApi config only.
 *
 * @returns {Promise<object>} the ipn.Prefs document (the internal `Config`
 * profile blob dropped — not a prefs field)
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, LOCALAPI_ERROR
 */
export default async function get() {
	const { json } = await localRequest({ segments: ["prefs"], leaf: "local.prefs.get" });
	return normalizePrefs(json);
}
