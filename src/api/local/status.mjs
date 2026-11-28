/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/local/status.mjs
 *	@Date: 2026-11-28T03:59:13-08:00 (1795867153)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:38-08:00 (1795867538)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { localRequest } from "../../lib/transport/local.mjs";

/**
 * @fileoverview `local.status(options)` — the local node's status from
 * tailscaled's LocalAPI: `GET /localapi/v0/status?peers=false` (the peers map
 * is omitted by default — the driver consumes the node's own state, and the
 * peers map is large; pass `{ peers: true }` for it). The JSON shape is
 * tailscaled's own ipnstate.Status (tailscale/tailscale at d486755f,
 * ipn/ipnstate.go — the fields marshal under their Go names): Version,
 * BackendState, TailscaleIPs, Self, MagicDNSSuffix, CurrentTailnet,
 * CertDomains, Health, ...
 *
 *   `await ts.local.status();`
 *   // { Version: "1.90.4-tbb051d813", BackendState: "Running",
 *   //   TailscaleIPs: ["100.64.0.1"], Self: {...}, MagicDNSSuffix: "...", ... }
 *
 * The LocalAPI is local-trust: no OAuth client, no scopes — gated on the
 * localApi config only, and the OS-level tailscaled operator step (the plan's
 * G3) is the consumer's deploy concern.
 *
 * @param {{ peers?: boolean }} [options]
 * @returns {Promise<object>} the ipnstate.Status document
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, LOCALAPI_ERROR
 */
export default async function status(options = {}) {
	const { json } = await localRequest({
		segments: ["status"],
		query: options?.peers ? null : "peers=false",
		leaf: "local.status"
	});
	return json ?? {};
}
