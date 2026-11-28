/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/local/ip/forwarding.mjs
 *	@Date: 2026-11-28T15:05:35-08:00 (1795907135)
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

/**
 * @fileoverview `local.ip.forwarding()` — whether the node's IP forwarding is
 * in order, the subnet-router prerequisite: tailscaled's `GET
 * /localapi/v0/check-ip-forwarding` (ipn/localapi/localapi.go
 * serveCheckIPForwarding → `LocalBackend.CheckIPForwarding`) answers
 * `{ Warning: string }` — an empty warning means forwarding is configured
 * correctly; otherwise the warning names what to fix (the plan's LAN-sharing
 * step 4 verifies forwarding before advertising routes).
 *
 * The LocalAPI is local-trust: no OAuth client, no scopes — gated on the
 * localApi config only.
 *
 *   `await ts.local.ip.forwarding();`
 *   // { ok: true, warning: null }
 *   // or { ok: false, warning: "IP forwarding is not enabled on ..." }
 *
 * @returns {Promise<{ ok: boolean, warning: string|null }>}
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, LOCALAPI_ERROR
 */
export default async function forwarding() {
	const { json } = await localRequest({
		segments: ["check-ip-forwarding"],
		leaf: "local.ip.forwarding"
	});
	const warning = json && typeof json.Warning === "string" && json.Warning !== "" ? json.Warning : null;
	return { ok: warning === null, warning };
}
