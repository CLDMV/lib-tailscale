/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/local/whois.mjs
 *	@Date: 2026-11-28T04:02:17-08:00 (1795867337)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { localRequest } from "../../lib/transport/local.mjs";
import { TailscaleError } from "../../lib/errors.mjs";

/**
 * @fileoverview `local.whois(addr)` — the owner of a connection through the
 * local node: tailscaled's LocalAPI whois (tailscale/tailscale at d486755f,
 * client/local/local.go — `GET /localapi/v0/whois?addr=<addr>`, answering the
 * apitype.WhoIsResponse: the peer's tailcfg.Node, its UserProfile and the
 * capability map). The plan's checks use it to attribute a tailnet connection
 * to a user or a tag.
 *
 *   `await ts.local.whois("100.64.0.3:52344");`
 *   // { Node: {...}, UserProfile: { ID, LoginName, DisplayName, ... }, CapMap: {...} }
 *
 * The LocalAPI is local-trust: no OAuth client, no scopes — gated on the
 * localApi config only.
 *
 * @param {string} addr the remote address to attribute, `ip` or `ip:port`
 * @returns {Promise<object>} the apitype.WhoIsResponse document
 * @throws {TailscaleError} WHOIS_ADDR_INVALID on a bad addr
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, LOCALAPI_ERROR
 */
export default async function whois(addr) {
	if (typeof addr !== "string" || addr.trim() === "") {
		throw new TailscaleError("WHOIS_ADDR_INVALID", "local.whois needs the remote address as `ip` or `ip:port`");
	}
	const { json } = await localRequest({
		segments: ["whois"],
		query: `addr=${encodeURIComponent(addr.trim())}`,
		leaf: "local.whois"
	});
	return json ?? {};
}
