/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/devices/list.mjs
 *	@Date: 2026-11-28T03:56:34-08:00 (1795866994)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:38-08:00 (1795867538)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../lib/transport/rest.mjs";

/**
 * @fileoverview `devices.list(options)` — the tailnet's devices: the nodes
 * the tailnet owns plus the shared-in nodes (shared-in nodes carry
 * `isExternal: true` — that is Tailscale's marker for a node shared into this
 * tailnet by another). Shapes are grounded in the official Go client
 * (tailscale/tailscale-client-go-v2, devices.go at f9e92a86): the list answers
 * `{ devices: [...] }`, and the default field set omits the route and
 * connectivity fields — pass `{ fields: "all" }` for those (the per-device
 * route reads are `devices.routes.get`).
 *
 *   `await ts.devices.list();`
 *   // [
 *   //   { id, name, hostname, user, addresses: ["100.64.0.1"], tags: [],
 *   //     lastSeen, os, expires, authorized, isExternal, ... }
 *   // ]
 *
 * @param {{ fields?: "default"|"all" }} [options]
 * @returns {Promise<object[]>} the devices array
 * @throws {ScopeError} when no configured client serves devices:core:read
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function list(options = {}) {
	const query = options?.fields === "all" ? "?fields=all" : "";
	const { json } = await restRequest({
		url: tailnetUrl("devices") + query,
		access: "read",
		scope: "devices:core:read",
		leaf: "devices.list"
	});
	return Array.isArray(json?.devices) ? json.devices : [];
}
