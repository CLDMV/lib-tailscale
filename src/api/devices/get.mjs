/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/devices/get.mjs
 *	@Date: 2026-11-28T04:01:39-08:00 (1795867299)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:38-08:00 (1795867538)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { deviceUrl, restRequest } from "../../lib/transport/rest.mjs";

/**
 * @fileoverview `devices.get(deviceId, options)` — one device by id: the
 * fields the list answers plus, with `{ fields: "all" }`, the route and
 * connectivity fields the default set omits (the official Go client's
 * DevicesResource.Get, tailscale/tailscale-client-go-v2 devices.go at
 * f9e92a86 — `GET /api/v2/device/{id}` with the `fields` query parameter).
 *
 *   `await ts.devices.get("7000000000000001");`
 *   // { id, name, hostname, user, addresses, tags, lastSeen, keyExpiryDisabled,
 *   //   expires, authorized, isExternal, ... }
 *
 * @param {string} deviceId the device's id
 * @param {{ fields?: "default"|"all" }} [options]
 * @returns {Promise<object>} the device document
 * @throws {ScopeError} when no configured client serves devices:core:read
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function get(deviceId, options = {}) {
	const query = options?.fields === "all" ? "?fields=all" : "";
	const { json } = await restRequest({
		url: deviceUrl(deviceId) + query,
		access: "read",
		scope: "devices:core:read",
		leaf: "devices.get"
	});
	return json ?? {};
}
