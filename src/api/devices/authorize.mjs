/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/devices/authorize.mjs
 *	@Date: 2026-11-28T04:01:42-08:00 (1795867302)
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
 * @fileoverview `devices.authorize(deviceId, authorized)` — marks a device as
 * authorized (or not). The official Go client's SetAuthorized
 * (tailscale/tailscale-client-go-v2, devices.go at f9e92a86): `POST
 * /api/v2/device/{id}/authorized` with `{ authorized: bool }`.
 *
 * The write needs the `devices:core` scope.
 *
 * @param {string} deviceId the device's id
 * @param {boolean} [authorized] default true
 * @returns {Promise<void>}
 * @throws {ScopeError} when no configured client serves devices:core
 * @throws {TailscaleError} DEVICE_ID_INVALID on a bad id
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function authorize(deviceId, authorized = true) {
	await restRequest({
		method: "POST",
		url: deviceUrl(deviceId, "authorized"),
		body: { authorized: authorized === true },
		access: "write",
		scope: "devices:core",
		leaf: "devices.authorize"
	});
}
