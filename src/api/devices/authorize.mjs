/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/devices/authorize.mjs
 *	@Date: 2026-11-28T04:01:42-08:00 (1795867302)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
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
 * @param {{ dryRun?: boolean }} [options] `dryRun: true` validates and returns
 *   what would be sent — `{ dryRun: true, method, path, body, headers }` — and
 *   sends no write
 * @returns {Promise<void | { dryRun: true, method: string, path: string, body: unknown, headers: object }>}
 * @throws {ScopeError} when no configured client serves devices:core
 * @throws {TailscaleError} DEVICE_ID_INVALID on a bad id
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function authorize(deviceId, authorized = true, options = {}) {
	const result = await restRequest({
		method: "POST",
		url: deviceUrl(deviceId, "authorized"),
		body: { authorized: authorized === true },
		access: "write",
		scope: "devices:core",
		leaf: "devices.authorize",
		dryRun: options?.dryRun === true
	});
	if (result.dryRun) return result;
}
