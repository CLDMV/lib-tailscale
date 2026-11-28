/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/devices/routes/get.mjs
 *	@Date: 2026-11-28T03:56:37-08:00 (1795866997)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:38-08:00 (1795867538)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { deviceUrl, restRequest } from "../../../lib/transport/rest.mjs";

/**
 * @fileoverview `devices.routes.get(deviceId)` — the subnet routes a device
 * advertises and the ones approved (enabled). The official client's
 * `DeviceRoutes` (tailscale/tailscale-client-go-v2, devices.go at f9e92a86):
 * `GET /api/v2/device/{id}/routes` answers `{ advertisedRoutes: [...],
 * enabledRoutes: [...] }` — both as prefix strings.
 *
 *   `await ts.devices.routes.get("12345");`
 *   // { advertised: ["10.0.0.0/23"], enabled: [] }
 *
 * @param {string} deviceId the device's id
 * @returns {Promise<{ advertised: string[], enabled: string[] }>}
 * @throws {ScopeError} when no configured client serves devices:routes:read
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function get(deviceId) {
	const { json } = await restRequest({
		url: deviceUrl(deviceId, "routes"),
		access: "read",
		scope: "devices:routes:read",
		leaf: "devices.routes.get"
	});
	return {
		advertised: Array.isArray(json?.advertisedRoutes) ? json.advertisedRoutes : [],
		enabled: Array.isArray(json?.enabledRoutes) ? json.enabledRoutes : []
	};
}
