/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/devices/routes/approve.mjs
 *	@Date: 2026-11-28T03:56:44-08:00 (1795867004)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { deviceUrl, restRequest } from "../../../lib/transport/rest.mjs";
import { TailscaleError } from "../../../lib/errors.mjs";

/**
 * @fileoverview `devices.routes.approve(deviceId, prefixes)` — the approved
 * (enabled) subnet routes for a device. The official client's SetRoutes
 * (tailscale/tailscale-client-go-v2, devices.go at f9e92a86): `POST
 * /api/v2/device/{id}/routes` with `{ routes: [...] }` **replaces** the whole
 * enabled list — routes must currently be advertised by the device (or already
 * enabled), prefixes as netip-style strings. The write needs the
 * `devices:routes` scope; the plan's driver surfaces this as
 * `route.approve`, and the LocalAPI-side counterpart (what the node itself
 * advertises) is `local.prefs.patch({ AdvertiseRoutes })` — which needs the
 * operator step on the node, not a scope.
 *
 *   `await ts.devices.routes.approve("12345", ["192.0.2.0/24"]);`
 *   // { advertised: [...], enabled: ["192.0.2.0/24"] }
 *
 * @param {string} deviceId the device's id
 * @param {string[]} prefixes the full enabled-prefix list (replaces, not merges)
 * @param {{ dryRun?: boolean }} [options] `dryRun: true` validates and returns
 *   what would be sent — `{ dryRun: true, method, path, body, headers }` — and
 *   sends no write
 * @returns {Promise<{ advertised: string[], enabled: string[] } | { dryRun: true, method: string, path: string, body: unknown, headers: object }>} the updated route state, or the dry-run answer
 * @throws {ScopeError} when no configured client serves devices:routes
 * @throws {TailscaleError} DEVICE_ID_INVALID or ROUTES_INVALID on bad input
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function approve(deviceId, prefixes, options = {}) {
	if (!Array.isArray(prefixes) || prefixes.some((prefix) => typeof prefix !== "string" || prefix.trim() === "")) {
		throw new TailscaleError(
			"ROUTES_INVALID",
			"devices.routes.approve needs an array of prefix strings (the full enabled list — the POST replaces it)"
		);
	}
	const result = await restRequest({
		method: "POST",
		url: deviceUrl(deviceId, "routes"),
		body: { routes: prefixes },
		access: "write",
		scope: "devices:routes",
		leaf: "devices.routes.approve",
		dryRun: options?.dryRun === true
	});
	if (result.dryRun) return result;
	return {
		advertised: Array.isArray(result.json?.advertisedRoutes) ? result.json.advertisedRoutes : [],
		enabled: Array.isArray(result.json?.enabledRoutes) ? result.json.enabledRoutes : []
	};
}
