/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/devices/key/set.mjs
 *	@Date: 2026-11-28T04:05:05-08:00 (1795867505)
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
 * @fileoverview `devices.key.set(deviceId, { keyExpiryDisabled })` — sets the
 * properties of a device's key: whether the key ever expires. The official Go
 * client's SetKey (tailscale/tailscale-client-go-v2, devices.go at f9e92a86):
 * `POST /api/v2/device/{id}/key` with `{ keyExpiryDisabled: bool }`. The
 * current state reads off the device document (`keyExpiryDisabled`, `expires`
 * — the "expiry and key state" of the driver's device report).
 *
 * The write needs the `devices:core` scope.
 *
 * @param {string} deviceId the device's id
 * @param {{ keyExpiryDisabled?: boolean }} key the key properties to set
 * @param {{ dryRun?: boolean }} [options] `dryRun: true` validates and returns
 *   what would be sent — `{ dryRun: true, method, path, body, headers }` — and
 *   sends no write
 * @returns {Promise<void | { dryRun: true, method: string, path: string, body: unknown, headers: object }>}
 * @throws {ScopeError} when no configured client serves devices:core
 * @throws {TailscaleError} DEVICE_ID_INVALID or KEY_INVALID on bad input
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function set(deviceId, key = {}, options = {}) {
	if (typeof key !== "object" || key === null || typeof key.keyExpiryDisabled !== "boolean") {
		throw new TailscaleError("KEY_INVALID", "devices.key.set needs { keyExpiryDisabled: boolean }");
	}
	const result = await restRequest({
		method: "POST",
		url: deviceUrl(deviceId, "key"),
		body: { keyExpiryDisabled: key.keyExpiryDisabled },
		access: "write",
		scope: "devices:core",
		leaf: "devices.key.set",
		dryRun: options?.dryRun === true
	});
	if (result.dryRun) return result;
}
