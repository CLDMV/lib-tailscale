/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/devices/rename.mjs
 *	@Date: 2026-11-28T04:01:44-08:00 (1795867304)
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
import { TailscaleError } from "../../lib/errors.mjs";

/**
 * @fileoverview `devices.rename(deviceId, name)` — renames a device in the
 * tailnet (the plan's machines work: the shared-in naming, the rename/hide).
 * The official Go client's SetName (tailscale/tailscale-client-go-v2,
 * devices.go at f9e92a86): `POST /api/v2/device/{id}/name` with `{ name }`.
 *
 * The leaf is `rename` (not `name.set`) deliberately: slothlet's wrappers
 * answer `name` themselves (a callable namespace's own `name` is a locked
 * function property — WRAPPER_ANSWERED_PROPS), so a folder named `name`
 * reads back the wrapper's own name string and breaks composition.
 *
 * The write needs the `devices:core` scope.
 *
 * @param {string} deviceId the device's id
 * @param {string} name the new device name
 * @param {{ dryRun?: boolean }} [options] `dryRun: true` validates and returns
 *   what would be sent — `{ dryRun: true, method, path, body, headers }` — and
 *   sends no write
 * @returns {Promise<void | { dryRun: true, method: string, path: string, body: unknown, headers: object }>}
 * @throws {ScopeError} when no configured client serves devices:core
 * @throws {TailscaleError} DEVICE_ID_INVALID or DEVICE_NAME_INVALID on bad input
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function rename(deviceId, name, options = {}) {
	if (typeof name !== "string" || name.trim() === "") {
		throw new TailscaleError("DEVICE_NAME_INVALID", "devices.rename needs a non-empty device name");
	}
	const result = await restRequest({
		method: "POST",
		url: deviceUrl(deviceId, "name"),
		body: { name: name.trim() },
		access: "write",
		scope: "devices:core",
		leaf: "devices.rename",
		dryRun: options?.dryRun === true
	});
	if (result.dryRun) return result;
}
