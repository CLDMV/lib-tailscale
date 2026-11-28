/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/devices/tags/set.mjs
 *	@Date: 2026-11-28T04:01:48-08:00 (1795867308)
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
import { TailscaleError } from "../../../lib/errors.mjs";

/**
 * @fileoverview `devices.tags.set(deviceId, tags)` — replaces a device's ACL
 * tags. The official Go client's SetTags (tailscale/tailscale-client-go-v2,
 * devices.go at f9e92a86): `POST /api/v2/device/{id}/tags` with
 * `{ tags: [...] }` — the full tag list (replaces, not merges). Tags are the
 * ACL's addressing currency (`tag:gateway` et al), so this is the write the
 * plan's policy work rides on.
 *
 * The write needs the `devices:core` scope.
 *
 * @param {string} deviceId the device's id
 * @param {string[]} tags the full tag list, each `tag:<name>`
 * @returns {Promise<void>}
 * @throws {ScopeError} when no configured client serves devices:core
 * @throws {TailscaleError} DEVICE_ID_INVALID or TAGS_INVALID on bad input
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function set(deviceId, tags) {
	if (!Array.isArray(tags) || tags.some((tag) => typeof tag !== "string" || tag.trim() === "")) {
		throw new TailscaleError("TAGS_INVALID", "devices.tags.set needs an array of tag strings (the full list — the POST replaces it)");
	}
	await restRequest({
		method: "POST",
		url: deviceUrl(deviceId, "tags"),
		body: { tags },
		access: "write",
		scope: "devices:core",
		leaf: "devices.tags.set"
	});
}
