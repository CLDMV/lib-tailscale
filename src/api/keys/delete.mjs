/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/keys/delete.mjs
 *	@Date: 2026-11-28T04:02:13-08:00 (1795867333)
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
import { TailscaleError } from "../../lib/errors.mjs";

/**
 * @fileoverview `keys.delete(keyId)` — deletes an auth key. The official Go
 * client's KeysResource.Delete (tailscale/tailscale-client-go-v2, keys.go at
 * f9e92a86): `DELETE /api/v2/tailnet/{tailnet}/keys/{keyId}`.
 *
 * The write needs the `auth_keys` scope.
 *
 * @param {string} keyId the key's id
 * @returns {Promise<void>}
 * @throws {ScopeError} when no configured client serves auth_keys
 * @throws {TailscaleError} KEY_ID_INVALID on a bad id
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function del(keyId) {
	if (typeof keyId !== "string" || keyId.trim() === "" || keyId.includes("/")) {
		throw new TailscaleError("KEY_ID_INVALID", `keys.delete needs a key id without a slash, got ${JSON.stringify(keyId)}`);
	}
	await restRequest({
		method: "DELETE",
		url: tailnetUrl("keys", keyId),
		access: "write",
		scope: "auth_keys",
		leaf: "keys.delete"
	});
}
