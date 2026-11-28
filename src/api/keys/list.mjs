/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/keys/list.mjs
 *	@Date: 2026-11-28T04:02:07-08:00 (1795867327)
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
 * @fileoverview `keys.list(options)` — the tailnet's auth keys (and, with
 * `{ all: true }`, keys at every level). The official Go client's
 * KeysResource.List (tailscale/tailscale-client-go-v2, keys.go at f9e92a86):
 * `GET /api/v2/tailnet/{tailnet}/keys` answers `{ keys: [...] }`, and only
 * each key's identifier is populated in the list — fetch one key for its
 * details.
 *
 * The read needs the `auth_keys:read` scope.
 *
 * @param {{ all?: boolean }} [options]
 * @returns {Promise<object[]>} the key list (identifiers only)
 * @throws {ScopeError} when no configured client serves auth_keys:read
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function list(options = {}) {
	const { json } = await restRequest({
		url: tailnetUrl("keys") + (options?.all ? "?all=true" : ""),
		access: "read",
		scope: "auth_keys:read",
		leaf: "keys.list"
	});
	return Array.isArray(json?.keys) ? json.keys : [];
}
