/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/keys/create.mjs
 *	@Date: 2026-11-28T04:02:11-08:00 (1795867331)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../lib/transport/rest.mjs";
import { TailscaleError } from "../../lib/errors.mjs";

/**
 * @fileoverview `keys.create(key)` — creates an auth key. The official Go
 * client's KeysResource.Create (tailscale/tailscale-client-go-v2, keys.go at
 * f9e92a86): `POST /api/v2/tailnet/{tailnet}/keys` with the CreateKeyRequest
 * shape — `{ capabilities: { devices: { create: { reusable, ephemeral, tags,
 * preauthorized } } }, expirySeconds, description }`. The answer carries the
 * key material (`key`) once — it is a credential and is not logged anywhere;
 * the caller that needs it uses it immediately (the plan's deploy flow minting
 * a node key).
 *
 * The write needs the `auth_keys` scope. (Tailscale's rule: an OAuth client
 * creating auth keys must itself carry tags, and the created key's tags must
 * match or be owned by the client's — the server enforces it.)
 *
 * @param {{
 *   reusable?: boolean,
 *   ephemeral?: boolean,
 *   preauthorized?: boolean,
 *   tags?: string[],
 *   expirySeconds?: number,
 *   description?: string,
 * }} key
 * @param {{ dryRun?: boolean }} [options] `dryRun: true` validates and returns
 *   what would be sent — `{ dryRun: true, method, path, body, headers }` — and
 *   sends no write; no key is minted, so the answer carries no key material
 * @returns {Promise<object | { dryRun: true, method: string, path: string, body: unknown, headers: object }>} the created key document (id, key, created, ...), or the dry-run answer
 * @throws {ScopeError} when no configured client serves auth_keys
 * @throws {TailscaleError} KEY_INVALID on bad input
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function create(key = {}, options = {}) {
	if (typeof key !== "object" || key === null) {
		throw new TailscaleError("KEY_INVALID", "keys.create needs a key description object");
	}
	if (key.tags !== undefined && (!Array.isArray(key.tags) || key.tags.some((tag) => typeof tag !== "string"))) {
		throw new TailscaleError("KEY_INVALID", "keys.create needs tags as an array of tag strings when given");
	}
	const body = {
		capabilities: {
			devices: {
				create: {
					reusable: key.reusable === true,
					ephemeral: key.ephemeral === true,
					preauthorized: key.preauthorized === true,
					tags: Array.isArray(key.tags) ? key.tags : []
				}
			}
		},
		expirySeconds: Number.isFinite(key.expirySeconds) ? key.expirySeconds : undefined,
		description: typeof key.description === "string" ? key.description : undefined
	};
	const result = await restRequest({
		method: "POST",
		url: tailnetUrl("keys"),
		body,
		access: "write",
		scope: "auth_keys",
		leaf: "keys.create",
		dryRun: options?.dryRun === true
	});
	if (result.dryRun) return result;
	return result.json ?? {};
}
