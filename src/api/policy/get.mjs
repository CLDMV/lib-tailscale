/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/policy/get.mjs
 *	@Date: 2026-11-28T03:57:03-08:00 (1795867023)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../lib/transport/rest.mjs";

/**
 * @fileoverview `policy.get()` — the tailnet's policy file (the ACL document)
 * with its ETag. The official client's PolicyFileResource.Get
 * (tailscale/tailscale-client-go-v2, policyfile.go at f9e92a86): `GET
 * /api/v2/tailnet/{tailnet}/acl` answers the policy JSON document and carries
 * the version in the `ETag` response header; a write that must not clobber a
 * concurrent edit sends that ETag back as `If-Match` — the plan's
 * "the policy file with its ETag ... written with If-Match, refused if the
 * file changed".
 *
 * The read needs the `policy_file:read` scope.
 *
 *   `const { policy, etag } = await ts.policy.get();`
 *   // policy: { acls: [...], tagOwners: {...}, ... }, etag: "abc123"
 *
 * @returns {Promise<{ policy: object|null, etag: string|null }>}
 * @throws {ScopeError} when no configured client serves policy_file:read
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function get() {
	const { json, headers } = await restRequest({
		url: tailnetUrl("acl"),
		access: "read",
		scope: "policy_file:read",
		leaf: "policy.get"
	});
	const etag = headers?.get?.("etag") ?? null;
	return { policy: typeof json === "object" && json !== null ? json : null, etag: etag !== "" ? etag : null };
}
