/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/policy/set.mjs
 *	@Date: 2026-11-28T03:59:09-08:00 (1795867149)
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
import { TailscaleError } from "../../lib/errors.mjs";

/**
 * @fileoverview `policy.set(policy, options)` — replaces the tailnet's policy
 * file (the ACL document). The official client's PolicyFileResource.Set
 * (tailscale/tailscale-client-go-v2, policyfile.go at f9e92a86): `POST
 * /api/v2/tailnet/{tailnet}/acl`, the policy document as the body; an `etag`
 * option rides in an `If-Match` request header (quoted, the same way the
 * official client quotes it) so a write against a stale read is refused with
 * HTTP 412 — the plan's "a clearly marked block, written with If-Match,
 * refused if the file changed" (`policy.grant`). The answer carries the
 * updated document and its new ETag.
 *
 * The write needs the `policy_file` scope.
 *
 *   `const { policy, etag } = await ts.policy.get();`
 *   `const next = await ts.policy.set(nextPolicy, { ifMatch: etag });`
 *   // { policy: {...}, etag: "def456" }
 *
 * @param {object|string} policy the policy document (an ACL object or a
 *   HuJSON string — a string is sent with the HuJSON content type)
 * @param {{ ifMatch?: string }} [options] the ETag from the policy.get() read
 * @returns {Promise<{ policy: object|null, etag: string|null }>} the document
 *   as the API now has it, with its new ETag
 * @throws {ScopeError} when no configured client serves policy_file
 * @throws {TailscaleError} POLICY_INVALID on a bad policy argument
 * @throws {PolicyConflictError} POLICY_ETAG_MISMATCH when the ETag no longer matches
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function set(policy, options = {}) {
	if (typeof policy !== "object" && typeof policy !== "string") {
		throw new TailscaleError("POLICY_INVALID", "policy.set needs the policy document (an ACL object or a HuJSON string)");
	}
	const ifMatch = typeof options?.ifMatch === "string" && options.ifMatch !== "" ? options.ifMatch : null;
	const { json, headers } = await restRequest({
		method: "POST",
		url: tailnetUrl("acl"),
		body: policy,
		contentType: typeof policy === "string" ? "application/hujson" : "application/json",
		headers: ifMatch ? { "If-Match": JSON.stringify(ifMatch.replace(/^"|"$/g, "")) } : undefined,
		access: "write",
		scope: "policy_file",
		leaf: "policy.set"
	});
	const etag = headers?.get?.("etag") ?? null;
	return { policy: typeof json === "object" && json !== null ? json : null, etag: etag !== "" ? etag : null };
}
