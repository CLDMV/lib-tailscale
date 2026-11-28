/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/policy/set.mjs
 *	@Date: 2026-11-28T03:59:09-08:00 (1795867149)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../lib/transport/rest.mjs";
import { TailscaleError } from "../../lib/errors.mjs";
import { validatePolicy } from "../../lib/policy-validate.mjs";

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
 * With `{ dryRun: true }` the leaf validates the document through the
 * read-only `POST /acl/validate` server validator (no mutation — the
 * orchestrator's r2 decision) and answers what would have been sent; the
 * `POST /acl` write itself does not go out.
 *
 * The write needs the `policy_file` scope.
 *
 *   `const { policy, etag } = await ts.policy.get();`
 *   `const next = await ts.policy.set(nextPolicy, { ifMatch: etag });`
 *   // { policy: {...}, etag: "def456" }
 *
 * @param {object|string} policy the policy document (an ACL object or a
 *   HuJSON string — a string is sent with the HuJSON content type)
 * @param {{ ifMatch?: string, dryRun?: boolean }} [options] the ETag from the
 *   policy.get() read; `dryRun: true` validates and returns what would be sent
 * @returns {Promise<{ policy: object|null, etag: string|null } | { dryRun: true, method: string, path: string, body: unknown, headers: object }>} the document
 *   as the API now has it, with its new ETag — or the dry-run answer
 * @throws {ScopeError} when no configured client serves policy_file
 * @throws {TailscaleError} POLICY_INVALID on a bad policy argument
 * @throws {PolicyConflictError} POLICY_ETAG_MISMATCH when the ETag no longer matches
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function set(policy, options = {}) {
	if (policy === null || (typeof policy !== "object" && typeof policy !== "string")) {
		throw new TailscaleError("POLICY_INVALID", "policy.set needs the policy document (an ACL object or a HuJSON string)");
	}
	const ifMatch = typeof options?.ifMatch === "string" && options.ifMatch !== "" ? options.ifMatch : null;
	if (options?.dryRun === true) {
		// The read-only server validator — POST /acl/validate checks the
		// document without mutating anything.
		await validatePolicy(policy);
		return restRequest({
			method: "POST",
			url: tailnetUrl("acl"),
			body: policy,
			contentType: typeof policy === "string" ? "application/hujson" : "application/json",
			headers: ifMatch ? { "If-Match": JSON.stringify(ifMatch.replace(/^"|"$/g, "")) } : undefined,
			access: "write",
			scope: "policy_file",
			leaf: "policy.set",
			dryRun: true
		});
	}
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
