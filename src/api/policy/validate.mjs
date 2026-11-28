/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/policy/validate.mjs
 *	@Date: 2026-11-28T04:02:04-08:00 (1795867324)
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
 * @fileoverview `policy.validate(policy)` — validates a policy document
 * against the tailnet without applying it: `POST /api/v2/tailnet/{tailnet}/acl/validate`
 * (the official Go client's PolicyFileResource.Validate,
 * tailscale/tailscale-client-go-v2, policyfile.go at f9e92a86). A pass answers
 * 200 with an empty body; a failure answers with the ACL-test error body —
 * `{ message, data: [{ user, tests }] }`, one row per failing test's source.
 * The plan's policy.grant writes a "clearly marked block" — a validate first
 * is how the driver keeps a bad block out of the file.
 *
 * The read needs the `policy_file:read` scope.
 *
 *   `await ts.policy.validate(nextPolicy);`   // → { valid: true }
 *   // or { valid: false, failures: [{ user: "tag:gateway", tests: [...] }] }
 *
 * @param {object|string} policy the policy document (an ACL object, a list of
 *   ACL tests, or a HuJSON string — a string is sent with the HuJSON content type)
 * @returns {Promise<{ valid: boolean, failures: Array<{ user?: string, tests?: string[] }> }>}
 * @throws {ScopeError} when no configured client serves policy_file:read
 * @throws {TailscaleError} POLICY_INVALID on a bad policy argument
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer (the ACL-test rows ride in
 *   `failures` only for the 400-class ACL-test answers)
 */
export default async function validate(policy) {
	if (typeof policy !== "object" && typeof policy !== "string") {
		throw new TailscaleError(
			"POLICY_INVALID",
			"policy.validate needs the policy document (an ACL object, a list of ACL tests, or a HuJSON string)"
		);
	}
	try {
		await restRequest({
			method: "POST",
			url: tailnetUrl("acl", "validate"),
			body: policy,
			contentType: typeof policy === "string" ? "application/hujson" : "application/json",
			access: "read",
			scope: "policy_file:read",
			leaf: "policy.validate"
		});
		return { valid: true, failures: [] };
	} catch (error) {
		// A failing ACL test is an answer, not an exception: a 400-class answer
		// carrying the ACL-test rows (message + data[{user, tests}]) comes back
		// as { valid: false, failures }. Everything else rethrows.
		const rows = Array.isArray(error?.body?.data) ? error.body.data : null;
		if (error?.code === "REST_ERROR" && error?.status >= 400 && error?.status < 500 && rows) {
			return { valid: false, failures: rows };
		}
		throw error;
	}
}
