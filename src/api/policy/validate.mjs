/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/policy/validate.mjs
 *	@Date: 2026-11-28T04:02:04-08:00 (1795867324)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { TailscaleError } from "../../lib/errors.mjs";
import { validatePolicy } from "../../lib/policy-validate.mjs";

/**
 * @fileoverview `policy.validate(policy)` — validates a policy document
 * against the tailnet without applying it: `POST /api/v2/tailnet/{tailnet}/acl/validate`
 * (the official Go client's PolicyFileResource.Validate,
 * tailscale/tailscale-client-go-v2, **policyfile.go lines 312–323 at
 * f9e92a86**): "The API returns a 200 OK with an empty response body if the
 * tests passed … If we got a non-200 OK **or a non-empty response body**,
 * parse it as an APIError." So a FAILING policy answers **200 with a
 * `{ message, data: [{ user, tests }] }` body** — a failure is an answer, not
 * an exception; the leaf also keeps the 4xx branch for servers that answer
 * the ACL-test rows as an error. The plan's policy.grant writes a "clearly
 * marked block" — a validate first is how the driver keeps a bad block out of
 * the file.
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
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function validate(policy) {
	if (policy === null || (typeof policy !== "object" && typeof policy !== "string")) {
		throw new TailscaleError(
			"POLICY_INVALID",
			"policy.validate needs the policy document (an ACL object, a list of ACL tests, or a HuJSON string)"
		);
	}
	return validatePolicy(policy);
}
