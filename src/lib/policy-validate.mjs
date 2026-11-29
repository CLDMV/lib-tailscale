/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/policy-validate.mjs
 *	@Date: 2026-11-28T15:03:32-08:00 (1795907012)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { restRequest } from "./transport/rest.mjs";

/**
 * @fileoverview The policy-validation core, shared by the `policy.validate`
 * leaf and `policy.set`'s dry run. Grounded in the official Go client's
 * PolicyFileResource.Validate (tailscale/tailscale-client-go-v2, policyfile.go
 * lines 312–323 at f9e92a86): "The API returns a 200 OK with an empty response
 * body if the tests passed … If we got a non-200 OK **or a non-empty response
 * body**, parse it as an APIError" — so a FAILING policy answers **200 with a
 * `{ message, data }` body**, not a 4xx. A failure is an answer, not an
 * exception; the 4xx branch stays for servers that still answer the
 * ACL-test rows that way.
 */

/**
 * Validates a policy document against the tailnet without applying it.
 * @param {object|string} policy the policy document (an ACL object, a list of
 *   ACL tests, or a HuJSON string — a string is sent with the HuJSON content type)
 * @returns {Promise<{ valid: boolean, failures: Array }>}
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export async function validatePolicy(policy) {
	try {
		const { json } = await restRequest({
			route: "policy.validate",
			body: policy,
			contentType: typeof policy === "string" ? "application/hujson" : "application/json"
		});
		// The 200 rule, picked once: ANY non-empty body on a 200 is a failure
		// answer — the APIError shape with the ACL-test rows riding in `data`
		// (the official Go client treats a non-empty 200 body the same way: an
		// empty body passes, a body that parses means the tests failed). A 200
		// is only "valid" when the body is empty.
		if (json) {
			const failures = Array.isArray(json.data) ? json.data : [];
			return { valid: false, failures };
		}
		return { valid: true, failures: [] };
	} catch (error) {
		// A 400-class answer carrying the ACL-test rows (message +
		// data[{user, tests}]) is also a failure answer; everything else rethrows.
		const rows = Array.isArray(error?.body?.data) ? error.body.data : null;
		if (error?.code === "REST_ERROR" && error?.status >= 400 && error?.status < 500 && rows) {
			return { valid: false, failures: rows };
		}
		throw error;
	}
}
