/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/transport/rest.mjs
 *	@Date: 2026-11-28T03:58:43-08:00 (1795867123)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T04:55:00-08:00 (1795947300)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { context, self, instanceID } from "@cldmv/slothlet/runtime";
import { ApiError, PolicyConflictError, TailscaleError, isTailscaleError } from "../errors.mjs";
import { transportsFor } from "#registry";
import { withTimeout } from "../timeout.mjs";

/**
 * @fileoverview The REST request path against the official Tailscale API
 * (api.tailscale.com, /api/v2/...). Endpoint paths and JSON shapes are
 * grounded in the official Go client (tailscale/tailscale-client-go-v2 at
 * f9e92a86; client/tailscale/{devices,dns,routes,policyfile}.go in
 * tailscale/tailscale at d486755f) and Tailscale's published scope table.
 *
 * Every call names a ROUTE-TABLE LEAF — the per-instance transport closure
 * (src/lib/auth-client.mjs, reached through the module-private `#registry`)
 * decides the method, the path, the scope and the dry-run gate from its own
 * route table; nothing here can name a URL, a method, a scope or an access
 * class, and the registry is keyed by slothlet's runtime instanceID, which
 * the context does not carry (the r2 review's MA-1). The closure picks the
 * client by access class, asserts the scope before any request (the token
 * exchange included), exchanges or refreshes the bearer token, adds the
 * Authorization header, and builds the URL on the configured API base itself.
 * The credentials and the token cache live in that registered closure; this
 * module never sees one, and the composed context exposes neither.
 *
 * A `{ dryRun: true }` request is answered by the closure itself — the plan
 * is `{ dryRun: true, method, path, body, headers }`, exactly what would have
 * been sent, without the Authorization header, and nothing goes to the wire.
 */

/**
 * The composed instance's runtime instanceID. `self.slothlet.instanceID` is
 * the plain string inside a leaf call; the runtime export is a Proxy that
 * stringifies to the same id (its toString trap answers the current context's
 * instanceID) and still resolves under a caller's `context.run(...)` envelope,
 * where `self` is unbound.
 * @returns {string}
 */
function instanceKey() {
	try {
		const id = self.slothlet.instanceID;
		if (typeof id === "string" && id !== "") return id;
	} catch {
		/* self is in-call-only — fall through to the runtime export */
	}
	const id = instanceID;
	return typeof id === "string" ? id : String(id);
}

/**
 * Sends one REST call through the instance's registered transport closure and
 * returns the parsed body plus response headers.
 * @param {{
 *   route: string,
 *   id?: string,
 *   fields?: string,
 *   all?: boolean,
 *   body?: unknown,
 *   contentType?: string,
 *   headers?: Record<string,string>,
 *   dryRun?: boolean,
 * }} request `route` names the closure's route-table entry; everything else
 *   is route args. No URL, no method, no scope, no access class — the closure
 *   owns all four.
 * @returns {Promise<{ status: number, headers: Headers, json: any } | { dryRun: true, method: string, path: string, body: unknown, headers: object }>}
 * @throws {ScopeError} when the configured client(s) lack the route's scope
 * @throws {TailscaleError} TRANSPORT_UNAVAILABLE when the instance has no registered
 *   transport, ROUTE_REFUSED on an unknown route name
 * @throws {AuthError} when the token exchange fails
 * @throws {PolicyConflictError} on a 412 (ETag mismatch on a policy-file write)
 * @throws {ApiError} on any other non-2xx answer
 */
export async function restRequest(request) {
	const registered = transportsFor(instanceKey());
	const transport = registered?.rest?.call ?? null;
	if (!transport) {
		throw new TailscaleError(
			"TRANSPORT_UNAVAILABLE",
			`${request.route}: the instance's REST transport is not registered (compose through createTailscale)`
		);
	}
	let response;
	try {
		response = await transport(request.route, request);
	} catch (cause) {
		// The closure's own errors are typed (the scope refusal, the token
		// exchange, the route and id-slot refusals) — rethrow them untouched.
		// A ScopeError rebranded as REST_REQUEST_FAILED was the r3 review's S-B.
		// The body read timing out and anything else is a network failure.
		if (isTailscaleError(cause) || cause?.name === "ScopeError") throw cause;
		throw new ApiError("REST_REQUEST_FAILED", `${request.route}: the request to the API failed (network error or timeout)`, 0);
	}
	if (response?.dryRun === true) return response;
	let text;
	try {
		text = await withTimeout(response.text(), context.tailscale.timeoutMs);
	} catch {
		throw new ApiError("REST_REQUEST_FAILED", `${request.route}: the response body could not be read (network error or timeout)`, 0);
	}
	let json = null;
	if (text.trim() !== "") {
		try {
			json = JSON.parse(text);
		} catch {
			json = null;
		}
	}
	if (!response.ok) {
		const message = typeof json?.message === "string" && json.message !== "" ? json.message : `the API answered ${response.status}`;
		if (response.status === 401) {
			throw new ApiError("REST_UNAUTHORIZED", `${request.route}: ${message}`, 401, json);
		}
		if (response.status === 412) {
			throw new PolicyConflictError("POLICY_ETAG_MISMATCH", `${request.route}: ${message}`, 412, json);
		}
		throw new ApiError("REST_ERROR", `${request.route}: ${message}`, response.status, json);
	}
	return { status: response.status, headers: response.headers, json };
}
