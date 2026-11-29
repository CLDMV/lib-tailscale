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

import { context } from "@cldmv/slothlet/runtime";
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
 * decides the method, the path, the scope, the headers and the dry-run gate
 * from its own route table; nothing here can name a URL, a method, a scope or
 * an access class. The registry is keyed on the per-instance context handle
 * the factory places at `context.tailscale.handle` — `===` itself across
 * reload(), reload({keepInstanceID:true}) and restart(), so no instance id is
 * read or parsed anywhere (the r3 review's M-1). The closure picks the client
 * by access class, asserts the scope before any request (the token exchange
 * included), exchanges or refreshes the bearer token, adds the Authorization
 * header, and builds the URL on the configured API base itself. The
 * credentials and the token cache live in that bound closure; this module
 * never sees one, and the composed context exposes neither.
 *
 * A `{ dryRun: true }` request is answered by the closure itself — the plan
 * is `{ dryRun: true, method, path, body, headers }`, exactly what would have
 * been sent, without the Authorization header, and nothing goes to the wire.
 */

/**
 * The composed instance's registry handle, read off the ambient context. A
 * run()/scope() envelope deep-clones the context (slothlet #408) but keeps
 * FUNCTIONS by reference, so the handle is `===` itself inside any envelope.
 * Outside any slothlet context the ambient context is unresolvable — the
 * same fail-closed answer as a missing binding.
 * @returns {Function|object|undefined}
 */
function instanceHandle() {
	try {
		return context.tailscale?.handle;
	} catch {
		return undefined;
	}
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
 *   ifMatch?: string,
 *   dryRun?: boolean,
 * }} request `route` names the closure's route-table entry; everything else
 *   is route args. No URL, no method, no scope, no access class, no caller
 *   header — the closure owns all of them (review S-1: the If-Match for the
 *   policy write rides `ifMatch`, and the content type is fixed by the
 *   body's type).
 * @returns {Promise<{ status: number, headers: Headers, json: any } | { dryRun: true, method: string, path: string, body: unknown, headers: object }>}
 * @throws {ScopeError} when the configured client(s) lack the route's scope
 * @throws {TailscaleError} TRANSPORT_UNAVAILABLE when the instance has no bound
 *   transport, ROUTE_REFUSED on an unknown route name
 * @throws {AuthError} when the token exchange fails
 * @throws {PolicyConflictError} on a 412 (ETag mismatch on a policy-file write)
 * @throws {ApiError} on any other non-2xx answer
 */
export async function restRequest(request) {
	const registered = transportsFor(instanceHandle());
	const transport = registered?.call ?? null;
	if (!transport) {
		throw new TailscaleError(
			"TRANSPORT_UNAVAILABLE",
			`${request.route}: the instance's REST transport is not bound (compose through createTailscale)`
		);
	}
	let response;
	try {
		response = await transport(request.route, request);
	} catch (cause) {
		// The closure's own errors are typed (the scope refusal — whose
		// rebranding as REST_REQUEST_FAILED was the r3 review's S-B — the token
		// exchange, the route and id-slot refusals) and all carry the library
		// brand, so the brand check rethrows them untouched. Anything else is a
		// network failure.
		if (isTailscaleError(cause)) throw cause;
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
