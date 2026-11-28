/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/transport/rest.mjs
 *	@Date: 2026-11-28T03:58:43-08:00 (1795867123)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { context } from "@cldmv/slothlet/runtime";
import { ApiError, PolicyConflictError, TailscaleError } from "../errors.mjs";
import { transportsFor } from "../registry.mjs";
import { withTimeout } from "../timeout.mjs";
import { assertScope } from "../scopes.mjs";

/**
 * @fileoverview The REST request path against the official Tailscale API
 * (api.tailscale.com, /api/v2/...). Endpoint paths and JSON shapes are
 * grounded in the official Go client (tailscale/tailscale-client-go-v2 at
 * f9e92a86; client/tailscale/{devices,dns,routes,policyfile}.go in
 * tailscale/tailscale at d486755f) and Tailscale's published scope table.
 *
 * Every call: assert the leaf's scope against the configured clients' declared
 * scopes (typed ScopeError before any request when unserved), then send
 * through the per-instance transport registered in lib/registry.mjs — which
 * picks the client by access class (read leaves the primary client, write
 * leaves the separate write client when one is configured), exchanges or
 * refreshes the bearer token, adds the Authorization header, and refuses any
 * URL off the configured API base's /api/v2/ surface. The credentials and the
 * token cache live in that registered closure; this module never sees one, and
 * the composed context exposes neither.
 *
 * A `{ dryRun: true }` request stops after the scope assertion and body build:
 * the answer is `{ dryRun: true, method, path, body, headers }` — exactly what
 * would have been sent, without the Authorization header, and nothing goes to
 * the wire.
 */

/**
 * Builds an /api/v2 URL, path-escaping every element.
 * @param {...(string|number)} segments
 * @returns {string} the absolute URL
 */
export function apiUrl(...segments) {
	const settings = context.tailscale;
	const path = segments.map((segment) => encodeURIComponent(String(segment))).join("/");
	return `${settings.apiBase}/api/v2/${path}`;
}

/**
 * Builds a tailnet-scoped URL: /api/v2/tailnet/{tailnet}/...
 * @param {...(string|number)} segments path elements after the tailnet
 * @returns {string}
 */
export function tailnetUrl(...segments) {
	const settings = context.tailscale;
	return apiUrl("tailnet", settings.tailnet, ...segments);
}

/**
 * Builds a device-scoped URL: /api/v2/device/{id}/...
 * @param {string} deviceId
 * @param {...(string|number)} segments path elements after the device id
 * @returns {string}
 */
export function deviceUrl(deviceId, ...segments) {
	if (typeof deviceId !== "string" || deviceId.trim() === "" || deviceId.includes("/")) {
		throw new TailscaleError("DEVICE_ID_INVALID", `a device id is required and must not contain a slash, got ${JSON.stringify(deviceId)}`);
	}
	return apiUrl("device", deviceId, ...segments);
}

/**
 * Sends one REST call and returns the parsed body plus response headers.
 * @param {{
 *   method?: string,
 *   url: string,
 *   access: "read"|"write",
 *   scope: string,
 *   leaf: string,
 *   body?: unknown,
 *   contentType?: string,
 *   headers?: Record<string,string>,
 *   dryRun?: boolean,
 * }} request
 * @returns {Promise<{ status: number, headers: Headers, json: any } | { dryRun: true, method: string, path: string, body: unknown, headers: object }>}
 * @throws {ScopeError} when the configured client(s) lack the required scope
 * @throws {TailscaleError} TRANSPORT_UNAVAILABLE when the instance has no registered transport
 * @throws {AuthError} when the token exchange fails
 * @throws {PolicyConflictError} on a 412 (ETag mismatch on a policy-file write)
 * @throws {ApiError} on any other non-2xx answer
 */
export async function restRequest(request) {
	const settings = context.tailscale;
	assertScope(request.access, request.scope, request.leaf);
	const method = (request.method ?? "GET").toUpperCase();
	const headers = {
		"Accept": "application/json",
		"User-Agent": settings.userAgent,
		...(request.body !== undefined ? { "Content-Type": request.contentType ?? "application/json" } : {}),
		...(request.headers ?? {})
	};
	if (request.dryRun) {
		const target = new URL(request.url);
		return { dryRun: true, method, path: `${target.pathname}${target.search}`, body: request.body, headers };
	}
	const init = {
		method,
		headers,
		body: request.body === undefined ? undefined : typeof request.body === "string" ? request.body : JSON.stringify(request.body)
	};
	const transport = transportsFor(settings.instance)?.rest ?? null;
	if (!transport) {
		throw new TailscaleError(
			"TRANSPORT_UNAVAILABLE",
			`${request.leaf}: the instance's REST transport is not registered (compose through createTailscale)`
		);
	}
	let response;
	try {
		response = await transport(request.url, init, request.access, request.scope);
	} catch (cause) {
		// The transport closure's own errors are AuthErrors (the token exchange)
		// and refusals (REST_URL_REFUSED); rethrow them untouched. The body read
		// timing out and anything else is a network failure.
		if (cause?.name === "AuthError" || cause?.code === "REST_URL_REFUSED") throw cause;
		if (cause?.code === "AUTH_TOKEN_EXCHANGE_FAILED" || cause?.code === "AUTH_TOKEN_REJECTED") throw cause;
		throw new ApiError("REST_REQUEST_FAILED", `${request.leaf}: the request to the API failed (network error or timeout)`, 0);
	}
	let text;
	try {
		text = await withTimeout(response.text(), settings.timeoutMs);
	} catch {
		throw new ApiError("REST_REQUEST_FAILED", `${request.leaf}: the response body could not be read (network error or timeout)`, 0);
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
			throw new ApiError("REST_UNAUTHORIZED", `${request.leaf}: ${message}`, 401, json);
		}
		if (response.status === 412) {
			throw new PolicyConflictError("POLICY_ETAG_MISMATCH", `${request.leaf}: ${message}`, 412, json);
		}
		throw new ApiError("REST_ERROR", `${request.leaf}: ${message}`, response.status, json);
	}
	return { status: response.status, headers: response.headers, json };
}
