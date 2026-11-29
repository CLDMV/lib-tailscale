/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/transport/local.mjs
 *	@Date: 2026-11-28T03:58:48-08:00 (1795867128)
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
import { LocalError, TailscaleError, isTailscaleError } from "../errors.mjs";
import { transportsFor } from "#registry";
import { withTimeout } from "../timeout.mjs";

// The constants live in lib/localapi-paths.mjs (runtime-free — it sits in the
// entry's static require(esm) graph); re-exported for the closure and readers.
export { LOCALAPI_ALLOWED_PATHS, LOCAL_API_HOST } from "../localapi-paths.mjs";

/**
 * @fileoverview The LocalAPI request path — tailscaled's local control API
 * over its Unix socket. Grounded in tailscaled's own local client
 * (tailscale/tailscale, client/local/local.go and ipn/localapi/localapi.go):
 *
 *   - URLs are of the form `http://local-tailscaled.sock/localapi/v0/<path>`
 *     (the `local-tailscaled.sock` host is tailscaled's own LocalAPI URL host,
 *     apitype.LocalAPIHost); the actual transport is the Unix-socket fetch the
 *     consumer injects via `localApi.fetch`, bound to the tailscaled socket
 *     (e.g. /var/run/tailscale/tailscaled.socket);
 *   - `GET /localapi/v0/status[?peers=false]` answers the ipnstate.Status JSON
 *     (ipn/ipnstate.go); the peers map is omitted by default — the driver
 *     consumes the node's own state, and the peers map is large;
 *   - `GET /localapi/v0/prefs` answers the ipn.Prefs JSON (ipn/prefs.go);
 *   - `PATCH /localapi/v0/prefs` applies a MaskedPrefs update (each patched
 *     field plus its `<Field>Set` flag) and answers the updated ipn.Prefs;
 *   - `POST /localapi/v0/check-prefs` validates a prefs document without
 *     applying it, answering `{ error: string }` (localapi.go serveCheckPrefs —
 *     the dry-run validator for local.prefs.patch);
 *   - `GET /localapi/v0/check-ip-forwarding` answers `{ Warning: string }` —
 *     an empty warning means the node's IP forwarding is in order;
 *   - `GET /localapi/v0/dns-query?name=&type=` answers
 *     `{ Bytes: <base64 wire response>, Resolvers: [...] }` — what tailscaled's
 *     resolver answers for a name (apitype.DNSQueryResponse).
 *
 * The LocalAPI is local-trust: it has no OAuth client and no scopes. It is
 * gated on configuration only — the localApi config must be present, and the
 * OS-level tailscaled operator step (the plan's G3) is the consumer's deploy
 * concern. Every call names a ROUTE-TABLE LEAF: the per-instance transport
 * closure (src/lib/auth-client.mjs, reached through the module-private
 * `#registry`) owns the method, the path and the query — the lifecycle and
 * debug paths (logout, reset-auth, shutdown, ...) have no route-table entry
 * and are unreachable from the library, and a caller can never name a URL or
 * a method (the r2 review's MA-1, LocalAPI side).
 */

/**
 * The composed instance's runtime instanceID (see lib/transport/rest.mjs).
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
 * Sends one LocalAPI call through the instance's registered transport closure.
 * A `{ dryRun: true }` request is answered by the closure itself — what would
 * be sent, and nothing goes out.
 * @param {{
 *   route: string,
 *   peers?: boolean,
 *   addr?: string,
 *   name?: string,
 *   type?: string,
 *   body?: unknown,
 *   dryRun?: boolean,
 * }} request `route` names the closure's route-table entry; everything else
 *   is route args. No URL, no method, no segments — the closure owns all three.
 * @returns {Promise<{ status: number, headers: Headers, json: any, text: string } | { dryRun: true, method: string, path: string, body: unknown, headers: object }>}
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, or LOCALAPI_ERROR
 * @throws {TailscaleError} TRANSPORT_UNAVAILABLE when the instance has no registered transport
 */
export async function localRequest(request) {
	const settings = context.tailscale;
	if (!settings.localApiConfigured) {
		throw new LocalError(
			"LOCALAPI_NOT_CONFIGURED",
			"the LocalAPI leaves need localApi: { fetch, socket? } in createTailscale — the fetch must be a Unix-socket fetch bound to the tailscaled socket"
		);
	}
	const localCall = transportsFor(instanceKey())?.local?.localCall ?? null;
	if (!localCall) {
		throw new TailscaleError(
			"TRANSPORT_UNAVAILABLE",
			`${request.route}: the instance's LocalAPI transport is not registered (compose through createTailscale)`
		);
	}
	let response;
	try {
		response = await localCall(request.route, request);
	} catch (cause) {
		// The closure's own errors are typed (the route refusal, the userinfo
		// guard) — rethrow them untouched; everything else is a socket failure.
		if (isTailscaleError(cause)) throw cause;
		if (cause?.name === "TimeoutError") {
			throw new LocalError("LOCALAPI_REQUEST_FAILED", `${request.route}: the LocalAPI request timed out`);
		}
		throw new LocalError("LOCALAPI_REQUEST_FAILED", `${request.route}: the LocalAPI request failed (socket error or timeout)`);
	}
	if (response?.dryRun === true) return response;
	let text;
	try {
		text = await withTimeout(response.text(), settings.timeoutMs);
	} catch {
		throw new LocalError("LOCALAPI_REQUEST_FAILED", `${request.route}: the LocalAPI response body could not be read (timeout)`);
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
		// tailscaled answers errors as plain-text bodies with a 4xx/5xx status;
		// the body is a human message, not JSON.
		const message =
			typeof json?.error === "string"
				? json.error
				: text.trim() !== ""
					? text.trim().slice(0, 200)
					: `the LocalAPI answered ${response.status}`;
		throw new LocalError("LOCALAPI_ERROR", `${request.route}: ${message}`);
	}
	return { status: response.status, headers: response.headers, json, text };
}
