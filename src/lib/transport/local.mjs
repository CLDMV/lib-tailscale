/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/transport/local.mjs
 *	@Date: 2026-11-28T03:58:48-08:00 (1795867128)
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
import { LocalError, TailscaleError } from "../errors.mjs";
import { LOCALAPI_ALLOWED_PATHS, LOCAL_API_HOST } from "../localapi-paths.mjs";
import { transportsFor } from "../registry.mjs";
import { withTimeout } from "../timeout.mjs";

// The constants live in lib/localapi-paths.mjs (runtime-free — it sits in the
// entry's static require(esm) graph); re-exported for the closure and readers.
export { LOCALAPI_ALLOWED_PATHS, LOCAL_API_HOST };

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
 * concern. The transport closure (lib/auth-client.mjs) additionally refuses
 * every path outside LOCALAPI_ALLOWED_PATHS, so the LocalAPI lifecycle paths
 * (logout, reset-auth, shutdown, ...) are unreachable from the library.
 */

/**
 * Builds a LocalAPI URL.
 * @param {...string} segments path elements under /localapi/v0/
 * @returns {string}
 */
export function localUrl(...segments) {
	return `http://${LOCAL_API_HOST}/localapi/v0/${segments.join("/")}`;
}

/**
 * The instance's LocalAPI transport closure, or null when none is registered.
 * @returns {((url: string, init: object) => Promise<Response>)|null}
 */
function localFetchFor() {
	return transportsFor(context.tailscale.instance)?.localFetch ?? null;
}

/**
 * Sends one LocalAPI call. A `{ dryRun: true }` request validates and returns
 * what would be sent, and sends nothing.
 * @param {{
 *   method?: string,
 *   segments: string[],
 *   query?: string,
 *   body?: unknown,
 *   leaf: string,
 *   dryRun?: boolean,
 * }} request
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
	const localFetch = localFetchFor();
	if (!localFetch) {
		throw new TailscaleError(
			"TRANSPORT_UNAVAILABLE",
			`${request.leaf}: the instance's LocalAPI transport is not registered (compose through createTailscale)`
		);
	}
	const method = (request.method ?? "GET").toUpperCase();
	const url = localUrl(...request.segments) + (request.query ? `?${request.query}` : "");
	const headers = {
		"Accept": "application/json",
		"User-Agent": settings.userAgent,
		...(request.body !== undefined ? { "Content-Type": "application/json" } : {})
	};
	const body = request.body === undefined ? undefined : JSON.stringify(request.body);
	if (request.dryRun) {
		const { search } = new URL(url);
		return { dryRun: true, method, path: `${new URL(url).pathname}${search}`, body: request.body, headers };
	}
	let response;
	try {
		response = await localFetch(url, { method, headers, body });
	} catch (cause) {
		if (cause?.name === "TimeoutError") {
			throw new LocalError("LOCALAPI_REQUEST_FAILED", `${request.leaf}: the LocalAPI request timed out`);
		}
		throw new LocalError("LOCALAPI_REQUEST_FAILED", `${request.leaf}: the LocalAPI request failed (socket error or timeout)`);
	}
	let text;
	try {
		text = await withTimeout(response.text(), settings.timeoutMs);
	} catch {
		throw new LocalError("LOCALAPI_REQUEST_FAILED", `${request.leaf}: the LocalAPI response body could not be read (timeout)`);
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
		throw new LocalError("LOCALAPI_ERROR", `${request.leaf}: ${message}`);
	}
	return { status: response.status, headers: response.headers, json, text };
}
