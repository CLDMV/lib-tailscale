/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/transport/local.mjs
 *	@Date: 2026-11-28T03:58:48-08:00 (1795867128)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { context } from "@cldmv/slothlet/runtime";
import { LocalError } from "../errors.mjs";

/**
 * @fileoverview The LocalAPI request path — tailscaled's local control API
 * over its Unix socket. Grounded in tailscaled's own local client
 * (tailscale/tailscale at d486755f, client/local/local.go):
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
 *     field plus its `<Field>Set` flag) and answers the updated ipn.Prefs.
 *
 * The LocalAPI is local-trust: it has no OAuth client and no scopes. It is
 * gated on configuration only — the localApi config must be present, and the
 * OS-level tailscaled operator step (the plan's G3) is the consumer's deploy
 * concern.
 */

/** The documented LocalAPI URL host tailscale's own client uses. */
export const LOCAL_API_HOST = "local-tailscaled.sock";

/**
 * Builds a LocalAPI URL.
 * @param {...string} segments path elements under /localapi/v0/
 * @returns {string}
 */
export function localUrl(...segments) {
	return `http://${LOCAL_API_HOST}/localapi/v0/${segments.join("/")}`;
}

/**
 * Sends one LocalAPI call.
 * @param {{
 *   method?: string,
 *   segments: string[],
 *   query?: string,
 *   body?: unknown,
 *   leaf: string,
 * }} request
 * @returns {Promise<{ status: number, headers: Headers, json: any, text: string }>}
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, or LOCALAPI_ERROR
 */
export async function localRequest(request) {
	const settings = context.tailscale;
	if (!settings.localFetch) {
		throw new LocalError(
			"LOCALAPI_NOT_CONFIGURED",
			"the LocalAPI leaves need localApi: { fetch, socket? } in createTailscale — the fetch must be a Unix-socket fetch bound to the tailscaled socket"
		);
	}
	const url = localUrl(...request.segments) + (request.query ? `?${request.query}` : "");
	const method = (request.method ?? "GET").toUpperCase();
	let response;
	try {
		response = await settings.localFetch(url, {
			method,
			headers: {
				"Accept": "application/json",
				"User-Agent": settings.userAgent,
				...(request.body !== undefined ? { "Content-Type": "application/json" } : {})
			},
			body: request.body === undefined ? undefined : JSON.stringify(request.body)
		});
	} catch {
		throw new LocalError("LOCALAPI_REQUEST_FAILED", `${request.leaf}: the LocalAPI request failed (socket error or timeout)`);
	}
	const text = await response.text();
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
