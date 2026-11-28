/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/auth-client.mjs
 *	@Date: 2026-11-28T03:58:29-08:00 (1795867109)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { AuthError, LocalError, ScopeError, TailscaleError } from "./errors.mjs";
import { withTimeout } from "./timeout.mjs";
import { LOCALAPI_ALLOWED_PATHS, LOCAL_API_HOST } from "./localapi-paths.mjs";
import { pickClient } from "./scope-match.mjs";

/**
 * @fileoverview The auth transport — where the credentials live. The factory
 * (`createTailscale`) calls `createRestTransport` and `createLocalTransport`
 * once per composed instance; the OAuth clients' id and secret and the
 * bearer-token cache are closed over here and registered in the module-private
 * per-instance registry (lib/registry.mjs) under an unforgeable per-instance
 * key. The composed context carries that key — NOT the closures (the r2
 * review's M1: a transport on the context is one call away from sending the
 * write token to any host and skipping the scope table). Nothing the returned
 * api exposes reaches a credential value or a callable transport; the closures
 * themselves additionally refuse anything outside their own rules (an
 * off-origin REST URL, a LocalAPI path the leaves do not use).
 *
 * The token exchange is inside the library (decided, plan §6.2), grounded in
 * Tailscale's published OAuth docs (https://tailscale.com/kb/1215/oauth-clients,
 * fetched 2026-11-28) and the official Go client's OAuth auth
 * (tailscale/tailscale-client-go-v2, oauth.go at f9e92a86):
 *
 *   - the token endpoint is `POST <apiBase>/api/v2/oauth/token`;
 *   - the request conforms to the OAuth 2.0 client-credentials grant (RFC 6749
 *     §4.4): the client id + secret as the Basic auth header, and the grant
 *     type plus the client's requested `scope` (and `tags`, where relevant)
 *     as the form body;
 *   - the response carries `{ access_token, token_type: "Bearer",
 *     expires_in: 3600, scope }`; the access token expires after one hour and
 *     cannot be extended, so it is re-requested shortly before expiry. A
 *     response without `expires_in` is cached for that documented hour.
 *
 * One in-flight exchange per client — concurrent callers share it. Tokens are
 * held in the closure only and never logged, never returned, never attached
 * to an error.
 *
 * Every credentialed fetch (the exchange and every REST call) sets
 * `redirect: "manual"`: fetch's redirect following replays the Authorization
 * header cross-origin in some stacks (undici keeps it), so a redirecting
 * apiBase could otherwise walk the token off the configured origin. A 3xx
 * answer surfaces as a typed ApiError instead.
 */

/** How long before the documented expiry a cached token is treated as stale. */
const EXPIRY_SKEW_MS = 60000;

/** The documented token lifetime, used when the exchange answers no `expires_in`. */
const DEFAULT_TOKEN_TTL_S = 3600;

/** The path prefix every REST request the library sends lives under. */
const REST_PREFIX = "/api/v2/";

/**
 * Builds the per-instance REST transport closure.
 *
 * @param {{
 *   fetch: typeof fetch,
 *   oauth: { clientId: string, clientSecret: string, scopes?: string[], tags?: string[] } | null,
 *   writeOauth: above | null,
 *   apiBase: string,
 *   timeoutMs: number,
 *   userAgent: string,
 * }} auth
 * @returns {{ rest: (url: string, init: object, role: "read"|"write") => Promise<Response> }}
 */
export function createRestTransport(auth) {
	// The secret state: both clients and the per-client token cache. Client
	// resolution follows the same rule as the scope assertion (lib/scopes.mjs's
	// pickClient): the preferred candidate wins when it declares no scopes,
	// else the first whose declared scopes satisfy the call's scope — so a
	// read falls back to the write client when the primary's declarations lack
	// the family (a write scope includes its family's read access).
	const candidatesFor = (access) => (access === "write" ? [auth.writeOauth, auth.oauth] : [auth.oauth, auth.writeOauth]);
	/** @type {Map<object, { accessToken: string|null, expiresAt: number, exchanging: Promise<string>|null }>} */
	const tokens = new Map();

	/**
	 * A valid bearer token for the client, exchanged or taken from cache.
	 * @param {object} clientConfig
	 * @returns {Promise<string>}
	 * @throws {AuthError} when the exchange fails (no credential value in the error)
	 */
	async function tokenFor(clientConfig) {
		let state = tokens.get(clientConfig);
		if (!state) {
			state = { accessToken: null, expiresAt: 0, exchanging: null };
			tokens.set(clientConfig, state);
		}
		if (state.accessToken && (state.expiresAt === 0 || Date.now() < state.expiresAt)) {
			return state.accessToken;
		}
		if (state.exchanging) return state.exchanging;
		state.exchanging = (async () => {
			const body = new URLSearchParams({ grant_type: "client_credentials" });
			if (Array.isArray(clientConfig.scopes) && clientConfig.scopes.length > 0) {
				body.set("scope", clientConfig.scopes.join(" "));
			}
			if (Array.isArray(clientConfig.tags) && clientConfig.tags.length > 0) {
				body.set("tags", clientConfig.tags.join(" "));
			}
			// RFC 6749 §2.3.1: the client id and secret go in the Basic auth
			// header — never in the URL, the body, or a log line.
			const basic = Buffer.from(`${clientConfig.clientId}:${clientConfig.clientSecret}`, "utf8").toString("base64");
			let response;
			try {
				response = await withTimeout(
					auth.fetch(`${auth.apiBase}${REST_PREFIX}oauth/token`, {
						method: "POST",
						redirect: "manual",
						headers: {
							"Authorization": `Basic ${basic}`,
							"Content-Type": "application/x-www-form-urlencoded",
							"Accept": "application/json",
							"User-Agent": auth.userAgent
						},
						body: body.toString(),
						signal: AbortSignal.timeout(auth.timeoutMs)
					}),
					auth.timeoutMs
				);
			} catch {
				throw new AuthError("AUTH_TOKEN_EXCHANGE_FAILED", "the OAuth token exchange request failed (network error or timeout)");
			}
			let parsed;
			try {
				parsed = await withTimeout(response.json(), auth.timeoutMs);
			} catch {
				parsed = null;
			}
			if (!response.ok || !parsed || typeof parsed.access_token !== "string") {
				// The body's message field names server-side problems (invalid_client,
				// scope mismatch); the error carries the status and a fixed phrase —
				// never the client id, the secret, or a token.
				throw new AuthError(
					"AUTH_TOKEN_REJECTED",
					`the OAuth token endpoint answered ${response.status} — check the client credentials and the requested scopes`
				);
			}
			const seconds = Number(parsed.expires_in);
			state.accessToken = parsed.access_token;
			// No expires_in: the documented hour (the token still expires — caching
			// it forever would ride a revoked token until the server says so).
			state.expiresAt =
				Number.isFinite(seconds) && seconds > 0
					? Date.now() + seconds * 1000 - EXPIRY_SKEW_MS
					: Date.now() + DEFAULT_TOKEN_TTL_S * 1000 - EXPIRY_SKEW_MS;
			return state.accessToken;
		})();
		try {
			return await state.exchanging;
		} finally {
			state.exchanging = null;
		}
	}

	/**
	 * Drops one client's cached token (a 401 means the server no longer
	 * accepts it — the next exchange mints a fresh one).
	 * @param {object} clientConfig
	 */
	function forgetToken(clientConfig) {
		const state = tokens.get(clientConfig);
		if (state) {
			state.accessToken = null;
			state.expiresAt = 0;
		}
	}

	return {
		/**
		 * Sends one authenticated REST request as the client whose declared
		 * scopes serve the call. The init carries the lib-built headers (no
		 * Authorization — the token is added here, from the closure). The URL
		 * must be the configured API base's own `/api/v2/` surface: the closure
		 * is module-private, but it still refuses anything else, so a future
		 * caller cannot walk the token off-origin. A 401 drops the cached token
		 * and retries the exchange once.
		 * @param {string} url
		 * @param {object} init
		 * @param {"read"|"write"} access
		 * @param {string} scope the call's required scope
		 * @returns {Promise<Response>}
		 */
		rest: async (url, init, access, scope) => {
			let target;
			try {
				target = new URL(String(url));
			} catch {
				throw new TailscaleError(
					"REST_URL_REFUSED",
					`rest() sends only to the configured API base's /api/v2/ surface, not ${JSON.stringify(String(url))}`
				);
			}
			const base = new URL(auth.apiBase);
			if (
				target.origin !== base.origin ||
				!target.pathname.startsWith(base.pathname === "/" ? REST_PREFIX : `${base.pathname}${REST_PREFIX}`)
			) {
				throw new TailscaleError(
					"REST_URL_REFUSED",
					`rest() sends only to the configured API base's /api/v2/ surface (${base.origin}), not ${target.origin}${target.pathname}`
				);
			}
			const clientConfig = pickClient(candidatesFor(access), scope);
			if (!clientConfig) {
				// Unreachable through the leaves (the scope assertion runs first);
				// a direct call meets the same refusal.
				throw new ScopeError(
					access === "write" ? "SCOPE_WRITE_NOT_GRANTED" : "SCOPE_READ_NOT_GRANTED",
					`the configured client(s) declared scopes that do not include ${scope}`
				);
			}
			const send = async (token) =>
				withTimeout(
					auth.fetch(target.toString(), {
						...init,
						redirect: "manual",
						headers: { ...init.headers, Authorization: `Bearer ${token}` },
						signal: AbortSignal.timeout(auth.timeoutMs)
					}),
					auth.timeoutMs
				);
			let response = await send(await tokenFor(clientConfig));
			if (response.status === 401) {
				// The token was revoked or the exchange raced an invalidation:
				// drop the cache, exchange fresh, retry once.
				forgetToken(clientConfig);
				response = await send(await tokenFor(clientConfig));
			}
			return response;
		}
	};
}

/**
 * Builds the per-instance LocalAPI transport closure — the Unix-socket fetch
 * the consumer injected. The closure only sends to tailscaled's own LocalAPI
 * host, and only to the exact paths the library's leaves use — logout, reset
 * and every other lifecycle path are unreachable through it.
 * @param {{ fetch: typeof fetch, socket: string|null, timeoutMs: number }} localApi
 * @returns {{ localFetch: (url: string, init: object) => Promise<Response> } | null}
 */
export function createLocalTransport(localApi) {
	if (!localApi) return null;
	return {
		localFetch: async (url, init) => {
			let target;
			try {
				target = new URL(String(url));
			} catch {
				throw new LocalError("LOCALAPI_PATH_REFUSED", `localFetch() sends only to ${LOCAL_API_HOST}'s /localapi/v0/ surface`);
			}
			const prefix = `/localapi/v0/`;
			if (
				target.host !== LOCAL_API_HOST ||
				target.protocol !== "http:" ||
				!target.pathname.startsWith(prefix) ||
				!LOCALAPI_ALLOWED_PATHS.has(target.pathname.slice(prefix.length))
			) {
				throw new LocalError(
					"LOCALAPI_PATH_REFUSED",
					`localFetch() only takes the LocalAPI paths the library's leaves use, not ${target.pathname}`
				);
			}
			return withTimeout(
				localApi.fetch(target.toString(), { ...init, signal: AbortSignal.timeout(localApi.timeoutMs) }),
				localApi.timeoutMs
			);
		}
	};
}
