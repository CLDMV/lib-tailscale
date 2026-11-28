/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/auth-client.mjs
 *	@Date: 2026-11-28T03:58:29-08:00 (1795867109)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { AuthError } from "./errors.mjs";

/**
 * @fileoverview The auth transport — where the credentials live. The factory
 * calls `createRestTransport` once per composed instance; the OAuth clients'
 * id and secret and the bearer-token cache are closed over and are reachable
 * only through the returned function. The composed context carries that
 * function (and the non-secret config), so the lib transports can send
 * requests without ever seeing a credential value — and nothing the returned
 * api exposes reads one back: `context.get()` hands back functions,
 * JSON.stringify drops them, util.inspect shows `[Function]` (tests assert
 * this — see tests/credentials.test.vitest.mjs).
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
 *     cannot be extended, so it is re-requested shortly before expiry.
 *
 * One in-flight exchange per client — concurrent callers share it. Tokens are
 * held in the closure only and never logged, never returned, never attached
 * to an error.
 */

/** How long before the documented expiry a cached token is treated as stale. */
const EXPIRY_SKEW_MS = 60000;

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
	// The secret state: both clients and the per-client token cache. The read
	// role falls back to the write client too — a write-scoped client includes
	// its family's read access, so a writeOauth-only caller reads through it.
	const clients = new Map([
		["read", auth.oauth ?? auth.writeOauth],
		["write", auth.writeOauth ?? auth.oauth]
	]);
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
				response = await auth.fetch(`${auth.apiBase}/api/v2/oauth/token`, {
					method: "POST",
					headers: {
						"Authorization": `Basic ${basic}`,
						"Content-Type": "application/x-www-form-urlencoded",
						"Accept": "application/json",
						"User-Agent": auth.userAgent
					},
					body: body.toString(),
					signal: AbortSignal.timeout(auth.timeoutMs)
				});
			} catch {
				throw new AuthError("AUTH_TOKEN_EXCHANGE_FAILED", "the OAuth token exchange request failed (network error or timeout)");
			}
			const parsed = await response.json().catch(() => null);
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
			state.expiresAt = Number.isFinite(seconds) && seconds > 0 ? Date.now() + seconds * 1000 - EXPIRY_SKEW_MS : 0;
			return state.accessToken;
		})();
		try {
			return await state.exchanging;
		} finally {
			state.exchanging = null;
		}
	}

	return {
		/**
		 * Sends one authenticated REST request as the role's client. The init
		 * carries the lib-built headers (no Authorization — the token is added
		 * here, from the closure).
		 * @param {string} url
		 * @param {object} init
		 * @param {"read"|"write"} role
		 * @returns {Promise<Response>}
		 */
		rest: async (url, init, role) => {
			const clientConfig = clients.get(role);
			const token = await tokenFor(clientConfig);
			return auth.fetch(url, {
				...init,
				headers: { ...init.headers, Authorization: `Bearer ${token}` },
				signal: AbortSignal.timeout(auth.timeoutMs)
			});
		}
	};
}

/**
 * Builds the per-instance LocalAPI transport closure — the Unix-socket fetch
 * the consumer injected, wrapped so the context exposes a function, not the
 * consumer's socket wiring.
 * @param {{ fetch: typeof fetch, socket: string|null, timeoutMs: number }} localApi
 * @returns {{ localFetch: (url: string, init: object) => Promise<Response> } | null}
 */
export function createLocalTransport(localApi) {
	if (!localApi) return null;
	return {
		localFetch: (url, init) => localApi.fetch(url, { ...init, signal: AbortSignal.timeout(localApi.timeoutMs) })
	};
}
