/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/index.mjs
 *	@Date: 2026-11-28T03:58:56-08:00 (1795867136)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import slothlet from "@cldmv/slothlet";
import { fileURLToPath } from "node:url";
import { validateConfig, buildContextSettings } from "./lib/config.mjs";
import { createRestTransport, createLocalTransport } from "./lib/auth-client.mjs";

/**
 * @fileoverview The library entry: `createTailscale` composes the library's
 * own slothlet instance over the package's `api/` and returns that api — the
 * returned object IS the library's slothlet api (`self.*` inside the leaves,
 * `api.slothlet.*` for management).
 *
 * The credential rule: the OAuth clients' id and secret and the bearer-token
 * cache live in closures this factory builds (lib/auth-client.mjs) and are
 * unreachable from the returned api. The composed context carries only
 * non-secret config plus those transport functions — `context.get()` hands
 * back the functions, JSON.stringify drops them, util.inspect shows
 * `[Function]`, and no leaf, error or report reads a credential value back.
 * Nothing is read from the environment; nothing is persisted. Each call
 * composes a fresh instance with its own token cache, so two `createTailscale`
 * instances in one process never share tokens or state (per-instance
 * credential isolation).
 *
 * The OAuth token exchange lives inside the library (decided, plan §6.2): the
 * consumer hands in a client id and secret per client, the library exchanges,
 * caches and refreshes the bearer tokens itself.
 *
 * There is no host-mount surface: no `api.add` manifest, no exported api dir.
 * Callers that embed the library (the Digby drivers) call the factory from
 * their own leaves.
 *
 * Composition is asynchronous (slothlet's module load is), so the factory is
 * async: `const ts = await createTailscale({ ... })`.
 */

/**
 * Composes a Tailscale client api.
 *
 * @param {{
 *   fetch: typeof fetch,
 *   tailnet?: string,
 *   apiBase?: string,
 *   oauth?: {
 *     clientId: string,
 *     clientSecret: string,
 *     scopes?: string[],
 *     tags?: string[],
 *   } | (() => above | Promise<above>) | Promise<above>,
 *   writeOauth?: above | (() => above | Promise<above>) | Promise<above>,
 *   localApi?: { fetch: typeof fetch, socket?: string },
 *   timeoutMs?: number,
 *   userAgent?: string,
 * }} config
 *   `fetch` — the fetch the library uses for every REST call, including the
 *   OAuth token exchange; the library never opens sockets itself, so a caller
 *   that needs TLS pinning or a proxy hands in a fetch that does it.
 *   `tailnet` — the tailnet id for tailnet-scoped calls; the documented "-"
 *   shorthand (the credential's own tailnet) is the default.
 *   `oauth` — the primary OAuth client. `writeOauth` — the separate write
 *   client; when present, write leaves use it and read leaves keep using
 *   `oauth` (read/write scope separation). Each client may declare `scopes`
 *   (exactly what the token exchange will request — the library never asks
 *   for more) and `tags`. The function/promise forms are resolved once at
 *   compose time and the instance holds plain values. Nothing is read from
 *   the environment. A client is optional at compose time (a read-only caller
 *   may compose first); leaves that need one fail with a typed ScopeError.
 *   `localApi` — the LocalAPI transport: a Unix-socket fetch bound to the
 *   tailscaled socket plus the socket path for reporting.
 * @returns {Promise<object>} the composed slothlet api — the library's leaves:
 *   `capabilities()`, `devices.list()`, `devices.routes.get()/.approve()`,
 *   `dns.get()`, `dns.splitRoutes.set()`, `policy.get()/.set()`,
 *   `local.status()`, `local.prefs.patch()`.
 * @throws {ConfigError} on a missing fetch, a bad client shape, or a bad localApi
 *
 * @example
 * import { createTailscale } from "@cldmv/lib-tailscale";
 * const ts = await createTailscale({
 *   fetch,
 *   oauth: { clientId, clientSecret, scopes: ["devices:core:read", "dns:read", "policy_file:read", "devices:routes:read"] },
 *   writeOauth: { clientId, clientSecret, scopes: ["dns", "policy_file", "devices:routes"] },
 *   tailnet: "example.ts.net",
 *   localApi: { socket: "/var/run/tailscale/tailscaled.socket", fetch: unixFetch },
 * });
 * await ts.devices.list();
 * await ts.dns.splitRoutes.set({ "homelab.example.com": ["100.64.178.1"] });
 */
export async function createTailscale(config = {}) {
	// `oauth` / `writeOauth` may also arrive as a getter (sync or async) or a
	// promise — resolved once here, at compose time, so the instance holds
	// plain values.
	let { oauth, writeOauth } = config ?? {};
	if (typeof oauth === "function") oauth = await oauth();
	if (oauth && typeof oauth.then === "function") oauth = await oauth;
	if (typeof writeOauth === "function") writeOauth = await writeOauth();
	if (writeOauth && typeof writeOauth.then === "function") writeOauth = await writeOauth;
	validateConfig({ ...config, oauth, writeOauth });

	// The secret state goes into the transport closures; the context gets only
	// the functions and the non-secret settings.
	const settings = buildContextSettings({ ...config, oauth, writeOauth });
	const restTransport = createRestTransport({
		fetch: config.fetch,
		oauth,
		writeOauth,
		apiBase: settings.apiBase,
		timeoutMs: settings.timeoutMs,
		userAgent: settings.userAgent
	});
	const localTransport = createLocalTransport(
		config.localApi ? { fetch: config.localApi.fetch, socket: config.localApi.socket ?? null, timeoutMs: settings.timeoutMs } : null
	);
	return slothlet({
		// A path string in node mode: the api/ folder next to this entry,
		// resolved the same from src/ and from dist/.
		base: fileURLToPath(new URL("./api/", import.meta.url)),
		mode: "eager",
		context: {
			tailscale: {
				...settings,
				rest: restTransport.rest,
				localFetch: localTransport?.localFetch ?? null
			}
		}
	});
}

export default createTailscale;
