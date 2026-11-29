/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/index.mjs
 *	@Date: 2026-11-28T03:58:56-08:00 (1795867136)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T04:55:00-08:00 (1795947300)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import slothlet from "@cldmv/slothlet";
import { fileURLToPath } from "node:url";
import { validateConfig, buildContextSettings } from "./lib/config.mjs";
import { createRestTransport, createLocalTransport } from "./lib/auth-client.mjs";
import { lifecycleHandlers } from "#registry";

/**
 * @fileoverview The library entry: `createTailscale` composes the library's
 * own slothlet instance over the package's `api/` and returns that api — the
 * returned object IS the library's slothlet api (`self.*` inside the leaves,
 * `api.slothlet.*` for management).
 *
 * The credential rule (r3 form): the OAuth clients' id and secret and the
 * bearer-token cache live in transport closures this factory builds
 * (lib/auth-client.mjs), registered in the module-private per-instance
 * registry (lib/registry.mjs, reached through the package `#registry`
 * subpath) under slothlet's runtime `instanceID`. The composed context
 * carries NO transport, NO key, NO closure over a credential — nothing on it
 * identifies the transport, and nothing reachable from the returned api is
 * callable with auth (the r2 review's MA-1: the context used to carry an
 * instance symbol into a `globalThis[Symbol.for(...)]` registry, which made
 * the credentialed `rest()` one probe away from any api holder). The
 * registry map is a module-private `Map` that never touches globalThis; the
 * `#registry` subpath resolves through the package `imports` map query-free,
 * so the entry and every per-instance-loaded leaf share ONE copy of it; the
 * entry is removed when the instance shuts down, so the credentials never
 * outlive the instance they serve. `context.get()` hands back plain
 * non-secret data, and the closures answer route-table leaf names only —
 * even a leaked transport cannot name a URL, a method, a scope or an access
 * class (lib/auth-client.mjs). Nothing is read from the environment; nothing
 * is persisted. Each call composes a fresh instance with its own token
 * cache, so two `createTailscale` instances in one process never share
 * tokens or state (per-instance credential isolation).
 *
 * The OAuth token exchange lives inside the library (decided, plan §6.2): the
 * consumer hands in a client id and secret per client, the library exchanges,
 * caches and refreshes the bearer tokens itself — each token cached until
 * shortly before its expiry, one hour (the documented default) when the
 * exchange answers no `expires_in`.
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
 *   `apiBase` — optional API base. `https:` always; `http:` only for a
 *   loopback host (127.0.0.1, ::1, localhost); no userinfo, no other scheme
 *   (a `javascript:` or `ftp:` apiBase is refused — ConfigError).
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
 *   `dns.get()`, `dns.split.routes.set()/.replace()`, `policy.get()/.set()`,
 *   `local.status()`, `local.prefs.patch()`.
 * @throws {ConfigError} on a missing fetch, a bad client shape, a bad localApi,
 *   or an unusable apiBase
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
 * // A dry run validates and returns what would be sent — no write goes out.
 * await ts.dns.split.routes.set({ "homelab.example.com": ["100.64.0.1"] }, { dryRun: true });
 * await ts.dns.split.routes.set({ "homelab.example.com": ["100.64.0.1"] });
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

	// The secret state goes into the transport closures, registered in the
	// module-private per-instance registry under slothlet's runtime instanceID;
	// the context gets only the non-secret settings — no transport, no key.
	const settings = buildContextSettings({ ...config, oauth, writeOauth });
	// The closures are built before composition so the registry's config-level
	// `init` subscriber can register them — the registered entry exposes ONLY
	// `call(leafName, args)` (the REST route table) and `page(leafName, args)`
	// (the LocalAPI route table); page is null without a localApi config.
	const rest = createRestTransport({
		fetch: config.fetch,
		oauth,
		writeOauth,
		apiBase: settings.apiBase,
		tailnet: settings.tailnet,
		timeoutMs: settings.timeoutMs,
		userAgent: settings.userAgent
	});
	const local = createLocalTransport(
		config.localApi
			? {
					fetch: config.localApi.fetch,
					socket: config.localApi.socket ?? null,
					timeoutMs: settings.timeoutMs,
					userAgent: settings.userAgent
				}
			: null
	);
	const transports = { call: rest.call, page: local ? local.page : null };
	const composed = await slothlet({
		// A path string in node mode: the api/ folder next to this entry,
		// resolved the same from src/ and from dist/.
		base: fileURLToPath(new URL("./api/", import.meta.url)),
		mode: "eager",
		context: {
			tailscale: settings
		},
		// The registry entry's whole life is wired through the CONFIG-LEVEL
		// lifecycle subscribers (not a runtime `lifecycle.on`, which a reload
		// drops with the old emitter): `init` registers the transports under
		// the new instance's id, `shutdown` releases them — after a shutdown
		// the credentials are unreachable from anywhere in the process.
		lifecycle: lifecycleHandlers(transports)
	});
	return composed;
}

export default createTailscale;
