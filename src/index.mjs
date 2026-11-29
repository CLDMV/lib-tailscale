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
import { bindInstance } from "#registry";

/**
 * @fileoverview The library entry: `createTailscale` composes the library's
 * own slothlet instance over the package's `api/` and returns that api — the
 * returned object IS the library's slothlet api (`self.*` inside the leaves,
 * `api.slothlet.*` for management).
 *
 * The credential rule (r4 form): the OAuth clients' id and secret and the
 * bearer-token cache live in transport closures this factory builds
 * (lib/auth-client.mjs), bound in the module-private per-instance registry
 * (lib/registry.mjs, reached through the package `#registry` subpath) under a
 * per-instance context handle the factory places at `context.tailscale.handle`
 * — a frozen nullary arrow, the one reference the factory and the leaves
 * share (`===` itself across reload(), reload({keepInstanceID:true}) and
 * restart(), because slothlet keeps the context by identity, and kept by
 * reference through a run()/scope() envelope's context deep-clone, slothlet
 * #408; that option becomes `reload({ instance: "keep" })` at the slothlet
 * 4.0 bump — swap it here, in src/lib/registry.mjs and the README). The
 * composed context carries NO transport and NO closure over a credential —
 * nothing reachable from the returned api is callable with auth (the r2
 * review's MA-1: the context used to carry an instance symbol into a
 * `globalThis[Symbol.for(...)]` registry, which made the credentialed
 * `rest()` one probe away from any api holder). The registry map is a
 * module-private `WeakMap` that never touches globalThis; the `#registry`
 * subpath resolves through the package `imports` map query-free, so the
 * entry and every per-instance-loaded leaf share ONE copy of it; the entry is
 * released when the instance shuts down (and collected with the instance
 * after it). The handle is deliberately NOT the runtime `instanceID`: a
 * reload rebuilds it (`<id>_reload_<ts>`, appended to the previous id — the
 * r3 review's M-1) and no lifecycle event carries the new id, so no id string
 * is parsed anywhere. The entry's whole life is wired through slothlet's
 * config-level `lifecycle` subscribers (`init` binds, `shutdown` releases),
 * token-gated on slothlet's per-instance lifecycle token so the handlers
 * slothlet's own context store exposes cannot mint a second key, revive a
 * shut-down instance or release a live one (the r3 review's M-2).
 * `context.get()` hands back plain non-secret data plus the handle, and the
 * closures answer route-table leaf names only — even a leaked transport
 * cannot name a URL, a method, a scope or an access class
 * (lib/auth-client.mjs). Nothing is read from the environment; nothing is
 * persisted. Each call composes a fresh instance with its own token cache,
 * so two `createTailscale` instances in one process never share tokens or
 * state (per-instance credential isolation).
 *
 * The instance's shutdown (the r5 review's M-1/M-3, ruling (a)) is TERMINAL
 * here: the registry's non-restart shutdown handler calls the factory's
 * `close`, which closes the entry — a captured entry refuses every dispatch
 * and sends nothing, an in-flight call's 401 retry included — and drops the
 * client configs, the fetch and the token caches inside the auth closures. No
 * later `init`, with any token, revives the instance; a fresh
 * `createTailscale()` is the only way back. The lifecycle token itself is not
 * a secret: slothlet hands it to public `lifecycle.on` subscribers too, so a
 * caller holding the composed api (or its context store) can capture it and,
 * with a fake `restart: true`, release and re-bind a LIVE instance — an
 * accepted denial-of-service, and one that yields no use of the credentials
 * after a genuine shutdown. The factory also requires exactly one lifecycle
 * init call to have bound the entry right after composition (the r5 review's
 * M-2): a stranger that drove the store's config.lifecycle first (the r5
 * probe P race) poisons the compose, which is released and its error
 * rethrown — fail closed.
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

	// The secret state goes into the transport closures, bound in the
	// module-private per-instance registry under the per-instance context
	// handle; the context gets only the non-secret settings plus that handle —
	// no transport, no closure over a credential.
	const settings = buildContextSettings({ ...config, oauth, writeOauth });
	// The closures are built before composition so the registry's config-level
	// `init` subscriber can bind them — the bound entry exposes ONLY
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
	// The bound entry exposes ONLY the route-table dispatches (review M-1):
	// `call(leafName, args)` answers the REST /api/v2 route table and
	// `page(leafName, args)` the LocalAPI /localapi/v0 route table. Every
	// operation is a route name behind the closures; nothing on the entry can
	// send a request a leaf could not. Frozen, so a holder of the entry cannot
	// re-point its dispatches.
	//
	// The r5 review's M-1: the transports' `close()` never rides the entry —
	// the factory holds it here and hands it to the registry's terminal
	// shutdown. The transports check their own `closed` flag first (on entry,
	// after the token await, and before each send including the 401 retry), so
	// an entry captured before the shutdown refuses every dispatch and sends
	// nothing.
	const entry = Object.freeze({ call: rest.call, page: local ? local.page : null });
	const close = () => {
		rest.close();
		local?.close();
	};
	// bindInstance creates the per-instance key and the lifecycle wiring: the
	// config-level `init` handler binds the entry under the key at the cold
	// start (and at a restart's init), `shutdown` releases it — both pinned to
	// slothlet's lifecycle token, both re-subscribed on every load, so the
	// release wiring survives a reload (a runtime `lifecycle.on` belongs to the
	// old emitter and is dropped by it). A NON-RESTART shutdown is terminal:
	// the registry calls `close` and refuses every later init, with any token.
	// The key goes into the context: it is the one object the factory and the
	// leaves share, and it is `===` itself across reload(),
	// reload({keepInstanceID:true}) and restart() (that option becomes
	// `reload({ instance: "keep" })` at the slothlet 4.0 bump — swap it here,
	// in src/lib/registry.mjs and the README). The handle is a frozen nullary
	// arrow — see src/lib/registry.mjs for why not a plain object (a
	// run()/scope() envelope deep-clones the context).
	const { key: instanceHandle, lifecycle, verify, release } = bindInstance(entry, { close });
	const composed = await slothlet({
		// A path string in node mode: the api/ folder next to this entry,
		// resolved the same from src/ and from dist/.
		base: fileURLToPath(new URL("./api/", import.meta.url)),
		mode: "eager",
		context: {
			tailscale: {
				...settings,
				// The registry binding's per-instance handle (a frozen nullary
				// arrow — see above for why not a frozen {}): the leaves look
				// their transport entry up with it. No credential, no transport —
				// an object holding it can reach the entry only through the
				// route-table dispatches, which is what a leaf gets anyway.
				handle: instanceHandle
			}
		},
		// The registry entry's whole life is wired through the CONFIG-LEVEL
		// lifecycle subscribers, not a runtime `lifecycle.on`.
		lifecycle
	});
	// The r5 review's M-2: exactly ONE init call — the factory's own — must
	// have bound the entry by now. The store's config.lifecycle is reachable
	// before the genuine init emits, so a stranger could have pinned its own
	// token first (the r5 probe P race); every init invocation is counted,
	// refused ones included, and anything but exactly one is a fail-closed
	// path: release the instance (entry closed, credentials dropped, binding
	// gone), tear slothlet's instance down best-effort, and rethrow.
	try {
		verify();
	} catch (error) {
		release();
		try {
			await composed.slothlet.shutdown();
		} catch {
			// Best-effort: the entry is already closed over, so nothing can send
			// a credentialed request even if slothlet's own teardown errors.
		}
		throw error;
	}
	return composed;
}

export default createTailscale;
