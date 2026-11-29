/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/auth-client.mjs
 *	@Date: 2026-11-28T03:58:29-08:00 (1795867109)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T04:55:00-08:00 (1795947300)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { AuthError, LocalError, ScopeError, TailscaleError } from "./errors.mjs";
import { withTimeout } from "./timeout.mjs";
import { LOCAL_API_HOST } from "./localapi-paths.mjs";
import { pickClient } from "./scope-match.mjs";

/**
 * @fileoverview The auth transports — where the credentials live. The factory
 * (`createTailscale`) calls `createRestTransport` and `createLocalTransport`
 * once per composed instance and binds the returned closures in the
 * module-private registry (src/lib/registry.mjs, reached through the package
 * `#registry` subpath) under a per-instance context handle the factory places
 * at `context.tailscale.handle`; the composed context carries no transport
 * and no closure over a credential (the r2 review's MA-1: the context used to
 * carry an instance symbol and the registry used to hang off
 * `globalThis[Symbol.for(...)]`, so the reviewer's probe walked from
 * `context.get()` to a credentialed `rest(url, init, "write", scope)`).
 *
 * The closures answer ROUTE-TABLE LEAF NAMES only (the r3 design, the landed
 * reference is lib-unifi r4): `(leafName, args)` in, the closure decides the
 * method, the path, the scope and the dry-run gate — a caller never passes a
 * URL, a method, a scope or an access class, so even a leaked transport can
 * do nothing a leaf cannot. The route tables live here:
 *
 *   - `REST_PLANS` — every /api/v2/ request the library sends, keyed by route
 *     name. The path templates are grounded in the official Go client
 *     (tailscale/tailscale-client-go-v2 at f9e92a86) and Tailscale's published
 *     scope table; every id slot is validated here (missing, empty, "." and
 *     ".." refused — an unrefused ".." would normalize onto the parent
 *     resource — and a slash-carrying id stays percent-encoded inside its one
 *     segment).
 *   - `LOCAL_PLANS` — every LocalAPI request, keyed by route name; the
 *     lifecycle and debug paths (logout, reset-auth, shutdown, ...) have no
 *     entry and are unreachable.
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
 *
 * **The terminal close (the r5 review's M-1, ruling (a)).** Each factory also
 * returns a `close()` — held by the factory, NEVER exposed on the bound
 * entry. The registry's terminal shutdown (a non-restart `shutdown`, or the
 * factory's fail-closed release) calls it once: it sets the closure's `closed`
 * flag, drops the client configs and the fetch (the exchange and every send
 * refuse instead of authenticating), and clears the token cache. Every
 * dispatch checks `closed` — `call` on entry, after the token await, and
 * before each send INCLUDING the 401 retry (a call in flight when the
 * shutdown lands re-sends nothing), `page` on entry — so an entry captured
 * before the shutdown sends nothing, and no token, however captured, sends
 * anything through it afterwards.
 */

/** How long before the documented expiry a cached token is treated as stale. */
const EXPIRY_SKEW_MS = 60000;

/** The documented token lifetime, used when the exchange answers no `expires_in`. */
const DEFAULT_TOKEN_TTL_S = 3600;

/** The path prefix every REST request the library sends lives under. */
const REST_PREFIX = "/api/v2/";

/**
 * Renders a route argument for a refusal message without ever invoking
 * caller code: `JSON.stringify` on an object with no `toJSON` answers
 * undefined, and a hostile `toJSON`/`toString` must not run for the sake of
 * an error string.
 * @param {unknown} route
 * @returns {string}
 */
function describeRoute(route) {
	if (typeof route === "string") return JSON.stringify(route);
	try {
		const rendered = JSON.stringify(route);
		return rendered === undefined ? "a non-string route" : rendered;
	} catch {
		return "a non-string route";
	}
}

/**
 * The /api/v2/ route table: route name → plan. The closures answer these
 * names only. `required` is the scope the call needs (Tailscale's published
 * scope table — the same values lib/scopes.mjs's LEAF_SCOPES pins for the
 * api-facing side); `access` is the class that resolves the client; `label`
 * names the caller in error messages. Null-prototype (and frozen): a plain
 * object's inherited members (`constructor`, `__proto__`, `toString`, ...)
 * would otherwise answer a route-name lookup and throw a raw TypeError where
 * the table must refuse with the typed ROUTE_REFUSED.
 * @type {Record<string, {
 *   method: string,
 *   scope: "tailnet"|"device",
 *   segs: string[],
 *   access: "read"|"write",
 *   required: string,
 *   label: string,
 *   needsId?: "deviceId"|"keyId",
 *   idCode?: string,
 *   fields?: boolean,
 *   all?: boolean,
 * }>}
 */
const REST_PLANS = Object.freeze(
	Object.assign(Object.create(null), {
		"devices.list": {
			method: "GET",
			scope: "tailnet",
			segs: ["devices"],
			access: "read",
			required: "devices:core:read",
			label: "devices.list",
			fields: true
		},
		"devices.get": {
			method: "GET",
			scope: "device",
			segs: [],
			access: "read",
			required: "devices:core:read",
			label: "devices.get",
			needsId: "deviceId",
			idCode: "DEVICE_ID_INVALID",
			fields: true
		},
		"devices.authorize": {
			method: "POST",
			scope: "device",
			segs: ["authorized"],
			access: "write",
			required: "devices:core",
			label: "devices.authorize",
			needsId: "deviceId",
			idCode: "DEVICE_ID_INVALID"
		},
		"devices.rename": {
			method: "POST",
			scope: "device",
			segs: ["name"],
			access: "write",
			required: "devices:core",
			label: "devices.rename",
			needsId: "deviceId",
			idCode: "DEVICE_ID_INVALID"
		},
		"devices.tags.set": {
			method: "POST",
			scope: "device",
			segs: ["tags"],
			access: "write",
			required: "devices:core",
			label: "devices.tags.set",
			needsId: "deviceId",
			idCode: "DEVICE_ID_INVALID"
		},
		"devices.key.set": {
			method: "POST",
			scope: "device",
			segs: ["key"],
			access: "write",
			required: "devices:core",
			label: "devices.key.set",
			needsId: "deviceId",
			idCode: "DEVICE_ID_INVALID"
		},
		"devices.routes.get": {
			method: "GET",
			scope: "device",
			segs: ["routes"],
			access: "read",
			required: "devices:routes:read",
			label: "devices.routes.get",
			needsId: "deviceId",
			idCode: "DEVICE_ID_INVALID"
		},
		"devices.routes.approve": {
			method: "POST",
			scope: "device",
			segs: ["routes"],
			access: "write",
			required: "devices:routes",
			label: "devices.routes.approve",
			needsId: "deviceId",
			idCode: "DEVICE_ID_INVALID"
		},
		"dns.nameservers.get": {
			method: "GET",
			scope: "tailnet",
			segs: ["dns", "nameservers"],
			access: "read",
			required: "dns:read",
			label: "dns.get"
		},
		"dns.searchpaths.get": {
			method: "GET",
			scope: "tailnet",
			segs: ["dns", "searchpaths"],
			access: "read",
			required: "dns:read",
			label: "dns.get"
		},
		"dns.preferences.get": {
			method: "GET",
			scope: "tailnet",
			segs: ["dns", "preferences"],
			access: "read",
			required: "dns:read",
			label: "dns.get"
		},
		"dns.splitdns.get": {
			method: "GET",
			scope: "tailnet",
			segs: ["dns", "split-dns"],
			access: "read",
			required: "dns:read",
			label: "dns.get"
		},
		// The alpha dns/configuration endpoint — read tolerantly by the dns.get leaf.
		"dns.configuration.get": {
			method: "GET",
			scope: "tailnet",
			segs: ["dns", "configuration"],
			access: "read",
			required: "dns:read",
			label: "dns.get"
		},
		"dns.nameservers.set": {
			method: "POST",
			scope: "tailnet",
			segs: ["dns", "nameservers"],
			access: "write",
			required: "dns",
			label: "dns.nameservers.set"
		},
		"dns.search.paths.set": {
			method: "POST",
			scope: "tailnet",
			segs: ["dns", "searchpaths"],
			access: "write",
			required: "dns",
			label: "dns.search.paths.set"
		},
		"dns.preferences.set": {
			method: "POST",
			scope: "tailnet",
			segs: ["dns", "preferences"],
			access: "write",
			required: "dns",
			label: "dns.preferences.set"
		},
		"dns.split.routes.set": {
			method: "PATCH",
			scope: "tailnet",
			segs: ["dns", "split-dns"],
			access: "write",
			required: "dns",
			label: "dns.split.routes.set"
		},
		"dns.split.routes.replace": {
			method: "PUT",
			scope: "tailnet",
			segs: ["dns", "split-dns"],
			access: "write",
			required: "dns",
			label: "dns.split.routes.replace"
		},
		"policy.get": { method: "GET", scope: "tailnet", segs: ["acl"], access: "read", required: "policy_file:read", label: "policy.get" },
		"policy.validate": {
			method: "POST",
			scope: "tailnet",
			segs: ["acl", "validate"],
			access: "read",
			required: "policy_file:read",
			label: "policy.validate"
		},
		"policy.set": { method: "POST", scope: "tailnet", segs: ["acl"], access: "write", required: "policy_file", label: "policy.set" },
		"keys.list": {
			method: "GET",
			scope: "tailnet",
			segs: ["keys"],
			access: "read",
			required: "auth_keys:read",
			label: "keys.list",
			all: true
		},
		"keys.create": { method: "POST", scope: "tailnet", segs: ["keys"], access: "write", required: "auth_keys", label: "keys.create" },
		"keys.delete": {
			method: "DELETE",
			scope: "tailnet",
			segs: ["keys"],
			access: "write",
			required: "auth_keys",
			label: "keys.delete",
			needsId: "keyId",
			idCode: "KEY_ID_INVALID"
		}
	})
);

/**
 * The LocalAPI route table: route name → plan. Every path is fixed here —
 * tailscaled's lifecycle and debug surfaces (logout, reset-auth, shutdown,
 * start, profiles/, debug*) have no entry and are unreachable. Null-prototype
 * and frozen, for the same reason as REST_PLANS.
 * @type {Record<string, {
 *   method: string,
 *   segs: string[],
 *   label: string,
 *   query?: (args: object) => string|null,
 * }>}
 */
const LOCAL_PLANS = Object.freeze(
	Object.assign(Object.create(null), {
		"local.status": { method: "GET", segs: ["status"], label: "local.status", query: (args) => (args?.peers ? null : "peers=false") },
		"local.whois": {
			method: "GET",
			segs: ["whois"],
			label: "local.whois",
			query: (args) => `addr=${encodeURIComponent(String(args?.addr ?? "").trim())}`
		},
		"local.prefs.get": { method: "GET", segs: ["prefs"], label: "local.prefs.get" },
		"local.prefs.check": { method: "POST", segs: ["check-prefs"], label: "local.prefs.check" },
		// The same validator, driven by local.prefs.patch's dry run — the label
		// names the calling leaf in the error message.
		"local.prefs.patch.check": { method: "POST", segs: ["check-prefs"], label: "local.prefs.patch(dryRun)" },
		"local.prefs.patch": { method: "PATCH", segs: ["prefs"], label: "local.prefs.patch" },
		"local.ip.forwarding": { method: "GET", segs: ["check-ip-forwarding"], label: "local.ip.forwarding" },
		"local.dns.query": {
			method: "GET",
			segs: ["dns-query"],
			label: "local.dns.query",
			query: (args) =>
				`name=${encodeURIComponent(String(args?.name ?? "").trim())}${args?.type ? `&type=${encodeURIComponent(String(args.type).trim())}` : ""}`
		}
	})
);

/**
 * Validates one path-substitution slot: a missing, empty, `.` or `..` value is
 * refused — an unrefused `..` normalizes onto the parent resource, and a
 * missing id used to send `DELETE …/{id}` literally. A slash-carrying id stays
 * inside its one segment: the substitution percent-encodes it, so it can never
 * resolve onto a neighbouring path.
 * @param {string} label the route's caller-facing label (for the error message)
 * @param {string} slot the slot name
 * @param {string} code the typed error code (DEVICE_ID_INVALID / KEY_ID_INVALID)
 * @param {unknown} value the caller's value
 * @returns {string} the validated value
 */
function requireId(label, slot, code, value) {
	if (typeof value !== "string" || value.trim() === "" || value === "." || value === ".." || value.includes("/")) {
		throw new TailscaleError(code, `${label} needs a ${slot} without a slash, got ${JSON.stringify(value)}`);
	}
	return value;
}

/**
 * Builds the per-instance REST transport closure.
 *
 * @param {{
 *   fetch: typeof fetch,
 *   oauth: { clientId: string, clientSecret: string, scopes?: string[], tags?: string[] } | null,
 *   writeOauth: above | null,
 *   apiBase: string,
 *   tailnet: string,
 *   timeoutMs: number,
 *   userAgent: string,
 * }} auth
 * @returns {{
 *   call: (route: string, args?: object) => Promise<Response|object>,
 *   close: () => void,
 * }}
 *   `close` is the shutdown's terminal step (the r5 review's M-1): the client
 *   configs, the fetch and the whole token cache are dropped, so nothing here
 *   can authenticate afterwards. The factory holds it — it is never exposed on
 *   the registered entry.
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

	// The terminal-shutdown flag (the r5 review's M-1, ruling (a)): the
	// factory's `close()` sets it once and every dispatch checks it — on
	// entry, after the token await, and before each send including the 401
	// retry — so an entry captured before the shutdown sends nothing.
	let closed = false;
	const closedRefusal = () =>
		new TailscaleError(
			"TRANSPORT_UNAVAILABLE",
			"the instance is shut down — its transports are closed and its credentials are gone; compose a fresh instance with createTailscale()"
		);

	/**
	 * A valid bearer token for the client, exchanged or taken from cache.
	 * @param {object} clientConfig
	 * @returns {Promise<string>}
	 * @throws {AuthError} when the exchange fails (no credential value in the error)
	 */
	async function tokenFor(clientConfig) {
		if (closed) throw closedRefusal();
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
			// The exchange is a send too — the closed check guards it (the
			// factory's close() nulls the fetch, but the typed refusal is the
			// contract).
			if (closed) throw closedRefusal();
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
			// The shutdown may have landed while the exchange was on the wire:
			// the answer is refused here, before anything is parsed or stored
			// (the lib-unifi r6 IF analogue — an exchange that resolves after
			// close must not carry its token anywhere).
			if (closed) throw closedRefusal();
			let parsed;
			try {
				parsed = await withTimeout(response.json(), auth.timeoutMs);
			} catch {
				parsed = null;
			}
			// And again before the cache refill: no token an exchange returned
			// after the shutdown stays in the cache. Nothing between this check
			// and the assignments below awaits, so the pair is atomic.
			if (closed) throw closedRefusal();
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

	/**
	 * The terminal step of a genuine shutdown (the r5 review's M-1, ruling
	 * (a)): the client configs, the fetch and the whole token cache are
	 * dropped, so nothing in this closure — an exchange, a send, a 401 retry —
	 * can authenticate afterwards. The factory holds this and hands it to the
	 * registry's terminal shutdown; it is NEVER exposed on the bound entry.
	 */
	function close() {
		if (closed) return;
		closed = true;
		tokens.clear();
		auth.oauth = null;
		auth.writeOauth = null;
		auth.fetch = null;
	}

	/**
	 * Asserts the route's scope against the closure's own client declarations,
	 * before any request is sent (the exchange included). A client that
	 * declares no scopes is not enforced locally (the server decides — see
	 * lib/scopes.mjs); otherwise the first preferred candidate whose declared
	 * scopes satisfy the requirement wins.
	 * @param {{ access: "read"|"write", required: string, label: string }} plan
	 * @returns {object} the client config serving the call
	 * @throws {ScopeError} SCOPE_CLIENT_MISSING when no client is configured,
	 *   or SCOPE_WRITE_NOT_GRANTED / SCOPE_READ_NOT_GRANTED when the configured
	 *   client(s) declare scopes and none satisfies the required scope
	 */
	function assertPlanScope(plan) {
		const present = candidatesFor(plan.access).filter(Boolean);
		if (present.length === 0) {
			throw new ScopeError(
				"SCOPE_CLIENT_MISSING",
				`${plan.label} needs an OAuth client — no client is configured (pass oauth${plan.access === "write" ? " and/or writeOauth" : ""} to createTailscale)`
			);
		}
		const clientConfig = pickClient(present, plan.required);
		if (!clientConfig) {
			const declared = present.filter((candidate) => Array.isArray(candidate.scopes) && candidate.scopes.length > 0);
			const lists =
				declared.length === 1
					? JSON.stringify(declared[0].scopes)
					: declared.map((candidate) => JSON.stringify(candidate.scopes)).join(" / ");
			throw new ScopeError(
				plan.access === "write" ? "SCOPE_WRITE_NOT_GRANTED" : "SCOPE_READ_NOT_GRANTED",
				`${plan.label} needs the ${plan.required} scope and the configured client(s) declared ${lists}`
			);
		}
		return clientConfig;
	}

	/**
	 * Resolves a route to its full URL: the plan's method and path template,
	 * the id slot validated and percent-encoded here, the query the plan
	 * itself derives from the args.
	 * @param {object} plan a REST_PLANS entry
	 * @param {object} args the caller's args ({ id?, fields?, all? })
	 * @returns {string} the absolute URL on the configured API base
	 */
	function routeUrl(plan, args) {
		let id = null;
		if (plan.needsId) id = requireId(plan.label, plan.needsId, plan.idCode, args?.id);
		const segments =
			plan.scope === "device"
				? ["device", encodeURIComponent(id), ...plan.segs]
				: ["tailnet", encodeURIComponent(auth.tailnet), ...plan.segs, ...(plan.needsId ? [encodeURIComponent(id)] : [])];
		let search = "";
		if (plan.fields && args?.fields === "all") search = "?fields=all";
		else if (plan.all && args?.all === true) search = "?all=true";
		return `${auth.apiBase}${REST_PREFIX}${segments.join("/")}${search}`;
	}

	/**
	 * Builds the request headers for a route: Accept and User-Agent always,
	 * Content-Type when a body rides — fixed by the BODY'S TYPE, never a
	 * caller choice (review S-1: the r3 probe put a second `authorization` on
	 * the wire next to the token through `args.headers`, and `contentType`
	 * was free text) — plus the If-Match the policy write takes through the
	 * `ifMatch` arg, quoted the way the official client quotes it. No
	 * Authorization here — the token is added at send time from the closure.
	 * The only string body the route tables carry is the HuJSON policy
	 * document, so a string body means the HuJSON content type.
	 * @param {object} plan
	 * @param {object} args
	 * @returns {Record<string,string>}
	 */
	function routeHeaders(plan, args) {
		const headers = {
			"Accept": "application/json",
			"User-Agent": auth.userAgent,
			...(args?.body !== undefined ? { "Content-Type": typeof args.body === "string" ? "application/hujson" : "application/json" } : {})
		};
		if (typeof args?.ifMatch === "string" && args.ifMatch !== "") {
			headers["If-Match"] = JSON.stringify(args.ifMatch.replace(/^"|"$/g, ""));
		}
		return headers;
	}

	return {
		/**
		 * Sends one route-table request: `(route, args)` in, the closure decides
		 * the method, the path, the scope and the dry-run gate. Unknown route
		 * names are refused — the closure answers route-table leaf names only.
		 *
		 * @param {string} route a REST_PLANS key
		 * @param {{
		 *   id?: string,
		 *   fields?: string,
		 *   all?: boolean,
		 *   body?: unknown,
		 *   ifMatch?: string,
		 *   dryRun?: boolean,
		 * }} [args]
		 * @returns {Promise<Response | { dryRun: true, method: string, path: string, body: unknown, headers: object }>}
		 *   the fetch Response, or the dry-run plan (what would have been sent,
		 *   without the Authorization header — nothing goes to the wire)
		 * @throws {TailscaleError} ROUTE_REFUSED on an unknown or non-string
		 *   route name
		 * @throws {ScopeError} when the configured client(s) lack the route's scope
		 * @throws {TailscaleError} DEVICE_ID_INVALID / KEY_ID_INVALID on a bad id slot
		 * @throws {AuthError} when the token exchange fails
		 */
		call: async (route, args = {}) => {
			// The closed check runs FIRST — an entry captured before the shutdown
			// refuses every dispatch, dry runs included (the r5 review's M-1).
			if (closed) throw closedRefusal();
			// A non-string route is refused outright — `String(route)` would let
			// a `{ toString }` object stringify into a real route name.
			const name = typeof route === "string" ? route : null;
			const plan = name === null ? undefined : REST_PLANS[name];
			if (!plan) {
				throw new TailscaleError(
					"ROUTE_REFUSED",
					`no route-table entry for ${describeRoute(route)} — the transport answers route-table leaf names only`
				);
			}
			const clientConfig = assertPlanScope(plan);
			const url = routeUrl(plan, args);
			const headers = routeHeaders(plan, args);
			const body = args?.body === undefined ? undefined : typeof args.body === "string" ? args.body : JSON.stringify(args.body);
			if (args?.dryRun === true) {
				const target = new URL(url);
				return { dryRun: true, method: plan.method, path: `${target.pathname}${target.search}`, body: args.body, headers };
			}
			// Every send is guarded: a shutdown that lands while a call is in
			// flight (or between the token await and the send) must send nothing
			// further — the 401 retry included (the r5 review's M-1).
			const send = async (token) => {
				if (closed) throw closedRefusal();
				return withTimeout(
					auth.fetch(url, {
						method: plan.method,
						redirect: "manual",
						headers: { ...headers, Authorization: `Bearer ${token}` },
						body,
						signal: AbortSignal.timeout(auth.timeoutMs)
					}),
					auth.timeoutMs
				);
			};
			const token = await tokenFor(clientConfig);
			// After the token await: the shutdown may have landed while the
			// exchange (or a concurrent caller's) was in flight.
			if (closed) throw closedRefusal();
			let response = await send(token);
			if (response.status === 401) {
				// The token was revoked or the exchange raced an invalidation:
				// drop the cache, exchange fresh, retry once — the retry's own
				// send (and tokenFor) re-checks closed, so a shutdown that lands
				// first refuses it instead of re-sending.
				forgetToken(clientConfig);
				response = await send(await tokenFor(clientConfig));
			}
			return response;
		},
		close
	};
}

/**
 * Builds the per-instance LocalAPI transport closure — the Unix-socket fetch
 * the consumer injected. The closure only sends to tailscaled's own LocalAPI
 * host, and only to the exact paths its route table carries — logout, reset
 * and every other lifecycle path are unreachable through it. It rides the
 * registry entry as `page` (the M-1 shape's second method: `call` serves the
 * REST /api/v2 route table, `page` the LocalAPI /localapi/v0 route table).
 * @param {{ fetch: typeof fetch, socket: string|null, timeoutMs: number, userAgent: string }} localApi
 * @returns {{
 *   page: (route: string, args?: object) => Promise<Response|object>,
 *   close: () => void,
 * } | null}
 *   `close` is the shutdown's terminal step (the r5 review's M-1): the
 *   injected fetch is dropped, so nothing here can send afterwards. The
 *   factory holds it — it is never exposed on the registered entry.
 */
export function createLocalTransport(localApi) {
	if (!localApi) return null;
	// The terminal-shutdown flag (the r5 review's M-1, ruling (a)): the
	// factory's close() sets it once and `page` checks it on entry.
	let closed = false;
	const closedRefusal = () =>
		new TailscaleError(
			"TRANSPORT_UNAVAILABLE",
			"the instance is shut down — its transports are closed and its credentials are gone; compose a fresh instance with createTailscale()"
		);
	/**
	 * The terminal step of a genuine shutdown: the injected fetch is dropped,
	 * so nothing in this closure can send afterwards. The factory holds this
	 * and hands it to the registry's terminal shutdown; it is NEVER exposed on
	 * the bound entry.
	 */
	function close() {
		if (closed) return;
		closed = true;
		localApi.fetch = null;
	}
	return {
		/**
		 * Sends one LocalAPI route-table request: `(route, args)` in, the
		 * closure decides the method, the path and the query. Unknown route
		 * names are refused — the closure answers route-table leaf names only.
		 *
		 * @param {string} route a LOCAL_PLANS key
		 * @param {{ peers?: boolean, addr?: string, name?: string, type?: string, body?: unknown, dryRun?: boolean }} [args]
		 * @returns {Promise<Response | { dryRun: true, method: string, path: string, body: unknown, headers: object }>}
		 * @throws {LocalError} LOCALAPI_PATH_REFUSED on an unknown or non-string
		 *   route name
		 * @throws {TailscaleError} TRANSPORT_UNAVAILABLE once the instance has
		 *   shut down (the r5 review's M-1)
		 */
		page: async (route, args = {}) => {
			// The closed check runs FIRST — an entry captured before the
			// shutdown refuses every dispatch, dry runs included.
			if (closed) throw closedRefusal();
			const name = typeof route === "string" ? route : null;
			const plan = name === null ? undefined : LOCAL_PLANS[name];
			if (!plan) {
				throw new LocalError(
					"LOCALAPI_PATH_REFUSED",
					`no LocalAPI route-table entry for ${describeRoute(route)} — the transport answers route-table leaf names only`
				);
			}
			const query = plan.query ? plan.query(args) : null;
			const url = `http://${LOCAL_API_HOST}/localapi/v0/${plan.segs.join("/")}${query ? `?${query}` : ""}`;
			// The closure builds its own URLs from fixed parts; the userinfo guard
			// is defence in depth — a LocalAPI URL must never carry credentials
			// in its authority component.
			const target = new URL(url);
			if (target.username !== "" || target.password !== "") {
				throw new LocalError("LOCALAPI_PATH_REFUSED", `a LocalAPI URL must not carry userinfo, not ${target.host}`);
			}
			const headers = {
				"Accept": "application/json",
				"User-Agent": localApi.userAgent,
				...(args?.body !== undefined ? { "Content-Type": "application/json" } : {})
			};
			if (args?.dryRun === true) {
				return { dryRun: true, method: plan.method, path: `${target.pathname}${target.search}`, body: args.body, headers };
			}
			// The body stringify is the last point caller code can run (a hostile
			// toJSON, like a hostile toString in the query build) — it runs BEFORE
			// the final closed check, so a shutdown it drove (through the captured
			// store handlers, say) refuses here with the typed error. Nothing runs
			// between this check and the send but native code — and the member
			// read of the injected fetch must come after every caller-code point:
			// in the old argument-position stringify the hostile toJSON ran after
			// `localApi.fetch` had already been read, so the stale function was
			// invoked after the shutdown nulled it and the request still went out
			// (the unifi r7 H-class; the r5 review's N-1 covered the query build).
			const payload = args?.body === undefined ? undefined : JSON.stringify(args.body);
			if (closed) throw closedRefusal();
			return withTimeout(
				localApi.fetch(target.toString(), {
					method: plan.method,
					headers,
					body: payload,
					signal: AbortSignal.timeout(localApi.timeoutMs)
				}),
				localApi.timeoutMs
			);
		},
		close
	};
}
