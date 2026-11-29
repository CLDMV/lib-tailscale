/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/registry.mjs
 *	@Date: 2026-11-28T15:01:46-08:00 (1795906906)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T07:45:00-08:00 (1795971900)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The per-instance transport registry — where the credentials
 * live, one step removed from the context.
 *
 * The composed context carries NO transport: no function that can send an
 * authenticated request, no closure over the OAuth clients, no token cache.
 * Instead the factory binds the transport entry here and places the binding's
 * key in the instance's context (`context.tailscale.handle`), and the lib
 * transports look the entry up at call time.
 *
 * **The key is a per-instance context handle, not the instanceID.** The
 * instanceID is not a secret (`api.slothlet.instanceID` reads it, and
 * slothlet's own context manager enumerates it), it is rebuilt on every
 * `reload()` — 3.22.1 appends `_reload_<ts>` to the PREVIOUS id, so each
 * reload grows the string and a second reload's id never resolves — the
 * format is documented rather than contractual, and no lifecycle event
 * carries the new id (a reload emits neither `init` nor `shutdown`). Keying
 * on it means parsing a non-contract format that breaks on the second reload
 * and on the 4.0 rotation (the r3 review's M-1 — and the exported
 * register-by-id the old shape carried let a stranger squat the next reload
 * id or a shut-down id, intercepting `keys.create` and `policy.set` bodies).
 * `bindInstance` therefore creates a per-instance key object internally and
 * the factory puts it in the context: the context object is the one
 * reference the factory and the leaves share, and it is `===` itself across
 * `reload()`, `reload({ keepInstanceID: true })`, `restart()` and
 * reload-after-shutdown, because slothlet keeps `context` by identity in the
 * config it restarts from. The leaves read the handle straight off the
 * ambient context — no id string is parsed anywhere.
 *
 * **One shared copy, loaded through `#registry`.** Slothlet loads the modules
 * a leaf imports relatively PER INSTANCE (their resolved URLs carry the
 * instance cache-bust query), while the factory entry's imports load once —
 * a plain relative import of this module would give the entry and the leaves
 * two different maps. A `#`-prefixed subpath resolves through the package
 * `imports` map query-free, so the entry and every leaf get ONE copy of this
 * module — the same mechanism `@cldmv/slothlet/runtime` uses. The module is
 * still importable BY FILE PATH from another package, and the store is a
 * module-scoped `WeakMap` that never touches globalThis (asserted by
 * tests/exfil.test.vitest.mjs).
 *
 * **The exported surface is two functions.** `bindInstance(entry)` creates
 * the key internally and returns `{ key, lifecycle }` — an outsider calling
 * it only ever gets a fresh key of their own, which no composed instance's
 * context carries, so their entry can never intercept a real one (a squat is
 * structurally impossible: there is no register-by-id to aim at a victim's
 * key). `transportsFor(key)` reads one entry back. There is deliberately NO
 * exported register, release, overwrite or id enumeration.
 *
 * **The lifecycle handlers are token-gated.** Slothlet copies its config
 * shallowly into the context store, so `asyncContextManager.instances.get(id)
 * .config.lifecycle` exposes these very handlers to anyone who can import
 * that module by file path — the r3 review used exactly that to register a
 * second key that outlived shutdown, revive a shut-down instance, and release
 * a live one (the r3 review's M-2). The handlers therefore ignore
 * `data.instanceID` entirely (the key they serve is bound in the closure) and
 * pin the lifecycle token — the per-instance value slothlet passes as a
 * handler's second argument — from the first genuine `init`; any later call
 * that does not carry that same token throws. A stranger driving the handlers
 * through the store has no token and can do none of those things.
 *
 * **Reload-after-shutdown, stated honestly (the r4 ruling's known
 * limitation).** Slothlet 3.22.1's `reload()` emits neither `init` nor
 * `shutdown`, so a reload of a shut-down instance re-loads it without
 * restoring the binding — the library refuses calls until a fresh init. It
 * fails closed rather than reviving the credentials; a genuine `init`
 * carrying the pinned token re-binds the entry (the simulated 4.0 sequence,
 * tests/lifecycle.test.vitest.mjs).
 *
 * **The dropped-api case, stated honestly.** The store is a `WeakMap` keyed
 * on the context handle, so an entry's lifetime follows its instance's: after
 * `shutdown()` releases it, the entry is collected along with the instance.
 * Two limits remain, both slothlet's own at 3.22.1: a composed api that is
 * dropped WITHOUT a shutdown stays pinned by `asyncContextManager.instances`
 * (the entry stays reachable and the credentials stay in memory), and the
 * reload-after-shutdown refusal above. Consumers should shut their instances
 * down.
 *
 * Even a leaked entry can do nothing a leaf cannot: it answers route-table
 * leaf names only and refuses everything else (the route tables live in the
 * closures, src/lib/auth-client.mjs; the entry carries `call` and `page`
 * alone, frozen).
 */

/** The one store every module copy shares — keyed by the per-instance context handle. */
const bindings = new WeakMap();

/**
 * Binds one composed instance's transport entry to a fresh per-instance key
 * and returns the lifecycle wiring for it.
 *
 * The key is created HERE — an outsider calling `bindInstance` gets a fresh
 * key of their own, which no composed instance's context carries, so their
 * entry can never be reached by a real leaf, let alone intercept one. The
 * `lifecycle` handlers are bound to that one key and ignore
 * `data.instanceID`; the factory passes them as slothlet's config-level
 * `lifecycle` subscribers, so they are re-subscribed on every load and the
 * release wiring survives a reload (a runtime
 * `api.slothlet.lifecycle.on(...)` subscription belongs to the old emitter
 * and is dropped by it).
 *
 * The first genuine `init` pins the lifecycle token slothlet passes as the
 * handler's second argument; every later call must carry the same token. The
 * token is per-instance and unforgeable (slothlet keeps it in a module-private
 * WeakMap), so a stranger driving these handlers through the context store's
 * config copy — the r3 review's route — is refused on every count: no second
 * key, no revival of a shut-down instance, no release of a live one.
 *
 * @param {{ call: Function, page: Function|null }} entry the per-instance
 *   transport entry — exposes ONLY `call(leafName, args)` (the REST /api/v2
 *   route table) and `page(leafName, args)` (the LocalAPI /localapi/v0 route
 *   table); everything else lives behind route names inside the closures
 * @returns {{ key: object, lifecycle: { init: Function, shutdown: Function }}}
 *   `key` goes into the instance's context (`context.tailscale.handle`); the
 *   leaves look their entry up with it
 * @throws {TypeError} from the handlers when a call does not carry the pinned
 *   lifecycle token, or when the first `init` carries none at all
 */
export function bindInstance(entry) {
	// The key is a frozen NULLARY FUNCTION, not a frozen `{}`: a run()/scope()
	// envelope deep-clones the ambient context (slothlet #408), and
	// structuredClone rebuilds a plain object — a plain handle would lose its
	// identity under any run envelope and every leaf inside one would refuse
	// with TRANSPORT_UNAVAILABLE. Slothlet keeps context FUNCTIONS by
	// reference (its documented live-reference rule: "a transport injected into
	// context can ride run()/scope()"), so a nullary frozen function is the one
	// handle shape that survives a run envelope identity-intact. It takes and
	// returns nothing and owns nothing — it is a key, not a transport.
	const key = Object.freeze(function tailscaleInstanceHandle() {});
	let token = null;

	const init = (data, tokenArg) => {
		// The first genuine init pins the token and binds the entry. A call
		// without a token cannot even pin one — otherwise the first stranger to
		// reach the handlers would own the instance.
		if (token === null) {
			if (tokenArg === null || tokenArg === undefined) {
				throw new TypeError("init refused: no lifecycle token — the first init must carry slothlet's per-instance token");
			}
			token = tokenArg;
			bindings.set(key, entry);
			return;
		}
		if (tokenArg !== token) {
			throw new TypeError("init refused: the lifecycle token does not match this instance's pinned token");
		}
		// A revive (the restart's init, or a slothlet that re-inits a shut-down
		// instance) re-binds the same entry under the same key.
		bindings.set(key, entry);
	};

	const shutdown = (data, tokenArg) => {
		if (token === null || tokenArg !== token) {
			throw new TypeError("shutdown refused: the lifecycle token does not match this instance's pinned token");
		}
		bindings.delete(key);
	};

	return { key, lifecycle: { init, shutdown } };
}

/**
 * The entry bound to a per-instance context handle, or null when none is.
 * @param {object|Function} key the handle `bindInstance` returned (as carried
 *   in the instance's context — a function, see `bindInstance`)
 * @returns {{ call: Function, page: Function|null }|null}
 */
export function transportsFor(key) {
	return key !== null && (typeof key === "object" || typeof key === "function") ? (bindings.get(key) ?? null) : null;
}
