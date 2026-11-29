/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/registry.mjs
 *	@Date: 2026-11-28T15:01:46-08:00 (1795906906)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T09:05:00-08:00 (1795971900)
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
 * reload grows the string, and the format is documented rather than
 * contractual — and no lifecycle event carries the new id (a reload emits
 * neither `init` nor `shutdown`). Keying on it means parsing a non-contract
 * format that breaks on the second reload and on the 4.0 rotation (the r3
 * review's M-1 — and the exported register-by-id the old shape carried let a
 * stranger squat the next reload id or a shut-down id, intercepting
 * `keys.create` and `policy.set` bodies). `bindInstance` therefore creates a
 * per-instance key object internally and the factory puts it in the context:
 * the context object is the one reference the factory and the leaves share,
 * and it is `===` itself across `reload()`, `reload({ keepInstanceID: true })`,
 * `restart()` and reload-after-shutdown, because slothlet keeps `context` by
 * identity in the config it restarts from. (At the slothlet 4.0 bump
 * `reload({ keepInstanceID: true })` becomes `reload({ instance: "keep" })` —
 * swap the mention here, in src/index.mjs and the README.) The leaves read the
 * handle straight off the ambient context — no id string is parsed anywhere.
 *
 * **One shared copy, loaded through `#registry`.** Slothlet loads the modules
 * a leaf imports relatively PER INSTANCE (their resolved URLs carry the
 * instance cache-bust query), while the factory entry's imports load once — a
 * plain relative import of this module would give the entry and the leaves
 * two different maps. A `#`-prefixed subpath resolves through the package
 * `imports` map query-free, so the entry and every leaf get ONE copy of this
 * module — the same mechanism `@cldmv/slothlet/runtime` uses. The module is
 * still importable BY FILE PATH from another package, and the store is a
 * module-scoped `WeakMap` that never touches globalThis (asserted by
 * tests/exfil.test.vitest.mjs).
 *
 * **The exported surface is two functions.** `bindInstance(entry, teardown)`
 * creates the key internally and returns `{ key, lifecycle, verify, release }`
 * — an outsider calling it only ever gets a fresh key of their own, which no
 * composed instance's context carries, so their entry can never intercept a
 * real one (a squat is structurally impossible: there is no register-by-id to
 * aim at a victim's key). `transportsFor(key)` reads one entry back. There is
 * deliberately NO exported register, release, overwrite or id enumeration.
 *
 * **The lifecycle handlers are token-gated, and a non-restart shutdown is
 * terminal.** Slothlet copies its config shallowly into the context store, so
 * `asyncContextManager.instances.get(id).config.lifecycle` exposes these very
 * handlers to anyone who can import that module by file path — the r3 review
 * used exactly that to register a second key that outlived shutdown, revive a
 * shut-down instance, and release a live one. The handlers therefore ignore
 * `data.instanceID` entirely (the key they serve is bound in the closure) and
 * pin the lifecycle token — the per-instance value slothlet passes as a
 * handler's second argument — from the first genuine `init`; any later call
 * that does not carry that same token throws. The token is NOT unforgeable —
 * slothlet hands it to every public `lifecycle.on` subscriber as well (a
 * holder of the composed api or the context store captures it from
 * `impl:created`/`impl:changed` after an `api.add`, or from a `shutdown`
 * event), so a stranger holding the store CAN drive these handlers: a fake
 * `shutdown{restart:true}` releases and re-binds a LIVE instance — an accepted
 * denial-of-service (the r5 review's M-3, ruling (a)) that yields no use of
 * the credentials after a genuine shutdown. What no token can do is revive the
 * instance after one: a NON-RESTART shutdown (`data.restart !== true`) is
 * TERMINAL inside this closure — the binding is released, the entry is closed
 * and the credentials and token caches are dropped (the factory's `close`), and
 * no later `init`, with any token, re-binds it; only a fresh `createTailscale()`
 * does. A restart shutdown (`restart: true`) keeps the credentials and the
 * restart's init re-binds the entry.
 *
 * Every `init` invocation is counted, refused ones included (the r5 review's
 * M-2). After composition the factory requires exactly one init call and a
 * bound entry (`verify`): anything else — a stranger's init before the genuine
 * one (the r5 probe P race), with or without a token — poisons the compose,
 * and the factory fails closed with `release` (instance torn down, entry
 * closed, credentials dropped) and a thrown error.
 *
 * **The dropped-api case, stated honestly.** The store is a `WeakMap` keyed
 * on the context handle, so an entry's lifetime follows its instance's: after
 * `shutdown()` releases it, the entry is collected along with the instance.
 * Two limits remain, both slothlet's own at 3.22.1: a composed api that is
 * dropped WITHOUT a shutdown stays pinned by `asyncContextManager.instances`
 * (the entry stays reachable and the credentials stay in memory), and
 * `reload()` after a shutdown emits no `init`, so the library refuses calls
 * until a fresh compose — reload-after-shutdown is refused permanently, since
 * the shutdown that ran was terminal (r5 ruling (a)); a known limitation,
 * fail-closed by design. Consumers should shut their instances down.
 *
 * Even a leaked entry can do nothing a leaf cannot: it answers route-table
 * leaf names only and refuses everything else (the route tables live in the
 * closures, src/lib/auth-client.mjs; the entry carries `call` and `page`
 * alone, frozen) — and after a shutdown it refuses those too (the r5 review's
 * M-1: the entry's `closed` checks).
 */

import { ConfigError } from "./errors.mjs";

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
 * token is NOT unforgeable — slothlet hands it to every public `lifecycle.on`
 * subscriber as well (a holder of the composed api or the context store
 * captures it from `impl:created`/`impl:changed` after an `api.add`, or from
 * a `shutdown` event), so a stranger holding the store CAN drive these
 * handlers: a fake `shutdown{restart:true}` releases and re-binds a LIVE
 * instance — an accepted denial-of-service (the r5 review's M-3, ruling (a))
 * that yields no use of the credentials after a genuine shutdown. What no
 * token can do is revive the instance after one: a NON-RESTART shutdown
 * (`data.restart !== true`) is TERMINAL inside this closure — the binding is
 * released, the entry is closed and the credentials and token caches are
 * dropped (the factory's `close`), and no later `init`, with any token,
 * re-binds it; only a fresh `createTailscale()` does. A restart shutdown
 * (`restart: true`) keeps the credentials and the restart's init re-binds the
 * entry.
 *
 * Every `init` invocation is counted, refused ones included (the r5 review's
 * M-2). After composition the factory requires exactly one init call and a
 * bound entry (`verify`): anything else — a stranger's init before the
 * genuine one (the r5 probe P race), with or without a token — poisons the
 * compose, and the factory fails closed with `release` (instance torn down,
 * entry closed, credentials dropped) and a thrown error.
 *
 * @param {{ call: Function, page: Function|null }} entry the per-instance
 *   transport entry — exposes ONLY `call(leafName, args)` (the REST /api/v2
 *   route table) and `page(leafName, args)` (the LocalAPI /localapi/v0 route
 *   table); everything else lives behind route names inside the closures
 * @param {{ close: Function }} [teardown] the factory's teardown, run ONCE on
 *   a terminal (non-restart) shutdown or a failed verify — it closes the entry
 *   and drops the credentials and the token caches (review M-1: the transport
 *   factories hold their own `close()`; it is never exposed on the entry)
 * @returns {{ key: object, lifecycle: { init: Function, shutdown: Function },
 *   verify: Function, release: Function }}
 *   `key` goes into the instance's context (`context.tailscale.handle`); the
 *   leaves look their entry up with it. `verify` throws unless exactly one
 *   init call has bound the entry (the factory runs it right after
 *   composition); `release` is the factory's unconditional teardown for the
 *   fail-closed path
 * @throws {TypeError} from the handlers when a call does not carry the pinned
 *   lifecycle token or when the first `init` carries none at all, and from
 *   `init` when it arrives after a terminal shutdown (a later `shutdown`
 *   returns quietly); from `verify` when the lifecycle was driven by more
 *   than the factory's one init
 */
export function bindInstance(entry, teardown = null) {
	// The key is a frozen NULLARY FUNCTION, not a frozen `{}`: a run()/scope()
	// envelope deep-clones the ambient context (slothlet #408), and
	// structuredClone rebuilds a plain object — a plain handle would lose its
	// identity under any run envelope and every leaf inside one would refuse
	// with TRANSPORT_UNAVAILABLE. Slothlet keeps context FUNCTIONS by
	// reference (its documented live-reference rule: "a transport injected into
	// context can ride run()/scope()"), so a nullary frozen function is the one
	// handle shape that survives a run envelope identity-intact. An ARROW
	// (not a function declaration — r5 nit): it cannot be constructed with
	// `new` and it has no `.prototype` to mutate. It takes and returns nothing
	// and owns nothing — it is a key, not a transport.
	const key = Object.freeze(() => {});
	let token = null;
	// Every init invocation counts — refused ones included (the r5 review's
	// M-2) — so the factory's post-compose check sees a lifecycle that was
	// driven more than its own one init.
	let initCalls = 0;
	// Set by a terminal (non-restart) shutdown or the factory's release: no
	// later init, with any token, re-binds the entry.
	let terminated = false;

	const init = (data, tokenArg) => {
		initCalls++;
		if (terminated) {
			throw new TypeError(
				"init refused: this instance was terminally shut down — no init, even with the pinned lifecycle token, revives it; it is refused until a fresh compose with createTailscale()"
			);
		}
		// The first genuine init pins the token and registers the entry. A call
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
		// A revive (the restart's init) re-registers the same entry under the
		// same key — a re-init of a TERMINALLY shut-down instance is refused
		// above, no matter which token it carries.
		bindings.set(key, entry);
	};

	const shutdown = (data, tokenArg) => {
		// Once the instance is terminated (a terminal shutdown, or the
		// factory's fail-closed release) the token no longer binds anything and
		// a later shutdown is a no-op — the race path's own best-effort
		// `slothlet.shutdown()` included, which otherwise logs
		// WARNING_LIFECYCLE_HANDLER_ERROR for a refusal that means nothing (the
		// r5 review's N-2).
		if (terminated) return;
		if (token === null || tokenArg !== token) {
			throw new TypeError("shutdown refused: the lifecycle token does not match this instance's pinned token");
		}
		bindings.delete(key);
		if (data?.restart !== true) {
			// The r5 review's M-3, ruling (a): a non-restart shutdown is
			// TERMINAL inside the closure. The entry is closed and the
			// credentials and token caches are dropped (the factory's close),
			// and no later init — with any token, this one included — revives
			// the instance.
			terminated = true;
			teardown?.close();
		}
	};

	/** The factory's post-compose check: exactly one init call, a bound entry. */
	const verify = () => {
		if (initCalls !== 1 || bindings.get(key) !== entry) {
			throw new ConfigError(
				"CONFIG_LIFECYCLE_RACE",
				"the composed instance's lifecycle was driven by another caller before createTailscale's init — refusing the api; compose a fresh instance"
			);
		}
	};

	/** The factory's unconditional teardown for the fail-closed path. */
	const release = () => {
		terminated = true;
		bindings.delete(key);
		teardown?.close();
	};

	return { key, lifecycle: { init, shutdown }, verify, release };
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
