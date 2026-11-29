/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/registry.mjs
 *	@Date: 2026-11-28T15:01:46-08:00 (1795906906)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T04:55:00-08:00 (1795947300)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The per-instance transport registry — where the credentials
 * live, one step removed from the context and unreachable from a caller.
 *
 * The composed context carries NO transport: no function that can send an
 * authenticated request, no closure over the OAuth clients, no key of any
 * kind (the r2 review's MA-1 — the context used to carry a per-instance
 * `Symbol` key and the registry used to hang off
 * `globalThis[Symbol.for("@cldmv/lib-tailscale.transportRegistry")]`; the
 * reviewer's probe read the key from `context.get()` and walked the registry
 * straight to a credentialed `rest(url, init, "write", scope)`, sending
 * `DELETE /api/v2/device/<id>` with the bearer token and bypassing scope,
 * dry-run and the route rules). Instead the factory registers the transport
 * closures here, and the lib transports look them up at call time.
 *
 * Three properties make the map private, per the r3 design ruling (the
 * landed reference is lib-unifi r4):
 *
 * 1. **Module-scoped, never globalThis.** The map is a `const` inside this
 *    module. `Symbol.for` is the process-wide symbol registry, so any code
 *    that guesses the name gets the map — that is the same exfil class this
 *    design exists to close. Nothing here touches globalThis (asserted by
 *    tests/exfil.test.vitest.mjs).
 * 2. **One shared copy, loaded through `#registry`.** Slothlet loads the
 *    modules a leaf imports relatively PER INSTANCE (their resolved URLs carry
 *    the instance cache-bust query), while the factory entry's imports load
 *    once — a plain relative import of this module would give the entry and
 *    the leaves two different maps. A `#`-prefixed subpath resolves through
 *    the package `imports` map query-free, so the entry and every leaf get
 *    ONE copy of this module — the same mechanism `@cldmv/slothlet/runtime`
 *    uses. A `#` specifier is also unresolvable from outside the package: no
 *    caller can import this module at all.
 * 3. **No key in the context.** The map is keyed by slothlet's runtime
 *    `instanceID` (the leaves read it from `@cldmv/slothlet/runtime`, the
 *    factory from the composed api's `slothlet.instanceID`). Nothing on the
 *    context identifies the transport — no own property, no symbol property,
 *    nothing JSON or inspect renders.
 *
 * **Keying and slothlet's reload rotation.** Slothlet 3.22.1's plain
 * `reload()` re-loads the instance under a rotated id —
 * `<instanceID>_reload_<Date.now()>` (slothlet.mjs, `reload()`) — without
 * emitting `init` (a reload is the same instance re-reading its modules, not
 * a new one). The registry therefore keys and looks up by the instance id
 * with that one documented rotation suffix stripped, so the entry the
 * cold-start `init` registered stays reachable under the rotated id and a
 * `reload()` never leaves a stale second entry behind. `slothlet_<ts>_<rand>`
 * ids never end in `_reload_<digits>`, so the strip is unambiguous; the 4.0
 * lifecycle sequence (#1072/#1077 — shutdown → reload() → the instance loads
 * again, emitting `init`) is the swap point where this normalization can be
 * dropped and tests/lifecycle.test.vitest.mjs pins both behaviours.
 *
 * **Write-once registration.** `registerTransports` refuses a second
 * registration for a live id — the factory's `init` handler is the only
 * legitimate registrant, and a stranger (or a compromised leaf) cannot
 * replace a live instance's credentialed closures with its own. Registration
 * returns the release function for that one entry; there is deliberately NO
 * exported bulk release — a stranger that can name an instanceID must not be
 * able to drop its entry (release belongs to the instance's own lifecycle
 * wiring, via the config-level `lifecycle` subscribers `lifecycleHandlers`
 * builds — config-level subscribers are re-subscribed on every load, so the
 * release wiring survives a reload, which a runtime
 * `api.slothlet.lifecycle.on(...)` subscription does not).
 *
 * **The dropped-api case, stated honestly.** The store is a strong `Map`
 * (the key is a string — a `WeakMap` cannot key primitives), so it PINS each
 * registered entry — the transport closures with the client credentials and
 * the token cache — until the instance's `shutdown` fires. A caller that
 * abandons a composed api without ever calling `api.slothlet.shutdown()`
 * (or `destroy()`) keeps that instance's credentials reachable, by the
 * registry alone, for the rest of the process's life: the entry is inert
 * (nothing the api exposes reaches it), but its memory is not reclaimed and
 * its token cache is not dropped. That is the accepted cost of keying by a
 * string id — the release is event-driven, not garbage-collected — and it
 * is why every consumer of this library should shut its instances down.
 *
 * Even a leaked transport can do nothing a leaf cannot: the closures answer
 * route-table leaf names only and refuse everything else (the route table
 * lives in the closures, src/lib/auth-client.mjs).
 */

/** The one store every module copy shares — keyed by the instances' base id. */
const transports = new Map();

/**
 * Slothlet 3.22.1 appends `_reload_<Date.now()>` to the instanceID on a plain
 * `reload()` (see the fileoverview). Everything else — the cold-start id, a
 * restart's fresh id, a keepInstanceID reload — passes through unchanged.
 * Both callers validate the id is a non-empty string first.
 * @param {string} instanceID
 * @returns {string} the id with one reload-rotation suffix stripped
 */
function baseId(instanceID) {
	return instanceID.replace(/_reload_\d+$/, "");
}

/**
 * Registers an instance's transport closures under its runtime instanceID.
 * Write-once per live id: a second registration for an id that already has a
 * live entry throws (the factory's `init` handler is the only legitimate
 * registrant — nobody else may swap a live instance's credentialed closures).
 * An id whose entry was released may be registered again (the 4.0 sequence's
 * revive).
 * @param {string} instanceID the composed instance's slothlet instanceID
 * @param {{ call: Function, page: Function|null }} registered the per-instance
 *   transport closures — the entry exposes ONLY `call(leafName, args)` (the
 *   REST /api/v2 route table) and `page(leafName, args)` (the LocalAPI
 *   /localapi/v0 route table); everything else lives behind route names
 *   inside the closures
 * @returns {() => void} the release function for THIS entry — the only way to
 *   drop it, held by the instance's own lifecycle wiring
 * @throws {TypeError} when the instanceID is not a non-empty string, or a
 *   live entry already exists for it
 */
export function registerTransports(instanceID, registered) {
	if (typeof instanceID !== "string" || instanceID === "") {
		throw new TypeError("registerTransports needs the composed instance's slothlet instanceID");
	}
	const key = baseId(instanceID);
	if (transports.has(key)) {
		throw new TypeError(`transports are already registered for ${key} — registration is write-once per instanceID`);
	}
	transports.set(key, registered);
	return () => {
		transports.delete(key);
	};
}

/**
 * The transports registered for an instance, or null when none are.
 * @param {string} instanceID
 * @returns {{ call: Function, page: Function|null }|null}
 */
export function transportsFor(instanceID) {
	if (typeof instanceID !== "string" || instanceID === "") return null;
	return transports.get(baseId(instanceID)) ?? null;
}

/**
 * The ids with a live registered entry — for the registry-path exfil tests'
 * enumeration (the map's keys alone give nothing away: an id reaches an
 * entry only through this module, and an entry can do nothing a leaf cannot).
 * @returns {string[]}
 */
export function registeredIds() {
	return [...transports.keys()];
}

/**
 * The config-level lifecycle handlers that wire the registry to the
 * instance's own life: `init` registers the entry under the new instance's
 * id, `shutdown` releases it. Declared in the `slothlet()` config (not via a
 * runtime `api.slothlet.lifecycle.on(...)`): slothlet re-subscribes
 * config-level handlers on the fresh lifecycle emitter of EVERY load, so the
 * wiring survives a reload — a runtime subscription belongs to the old
 * emitter and is dropped by it. The shutdown handler releases through the
 * release function `init`'s registration returned FOR THAT ID — kept per id,
 * so two registrations this wiring served (a restart's old and new instance)
 * each release their own entry, and a shutdown naming an id this wiring never
 * registered is a no-op: only the instance's own wiring can drop its entry,
 * never a stranger's.
 * @param {{ call: Function, page: Function|null }} entry the per-instance
 *   transport closures the factory built
 * @returns {{ init: (data: {instanceID: string}) => void, shutdown: (data: {instanceID: string}) => void }}
 */
export function lifecycleHandlers(entry) {
	/** @type {Map<string, () => void>} one release per id this wiring registered */
	const releases = new Map();
	return {
		init: ({ instanceID }) => {
			releases.set(baseId(instanceID), registerTransports(instanceID, entry));
		},
		shutdown: ({ instanceID }) => {
			const release = releases.get(baseId(instanceID));
			release?.();
			releases.delete(baseId(instanceID));
		}
	};
}
