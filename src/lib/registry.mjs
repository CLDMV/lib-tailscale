/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/registry.mjs
 *	@Date: 2026-11-28T15:01:46-08:00 (1795906906)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The per-instance transport registry — where the credentials
 * live, one step removed from the context.
 *
 * The composed context carries NO transport: no function that can send an
 * authenticated request, no closure over the OAuth clients, no setter that can
 * reach the token cache (the r2 review's M1 — `context.get()` used to hand
 * back `rest` and `localFetch`, which could send the write token to any host
 * and skip the scope table). Instead the factory registers the transport
 * closures here, under an unforgeable per-instance key, and the context
 * carries that key. The lib transports look the closures up by the key at call
 * time; everything else — an api holder poking at the composed context — finds
 * only a symbol it can do nothing with.
 *
 * The key is a fresh `Symbol()` per instance: it cannot be guessed, minted
 * from a string, or carried across instances, so a caller holding one
 * instance's api cannot reach another instance's transport. The map itself is
 * a WeakMap (keyed by the symbol, which the context holds) so a composed
 * instance is collectable like any other object.
 *
 * Why the registry hangs off a `Symbol.for` registry symbol on `globalThis`:
 * slothlet loads a composed instance's `lib/` modules per instance (the
 * instance-imports hooks mark them), while the entry module the factory runs
 * in is loaded once. A plain module-level Map would therefore be a different
 * object on the factory side and on the leaf side. Slothlet solves the same
 * problem for its own cross-copy state with a `Symbol.for` key on `globalThis`
 * (see `@cldmv/slothlet` instance-imports) — this registry does the same, and
 * the WeakMap inside it keeps the per-instance isolation.
 */

/** The cross-copy registry symbol — the same pattern slothlet itself uses. */
const REGISTRY_STATE = Symbol.for("@cldmv/lib-tailscale.transportRegistry");

/**
 * The one WeakMap every module copy shares.
 * @returns {WeakMap<symbol, { rest: Function, localFetch: Function|null }>}
 */
function registry() {
	let map = globalThis[REGISTRY_STATE];
	if (!map) {
		map = new WeakMap();
		Object.defineProperty(globalThis, REGISTRY_STATE, { value: map, enumerable: false, configurable: true });
	}
	return map;
}

/**
 * Registers an instance's transport closures under its unforgeable key.
 * @param {symbol} key the per-instance key (a fresh Symbol, held by the context)
 * @param {{ rest: Function, localFetch: Function|null }} transports
 */
export function registerTransports(key, transports) {
	registry().set(key, transports);
}

/**
 * The transports registered for an instance, or null when the key is unknown.
 * @param {symbol} key
 * @returns {{ rest: Function, localFetch: Function|null }|null}
 */
export function transportsFor(key) {
	if (key === null || key === undefined) return null;
	return registry().get(key) ?? null;
}

/**
 * Builds a fresh unforgeable per-instance key.
 * @returns {symbol}
 */
export function newInstanceKey() {
	return Symbol("lib-tailscale instance");
}
