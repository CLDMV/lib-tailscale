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
 * The store is a `Map` (the key is the instanceID STRING — a WeakMap cannot
 * key primitives) and every entry is removed when its instance shuts down
 * (`releaseTransports`, wired to the composed api's `shutdown` lifecycle
 * event), so the credentials never outlive the instance they serve.
 *
 * Even a leaked transport can do nothing a leaf cannot: the closures answer
 * route-table leaf names only and refuse everything else (the route table
 * lives in the closures, src/lib/auth-client.mjs).
 */

/** The one store every module copy shares — keyed by runtime instanceID. */
const transports = new Map();

/**
 * Registers an instance's transport closures under its runtime instanceID.
 * @param {string} instanceID the composed instance's slothlet instanceID
 * @param {{ rest: object, local: object|null }} registered the per-instance
 *   transport closures ({ rest: { call } } and { localCall } | null)
 */
export function registerTransports(instanceID, registered) {
	if (typeof instanceID !== "string" || instanceID === "") {
		throw new TypeError("registerTransports needs the composed instance's slothlet instanceID");
	}
	transports.set(instanceID, registered);
}

/**
 * The transports registered for an instance, or null when none are.
 * @param {string} instanceID
 * @returns {{ rest: object, local: object|null }|null}
 */
export function transportsFor(instanceID) {
	if (typeof instanceID !== "string" || instanceID === "") return null;
	return transports.get(instanceID) ?? null;
}

/**
 * Drops an instance's registered transports (the composed api's shutdown).
 * After this the credentials are unreachable from anywhere in the process.
 * @param {string} instanceID
 */
export function releaseTransports(instanceID) {
	if (typeof instanceID !== "string" || instanceID === "") return;
	transports.delete(instanceID);
}
