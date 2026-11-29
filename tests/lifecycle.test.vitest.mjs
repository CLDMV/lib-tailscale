/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/lifecycle.test.vitest.mjs
 *	@Date: 2026-11-29T06:30:00-08:00 (1795960200)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T07:30:00-08:00 (1795971000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { createTailscale } from "@cldmv/lib-tailscale";
import { bindInstance, transportsFor } from "#registry";
import { mockFetch, oauthTokenRoute, TAILNET, CLIENT_ID, CLIENT_SECRET, tokenIssuedCount } from "./helpers/routes.mjs";

/**
 * @fileoverview The M-1/M-2/M-3 lifecycle tests: the registry entry's whole
 * life is wired through slothlet's CONFIG-LEVEL `lifecycle` subscribers under
 * a per-instance context handle — `init` binds the entry, `shutdown` releases
 * it — never a runtime `api.slothlet.lifecycle.on(...)`, which a reload drops
 * with the old instance's emitter, and never the runtime instanceID, which a
 * reload rebuilds (3.22.1 appends `_reload_<ts>` to the PREVIOUS id on every
 * reload and emits no event carrying the new one — the r3 review's M-1).
 *
 * Two behaviour sets are pinned here:
 *
 *   - **REAL — slothlet 3.22.1 as installed.** Plain reload() (twice and
 *     three times — the handle is `===` itself across every one), reload({
 *     keepInstanceID: true }) + shutdown, restart(), restart() then reload(),
 *     two instances, and reload-after-shutdown. That last one is the KNOWN
 *     LIMITATION the r4 ruling pinned: slothlet's reload() emits neither init
 *     nor shutdown, so after a reload of a shut-down instance the library
 *     refuses calls until a fresh init — it fails closed rather than reviving
 *     the credentials.
 *   - **SIMULATED — a slothlet that re-inits a shut-down instance** (the 4.0
 *     sequence). 3.22.1 never emits that init, so the sequence is driven
 *     through `bindInstance`'s own lifecycle handlers: shutdown → init (with
 *     the pinned token) → the entry is bound again and the leaf works, while
 *     a call without the token — a stranger driving the handlers through the
 *     context store's config copy — is refused. The handlers ignore
 *     `data.instanceID` entirely, so a 4.0-format id is just data.
 */

const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] };

/** The instance's registry handle, read the way any consumer reads the context. */
const handleOf = async (ts) => (await ts.slothlet.context.get()).tailscale.handle;

describe("REAL — slothlet 3.22.1 as installed", () => {
	test("two and three plain reloads keep the library working — one entry, the same handle", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const handle = await handleOf(ts);
		expect(transportsFor(handle)).not.toBe(null);
		for (let i = 1; i <= 3; i++) {
			await ts.slothlet.reload();
			// The handle is the same object across the reload — the context is
			// kept by identity — and the one entry still answers the leaf.
			expect(await handleOf(ts), `reload ${i}: the handle is the same object`).toBe(handle);
			expect(transportsFor(handle), `reload ${i}: the entry is still bound`).not.toBe(null);
			expect((await ts.dns.get()).nameservers, `reload ${i}: the leaf works`).toHaveLength(2);
		}
		// The token cache rode inside the same closures across every reload —
		// one exchange for the whole sequence.
		expect(tokenIssuedCount(fetch)).toBe(1);
		await ts.slothlet.shutdown();
		expect(transportsFor(handle)).toBe(null);
	});

	test("reload({ keepInstanceID: true }) keeps the entry; shutdown then releases it", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const handle = await handleOf(ts);
		await ts.slothlet.reload({ keepInstanceID: true });
		expect(await handleOf(ts)).toBe(handle);
		expect(transportsFor(handle)).not.toBe(null);
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		await ts.slothlet.shutdown();
		expect(transportsFor(handle)).toBe(null);
	});

	test("restart() re-binds the entry under the same handle, and restart then reload works", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const handle = await handleOf(ts);
		await ts.slothlet.restart();
		// restart() tears the old instance down (shutdown — the entry is
		// released) and builds the new one (init — it is bound again), behind
		// the same api and the same context handle.
		expect(await handleOf(ts)).toBe(handle);
		expect(transportsFor(handle)).not.toBe(null);
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		await ts.slothlet.reload();
		expect(await handleOf(ts)).toBe(handle);
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		await ts.slothlet.shutdown();
		expect(transportsFor(handle)).toBe(null);
	});

	test("two instances keep their entries separate — A's shutdown leaves B working", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const a = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const b = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await a.dns.get();
		await b.dns.get();
		const handleA = await handleOf(a);
		const handleB = await handleOf(b);
		expect(handleA).not.toBe(handleB);
		await a.slothlet.shutdown();
		expect(transportsFor(handleA)).toBe(null);
		expect(transportsFor(handleB)).not.toBe(null);
		expect((await b.dns.get()).nameservers).toHaveLength(2);
		await b.slothlet.shutdown();
		expect(transportsFor(handleB)).toBe(null);
	});

	test("a dropped handle never resolves again after its instance shuts down", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const handle = await handleOf(ts);
		await ts.slothlet.shutdown();
		// A fresh compose gets a fresh handle; the released one stays unknown.
		const again = await createTailscale({ fetch: mockFetch([oauthTokenRoute()]), tailnet: TAILNET, oauth: READ });
		expect(await handleOf(again)).not.toBe(handle);
		expect(transportsFor(handle)).toBe(null);
		await again.slothlet.shutdown();
	});

	test("KNOWN LIMITATION — after reload-after-shutdown the library refuses calls until a fresh init", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const handle = await handleOf(ts);
		await ts.dns.get();
		// Snapshot the wire: the calls so far are the one working dns.get (the
		// token exchange plus its reads) — everything after the shutdown must
		// add nothing.
		const callsBeforeShutdown = fetch.calls.length;
		expect(callsBeforeShutdown).toBeGreaterThan(0);
		await ts.slothlet.shutdown();
		expect(transportsFor(handle)).toBe(null);
		// slothlet 3.22.1 allows reload() on a shut-down instance but emits no
		// init on it (a reload emits neither init nor shutdown), so the binding
		// is not restored — the library fails closed instead of reviving the
		// credentials. A genuine init carrying the pinned token revives it
		// (pinned in the SIMULATED block below).
		await ts.slothlet.reload();
		// The handle itself survives the revive (the context is kept by
		// identity) — what is gone is the binding.
		expect(await handleOf(ts)).toBe(handle);
		expect(transportsFor(handle)).toBe(null);
		await expect(ts.dns.get()).rejects.toMatchObject({ code: "TRANSPORT_UNAVAILABLE" });
		// Nothing rode the wire after the shutdown — no credentialed call.
		expect(fetch.calls).toHaveLength(callsBeforeShutdown);
	});

	test("the released entry is collected along with its instance after a shutdown", async () => {
		// The store is a WeakMap keyed on the handle: once the instance is shut
		// down (the binding released) and the api is dropped, the handle — and
		// with it the entry — is collectable. (A dropped api that was NEVER shut
		// down is pinned by slothlet's own context store at 3.22.1; that pin is
		// slothlet's, not the registry's.)
		const gc = globalThis.gc;
		expect(gc, "the vitest workers run with --expose-gc").toBeTypeOf("function");
		let ts = await createTailscale({ fetch: mockFetch([oauthTokenRoute()]), tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		let handle = await handleOf(ts);
		const ref = new WeakRef(handle);
		await ts.slothlet.shutdown();
		expect(transportsFor(handle)).toBe(null);
		// Drop every strong reference — the api (its context carries the
		// handle) and the local — then collect. (The void reads exist only so
		// the assignments are seen as used; their point is the reference drop.)
		ts = null;
		handle = null;
		void ts;
		void handle;
		for (let i = 0; i < 8; i++) {
			gc();
			await new Promise((resolve) => setTimeout(resolve, 20));
		}
		expect(ref.deref(), "the handle (and with it the entry) is collected after the shutdown").toBeUndefined();
	});
});

describe("SIMULATED — a slothlet that re-inits a shut-down instance (the 4.0 sequence)", () => {
	/** A stand-in entry for the handler-driven sequence; the handlers never invoke it. */
	const standIn = Object.freeze({ call: async () => ({}), page: null });

	test("shutdown → init with the pinned token re-binds the entry — and init without the token is refused", () => {
		const { key, lifecycle } = bindInstance(standIn);
		const token = Symbol("slothlet-lifecycle-token");
		// Cold start: the first genuine init pins the token and binds the entry.
		lifecycle.init({ instanceID: "slothlet_cold", restart: false }, token);
		expect(transportsFor(key)).toBe(standIn);
		// The 4.0 order: shutdown, then the instance loads again → init fires.
		lifecycle.shutdown({ instanceID: "slothlet_cold", restart: false }, token);
		expect(transportsFor(key)).toBe(null);
		// The handlers ignore data.instanceID — a 4.0-format id is just data.
		lifecycle.init({ instanceID: "slothlet_cold_reload_1796000000000_k3x9q", restart: false }, token);
		expect(transportsFor(key)).toBe(standIn);
		// A stranger's init (any token but the pinned one) is refused — no
		// second key, no revive, no interference.
		expect(() => lifecycle.init({ instanceID: "evil-1" })).toThrow(/token/);
		expect(transportsFor(key)).toBe(standIn);
		expect(() => lifecycle.init({ instanceID: "evil-1" }, Symbol("wrong"))).toThrow(/token/);
		expect(transportsFor(key)).toBe(standIn);
		// A stranger's shutdown is refused too — a live entry cannot be dropped.
		expect(() => lifecycle.shutdown({ instanceID: "slothlet_cold" })).toThrow(/token/);
		expect(transportsFor(key)).toBe(standIn);
		// The instance's own shutdown still releases.
		lifecycle.shutdown({ instanceID: "slothlet_cold", restart: false }, token);
		expect(transportsFor(key)).toBe(null);
	});

	test("a first init without any token cannot pin one — the instance is never bound", () => {
		const { key, lifecycle } = bindInstance(standIn);
		expect(() => lifecycle.init({ instanceID: "slothlet_no_token" })).toThrow(/token/);
		expect(transportsFor(key)).toBe(null);
		// And once the genuine init pins the real token, a tokenless stranger
		// still cannot bind or release.
		const token = Symbol("slothlet-lifecycle-token");
		lifecycle.init({ instanceID: "slothlet_real" }, token);
		expect(transportsFor(key)).toBe(standIn);
		expect(() => lifecycle.shutdown({ instanceID: "slothlet_real" })).toThrow(/token/);
		expect(transportsFor(key)).toBe(standIn);
		lifecycle.shutdown({ instanceID: "slothlet_real" }, token);
		expect(transportsFor(key)).toBe(null);
	});

	test("two bindings are independent — one key, one entry, one release each", () => {
		const first = bindInstance(standIn);
		const second = bindInstance(standIn);
		expect(first.key).not.toBe(second.key);
		const token = Symbol("slothlet-lifecycle-token");
		first.lifecycle.init({ instanceID: "a" }, token);
		second.lifecycle.init({ instanceID: "b" }, token);
		expect(transportsFor(first.key)).toBe(standIn);
		expect(transportsFor(second.key)).toBe(standIn);
		first.lifecycle.shutdown({ instanceID: "a" }, token);
		expect(transportsFor(first.key)).toBe(null);
		expect(transportsFor(second.key)).toBe(standIn);
		second.lifecycle.shutdown({ instanceID: "b" }, token);
		expect(transportsFor(second.key)).toBe(null);
	});
});
