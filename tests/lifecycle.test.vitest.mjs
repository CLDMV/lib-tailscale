/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/lifecycle.test.vitest.mjs
 *	@Date: 2026-11-29T06:30:00-08:00 (1795960200)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T08:50:00-08:00 (1795971000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test, vi } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createTailscale } from "@cldmv/lib-tailscale";
import { bindInstance, transportsFor } from "#registry";
import {
	mockFetch,
	oauthTokenRoute,
	TAILNET,
	CLIENT_ID,
	CLIENT_SECRET,
	WRITE_CLIENT_ID,
	WRITE_CLIENT_SECRET,
	tokenIssuedCount
} from "./helpers/routes.mjs";

/**
 * @fileoverview The lifecycle tests: the registry entry's whole life is wired
 * through slothlet's CONFIG-LEVEL `lifecycle` subscribers under a per-instance
 * context handle — `init` binds the entry, `shutdown` releases it — never a
 * runtime `api.slothlet.lifecycle.on(...)`, which a reload drops with the old
 * instance's emitter, and never the runtime instanceID, which a reload
 * rebuilds (3.22.1 appends `_reload_<ts>` to the PREVIOUS id on every reload
 * and emits no event carrying the new one — the r3 review's M-1).
 *
 * Two behaviour sets are pinned here:
 *
 *   - **REAL — slothlet 3.22.1 as installed.** Plain reload() (twice and
 *     three times — the handle is `===` itself across every one), reload({
 *     keepInstanceID: true }) + shutdown, restart(), restart() then reload(),
 *     two instances, and reload-after-shutdown. That last one fails closed:
 *     slothlet's reload() emits neither init nor shutdown, and the shutdown
 *     that already ran was TERMINAL — reload-after-shutdown is refused until
 *     a fresh compose, with any token (the r5 ruling (a)).
 *   - **SIMULATED — a slothlet that re-inits a shut-down instance** (the 4.0
 *     sequence). 3.22.1 never emits that init, so the sequence is driven
 *     through `bindInstance`'s own lifecycle handlers. The r5 ruling ((a)) is
 *     pinned here: a NON-RESTART shutdown (`data.restart !== true`) is
 *     TERMINAL inside the closure — no later init, with any token, re-binds
 *     the entry; only a fresh compose does — while a restart shutdown
 *     (`restart: true`) keeps the credentials and the restart's init re-binds.
 *
 * The r5 block adds the token-gated lifecycle must-fixes against the REAL
 * instance: a held entry sends nothing after its shutdown (M-1, an in-flight
 * call included), a stranger that drives the lifecycle before the factory's
 * init poisons the compose, which fails closed (M-2, the r5 probe P), a
 * non-restart shutdown is terminal — a token captured from a public lifecycle
 * event cannot revive it (M-3, ruling (a)), and the real factory handlers are
 * driven with the real token (S-1).
 *
 * The lifecycle token is NOT a secret: slothlet hands it to every public
 * `lifecycle.on` subscriber as well (capture routes pinned below — a
 * `shutdown` event, and `impl:created`/`impl:changed` after an `api.add`), so
 * a holder of the composed api or the context store can drive these handlers:
 * a fake `shutdown{restart:true}` releases and re-binds a LIVE instance (the
 * accepted denial-of-service, S-1) and `restart:false` ends the instance for
 * good. Neither yields any use of the credentials after a genuine shutdown —
 * the terminal step closes the entry and drops them — and no init revives a
 * shut-down instance.
 */

const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read", "devices:core:read"] };
const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["dns", "auth_keys"] };

/** The instance's registry handle, read the way any consumer reads the context. */
const handleOf = async (ts) => (await ts.slothlet.context.get()).tailscale.handle;

/** A recorded wire call that carries a Basic or Bearer credential. */
const credentialed = (call) => {
	const authorization = String(call.headers?.Authorization ?? call.headers?.authorization ?? "");
	return authorization.startsWith("Basic ") || authorization.startsWith("Bearer ");
};

/**
 * The lifecycle token, captured the way the r5 review proved a store-holder
 * can: from the public `impl:created` / `impl:changed` events a toy `api.add`
 * emits, which carry the same token the config handlers get.
 * @param {object} ts the composed instance
 * @param {string} name the toy api's mount name (unique per call)
 * @returns {Promise<symbol>} the captured per-instance lifecycle token
 */
async function capturedToken(ts, name) {
	const toy = await mkdtemp(join(tmpdir(), `${name}-toy-`));
	try {
		await writeFile(join(toy, "ping.mjs"), "export function ping() { return 'pong'; }\n");
		let tok = null;
		for (const event of ["impl:created", "impl:changed"]) {
			ts.slothlet.lifecycle.on(event, (data, token) => {
				if (typeof token === "symbol") tok = token;
			});
		}
		await ts.slothlet.api.add([name], toy);
		expect(typeof tok, "the lifecycle token is reachable from a public subscriber").toBe("symbol");
		return tok;
	} finally {
		await rm(toy, { recursive: true, force: true });
	}
}

/**
 * The slothlet context-async module — the context store the factory config is
 * copied into (the outside consumer's route; the npm package ships dist/, a
 * checkout src/ — try both).
 */
async function contextAsync() {
	const sdir = new URL("./", import.meta.resolve("@cldmv/slothlet/package.json"));
	for (const rel of ["dist/lib/handlers/context-async.mjs", "src/lib/handlers/context-async.mjs"]) {
		try {
			return await import(new URL(rel, sdir));
		} catch {
			/* try the other layout */
		}
	}
	throw new Error("no context-async module in the installed slothlet");
}

const CA = await contextAsync();

/** The composed instance's context store — `config.lifecycle` on it is the very handlers. */
const storeOf = (instanceID) => CA.asyncContextManager.instances.get(instanceID);

/**
 * Waits until `predicate()` holds, spinning the macrotask queue; fails the
 * caller's assertion after ~2 s instead of hanging.
 * @param {() => boolean} predicate
 * @returns {Promise<void>}
 */
async function waitFor(predicate) {
	for (let i = 0; i < 2000 && !predicate(); i++) {
		await new Promise((resolve) => setTimeout(resolve, 1));
	}
	expect(predicate(), "the awaited condition never held").toBe(true);
}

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
		// the same api and the same context handle. A restart's shutdown
		// carries data.restart === true, so it is NOT terminal (r5 ruling (a))
		// — the credentials stay inside the closures and the restart's init
		// re-binds the same entry.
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

	test("a reload after the shutdown is refused until a fresh compose — no init revives it", async () => {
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
		// is not restored. And under the r5 ruling (a) the shutdown that ran
		// was TERMINAL: even a genuine init carrying the pinned token would be
		// refused — reload-after-shutdown stays refused until a fresh compose,
		// with any token. The library fails closed rather than reviving the
		// credentials.
		await ts.slothlet.reload();
		// The handle itself survives the reload (the context is kept by
		// identity) — what is gone is the binding, permanently.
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
		//
		// RECHECK AT THE SLOTHLET 4.0 BUMP (r5 S-3): both the context store's
		// pinning and the lifecycle/token plumbing are being reworked there
		// (slothlet#1080) — re-run this test against the new store before
		// trusting the collection behaviour on 4.0.
		//
		// Retention note (the r5 review): each compose→shutdown cycle keeps
		// about 1 MB of memory — every instance imports its files under its own
		// cache-busted URL and Node never unloads an ES module, so those module
		// records stay resident (slothlet-confirmed, expected on 3.22.1 and
		// next; slothlet#1080 is where it is being documented). What this test
		// pins is narrower: the registry entry and the context handle themselves
		// are collected. The library does not build around the per-instance
		// module cost.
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

describe("r5 — the token-gated lifecycle is closed over the credentials", () => {
	test("M-1 — a held entry cannot send anything after its instance shuts down", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const lf = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: READ,
			writeOauth: WRITE,
			localApi: { fetch: lf, socket: "/var/run/tailscale/tailscaled.socket" }
		});
		await ts.dns.get();
		const entry = transportsFor(await handleOf(ts));
		expect(entry, "the entry is bound while the instance is live").not.toBe(null);
		const from = fetch.calls.length;
		const lfrom = lf.calls.length;
		await ts.slothlet.shutdown();
		// The captured entry is dead: every dispatch refuses, and nothing — no
		// OAuth exchange, no bearer REST call, no LocalAPI call — rides the
		// wire afterwards.
		await expect(entry.call("devices.list", {})).rejects.toMatchObject({ code: "TRANSPORT_UNAVAILABLE" });
		await expect(entry.call("keys.create", { body: { capabilities: [] } })).rejects.toMatchObject({
			code: "TRANSPORT_UNAVAILABLE"
		});
		await expect(entry.page("local.status", {})).rejects.toMatchObject({ code: "TRANSPORT_UNAVAILABLE" });
		await expect(entry.page("local.prefs.patch", { body: { RouteAll: true } })).rejects.toMatchObject({
			code: "TRANSPORT_UNAVAILABLE"
		});
		expect(
			fetch.calls.slice(from),
			`wire calls after the shutdown: ${JSON.stringify(fetch.calls.slice(from).map((call) => `${call.method} ${call.pathname}`))}`
		).toHaveLength(0);
		expect(lf.calls.slice(lfrom), "no LocalAPI call after the shutdown").toHaveLength(0);
	});

	test("M-1 — a call in flight when the shutdown lands sends nothing further, the 401 retry included", async () => {
		// A fetch that answers the token exchange at once and holds the first
		// devices GET in flight until the test releases it with a 401 — the
		// shutdown lands while the call is mid-flight, and the retry path (the
		// token await plus the second send) must refuse, not go back out.
		const calls = [];
		let releaseGet = null;
		const gate = new Promise((resolve) => (releaseGet = resolve));
		const fetch = async (url, init = {}) => {
			const parsed = new URL(String(url));
			calls.push({ url: parsed.toString(), pathname: parsed.pathname, method: init.method ?? "GET", headers: init.headers ?? {} });
			if (parsed.pathname === "/api/v2/oauth/token") {
				return new Response(
					JSON.stringify({ access_token: "tskey-01-DOC0123456789abcdefghijklmnopqrstuvwxyz", token_type: "Bearer", expires_in: 3600 }),
					{ status: 200 }
				);
			}
			await gate;
			return new Response(JSON.stringify({ message: "stale token" }), { status: 401 });
		};
		fetch.calls = calls;
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const entry = transportsFor(await handleOf(ts));
		expect(entry, "the entry is bound while the instance is live").not.toBe(null);
		const pending = entry.call("devices.list", {});
		pending.catch(() => {}); // observed — the awaited rejection below reports it
		// Wait until the bearer GET is on the wire — the call is in flight.
		await waitFor(() => calls.some((call) => call.pathname === `/api/v2/tailnet/${TAILNET}/devices`));
		const inFlightAt = calls.length;
		await ts.slothlet.shutdown();
		// Release the held 401: the in-flight request's answer comes back after
		// the shutdown. The 401 retry must not send a second request.
		releaseGet();
		let refusal = null;
		try {
			await pending;
		} catch (error) {
			refusal = error?.code ?? null;
		}
		expect(refusal, "the in-flight call is refused at the retry instead of re-sending").toBe("TRANSPORT_UNAVAILABLE");
		expect(
			calls.slice(inFlightAt),
			`no further wire calls after the shutdown: ${JSON.stringify(calls.slice(inFlightAt).map((call) => `${call.method} ${call.pathname}`))}`
		).toHaveLength(0);
	});

	test("M-1 — an OAuth exchange in flight when the shutdown lands sends nothing further, the token included", async () => {
		// The lib-unifi r6 IF analogue: an exchange that resolves after the
		// close must not carry its token anywhere — the call refuses and the
		// cache refills with nothing. The exchange fetch itself is gated, the
		// shutdown lands mid-exchange, then the gate is released.
		const calls = [];
		let releaseExchange = null;
		const gate = new Promise((resolve) => (releaseExchange = resolve));
		const fetch = async (url, init = {}) => {
			const parsed = new URL(String(url));
			calls.push({ url: parsed.toString(), pathname: parsed.pathname, method: init.method ?? "GET", headers: init.headers ?? {} });
			if (parsed.pathname === "/api/v2/oauth/token") {
				await gate;
				return new Response(
					JSON.stringify({ access_token: "tskey-01-DOC0123456789abcdefghijklmnopqrstuvwxyz", token_type: "Bearer", expires_in: 3600 }),
					{ status: 200 }
				);
			}
			return new Response(JSON.stringify({ nameservers: ["192.0.2.53", "198.51.100.53"] }), { status: 200 });
		};
		fetch.calls = calls;
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const entry = transportsFor(await handleOf(ts));
		expect(entry, "the entry is bound while the instance is live").not.toBe(null);
		const pending = entry.call("dns.nameservers.get", {});
		pending.catch(() => {}); // observed — the awaited rejection below reports it
		// Wait until the Basic-auth exchange is on the wire — it is in flight.
		await waitFor(() => calls.some((call) => call.pathname === "/api/v2/oauth/token"));
		const inFlightAt = calls.length;
		await ts.slothlet.shutdown();
		// Release the held exchange: its answer comes back after the shutdown.
		releaseExchange();
		let refusal = null;
		try {
			await pending;
		} catch (error) {
			refusal = error?.code ?? null;
		}
		expect(refusal, "the in-flight exchange's call is refused, not sent").toBe("TRANSPORT_UNAVAILABLE");
		expect(
			calls.slice(inFlightAt),
			`no credentialed call after the shutdown: ${JSON.stringify(calls.slice(inFlightAt).map((call) => `${call.method} ${call.pathname}`))}`
		).toHaveLength(0);
	});

	test("IF2 — the write client's exchange is in flight when the shutdown lands: no bearer call goes out", async () => {
		// keys.create resolves to the writeOauth client (only it declares
		// auth_keys), so the one exchange this test gates is the write client's —
		// the read exchange analogue above does not cover it. The exchange-await
		// checks inside tokenFor (auth-client.mjs :489 after the fetch, :499
		// before the cache refill) are defence in depth with no effect on what
		// goes on the wire — the wire is kept clean by the closed check after
		// the token await (:702) and the send's own check before every fetch
		// including the retry (:687); :702 is the check that carries the load
		// (the r5 review's S-2: this shape had no red test at 8bcf826).
		const calls = [];
		let releaseExchange = null;
		const gate = new Promise((resolve) => (releaseExchange = resolve));
		const fetch = async (url, init = {}) => {
			const parsed = new URL(String(url));
			calls.push({ url: parsed.toString(), pathname: parsed.pathname, method: init.method ?? "GET", headers: init.headers ?? {} });
			if (parsed.pathname === "/api/v2/oauth/token") {
				await gate;
				return new Response(
					JSON.stringify({ access_token: "tskey-01-DOC0123456789abcdefghijklmnopqrstuvwxyz", token_type: "Bearer", expires_in: 3600 }),
					{ status: 200 }
				);
			}
			return new Response(JSON.stringify({}), { status: 200 });
		};
		fetch.calls = calls;
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		const entry = transportsFor(await handleOf(ts));
		expect(entry, "the entry is bound while the instance is live").not.toBe(null);
		const pending = entry.call("keys.create", { body: { capabilities: [] } });
		pending.catch(() => {}); // observed — the awaited rejection below reports it
		// Wait until the write client's Basic-auth exchange is on the wire.
		await waitFor(() => calls.some((call) => call.pathname === "/api/v2/oauth/token"));
		const inFlightAt = calls.length;
		await ts.slothlet.shutdown();
		// Release the held exchange: its answer comes back after the shutdown.
		releaseExchange();
		let refusal = null;
		try {
			await pending;
		} catch (error) {
			refusal = error?.code ?? null;
		}
		expect(refusal, "the write client's in-flight exchange refuses its call").toBe("TRANSPORT_UNAVAILABLE");
		expect(
			calls.slice(inFlightAt).filter(credentialed),
			`no credentialed call after the shutdown: ${JSON.stringify(calls.slice(inFlightAt).map((call) => `${call.method} ${call.pathname}`))}`
		).toHaveLength(0);
	});

	test("IF3 — the shutdown lands while the token response is being parsed: the token is refused, nothing is sent", async () => {
		// The exchange fetch has already answered when the shutdown lands — the
		// body delivery is held, so the shutdown lands inside the
		// `response.json()` await, after the :489 check has passed. The parse's
		// own guard (:499, the cache writer) refuses before the token is stored.
		// Like :489, :499 has no effect on what goes on the wire — the closed
		// check after the token await (:702) is what keeps the wire clean (the
		// r5 review's S-2); this test pins the refusal and the empty wire both.
		const calls = [];
		let bodyStarted = false;
		let releaseBody = null;
		const gate = new Promise((resolve) => (releaseBody = resolve));
		const encoder = new TextEncoder();
		const tokenJson = JSON.stringify({
			access_token: "tskey-01-DOC0123456789abcdefghijklmnopqrstuvwxyz",
			token_type: "Bearer",
			expires_in: 3600
		});
		const fetch = async (url, init = {}) => {
			const parsed = new URL(String(url));
			calls.push({ url: parsed.toString(), pathname: parsed.pathname, method: init.method ?? "GET", headers: init.headers ?? {} });
			if (parsed.pathname === "/api/v2/oauth/token") {
				const body = new ReadableStream({
					pull(controller) {
						// response.json() is pulling — the parse await is where the
						// shutdown must land. Hold the body until released.
						bodyStarted = true;
						return gate.then(() => {
							controller.enqueue(encoder.encode(tokenJson));
							controller.close();
						});
					}
				});
				return new Response(body, { status: 200, headers: { "Content-Type": "application/json" } });
			}
			return new Response(JSON.stringify({ nameservers: ["192.0.2.53", "198.51.100.53"] }), { status: 200 });
		};
		fetch.calls = calls;
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const entry = transportsFor(await handleOf(ts));
		expect(entry, "the entry is bound while the instance is live").not.toBe(null);
		const pending = entry.call("dns.nameservers.get", {});
		pending.catch(() => {}); // observed — the awaited rejection below reports it
		// Wait until the parse is reading the gated body — past :489.
		await waitFor(() => bodyStarted);
		const inFlightAt = calls.length;
		await ts.slothlet.shutdown();
		// Release the held body: the parse completes after the shutdown.
		releaseBody();
		let refusal = null;
		try {
			await pending;
		} catch (error) {
			refusal = error?.code ?? null;
		}
		expect(refusal, "the parsed token is refused — the call rejects, nothing is stored or sent").toBe("TRANSPORT_UNAVAILABLE");
		expect(
			calls.slice(inFlightAt).filter(credentialed),
			`no credentialed call after the shutdown: ${JSON.stringify(calls.slice(inFlightAt).map((call) => `${call.method} ${call.pathname}`))}`
		).toHaveLength(0);
	});

	test("IF7 — a LocalAPI call in flight when the shutdown lands answers, and nothing further is sent", async () => {
		// The request was already on the wire when the shutdown landed, and the
		// LocalAPI carries no credential — its answer resolves (the r5 review's
		// IF7 row). What is pinned: no further LocalAPI call follows, and a
		// dispatch that starts after the shutdown refuses.
		const lcalls = [];
		let releaseLocal = null;
		const localGate = new Promise((resolve) => (releaseLocal = resolve));
		const lf = async (url, init = {}) => {
			lcalls.push({ url: String(url), method: init?.method ?? "GET" });
			await localGate;
			return new Response(JSON.stringify({ BackendState: "Running" }), { status: 200 });
		};
		lf.calls = lcalls;
		const ts = await createTailscale({
			fetch: mockFetch([oauthTokenRoute()]),
			tailnet: TAILNET,
			oauth: READ,
			localApi: { fetch: lf, socket: "/var/run/tailscale/tailscaled.socket" }
		});
		const entry = transportsFor(await handleOf(ts));
		expect(entry, "the entry is bound while the instance is live").not.toBe(null);
		const pending = entry.page("local.status", {});
		// Wait until the LocalAPI GET is on the wire.
		await waitFor(() => lcalls.length > 0);
		const lfrom = lcalls.length;
		await ts.slothlet.shutdown();
		// Release the held call: its answer comes back after the shutdown.
		releaseLocal();
		const response = await pending;
		expect(response.status, "the in-flight LocalAPI answer resolves — it was sent before the shutdown").toBe(200);
		expect(lcalls.slice(lfrom), "no LocalAPI call after the shutdown").toHaveLength(0);
		await expect(entry.page("local.status", {})).rejects.toMatchObject({ code: "TRANSPORT_UNAVAILABLE" });
		expect(lcalls.slice(lfrom), "the refused dispatch sent nothing").toHaveLength(0);
	});

	test("IF8 — a shutdown landing mid-dispatch on a LocalAPI call refuses with the typed error, not a raw TypeError", async () => {
		// The review's IF8b: the hostile addr's toString drives the TERMINAL
		// shutdown synchronously — through the captured store's own lifecycle
		// handlers with the pinned token (the documented capture route) —
		// between page's entry check and the send. By the time the dispatch
		// reaches the send, the injected fetch is already null, and the call
		// must refuse with the typed TRANSPORT_UNAVAILABLE instead of dying on
		// the null fetch (review N-1: at 8bcf826 this was a raw TypeError).
		// Nothing rides the local wire either way.
		const lcalls = [];
		const lf = async (url, init = {}) => {
			lcalls.push({ url: String(url), method: init?.method ?? "GET" });
			return new Response(JSON.stringify({ BackendState: "Running" }), { status: 200 });
		};
		lf.calls = lcalls;
		const ts = await createTailscale({
			fetch: mockFetch([oauthTokenRoute()]),
			tailnet: TAILNET,
			oauth: READ,
			localApi: { fetch: lf, socket: "/var/run/tailscale/tailscaled.socket" }
		});
		const entry = transportsFor(await handleOf(ts));
		expect(entry, "the entry is bound while the instance is live").not.toBe(null);
		const lc = storeOf(ts.slothlet.instanceID).config.lifecycle;
		// The token capture route the r5 review proved: the store-holder mounts
		// a toy api dir and the PUBLIC impl:created / impl:changed events carry
		// the same token the config handlers get.
		const toy = await mkdtemp(join(tmpdir(), "lt6-toy-"));
		try {
			await writeFile(join(toy, "ping.mjs"), "export function ping() { return 'pong'; }\n");
			let tok = null;
			for (const event of ["impl:created", "impl:changed"]) {
				ts.slothlet.lifecycle.on(event, (data, token) => {
					if (typeof token === "symbol") tok = token;
				});
			}
			await ts.slothlet.api.add(["lt6toy"], toy);
			expect(typeof tok, "the lifecycle token is reachable from a public subscriber").toBe("symbol");
			const lfrom = lcalls.length;
			const hostile = {
				toString() {
					lc.shutdown({ instanceID: ts.slothlet.instanceID }, tok);
					return "100.100.100.100";
				}
			};
			await expect(entry.page("local.whois", { addr: hostile })).rejects.toMatchObject({ code: "TRANSPORT_UNAVAILABLE" });
			expect(lcalls.slice(lfrom), "nothing rode the local wire").toHaveLength(0);
			expect(transportsFor(await handleOf(ts)), "the mid-dispatch shutdown is terminal — the binding is gone").toBe(null);
		} finally {
			await rm(toy, { recursive: true, force: true });
		}
	});

	test("H-call — a hostile body toJSON that runs the terminal shutdown cannot send after it (the unifi r7 H-class invariant)", async () => {
		// unifi r7's H1/H3: the caller's toJSON ran AFTER the credentials were
		// read and BEFORE fetch, with no re-check in between, so one credentialed
		// request went out after the shutdown. Here the body stringify runs
		// BEFORE the token await, and between the token read and the fetch only
		// the closed checks run (auth-client.mjs :702 after the token await, the
		// send's own :687 before every fetch including the retry) — no caller
		// code. Confirmation, not red-first: the stringify-time shutdown lands
		// before tokenFor, whose entry check (:440) refuses the closed dispatch.
		const calls = [];
		const fetch = async (url, init = {}) => {
			const parsed = new URL(String(url));
			calls.push({ url: parsed.toString(), pathname: parsed.pathname, method: init.method ?? "GET", headers: init.headers ?? {} });
			if (parsed.pathname === "/api/v2/oauth/token") {
				return new Response(
					JSON.stringify({ access_token: "tskey-01-DOC0123456789abcdefghijklmnopqrstuvwxyz", token_type: "Bearer", expires_in: 3600 }),
					{ status: 200 }
				);
			}
			return new Response(JSON.stringify({}), { status: 200 });
		};
		fetch.calls = calls;
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		const entry = transportsFor(await handleOf(ts));
		expect(entry, "the entry is bound while the instance is live").not.toBe(null);
		const lc = storeOf(ts.slothlet.instanceID).config.lifecycle;
		const tok = await capturedToken(ts, "lt6hcall");
		const from = calls.length;
		const hostile = {
			toJSON: () => (lc.shutdown({ instanceID: ts.slothlet.instanceID }, tok), { capabilities: [] })
		};
		await expect(entry.call("keys.create", { body: hostile })).rejects.toMatchObject({ code: "TRANSPORT_UNAVAILABLE" });
		// Nothing at all rode the wire after the hostile code ran — no exchange,
		// no bearer call (the shutdown preceded the token read entirely).
		expect(
			calls.slice(from),
			`wire calls after the hostile toJSON: ${JSON.stringify(calls.slice(from).map((call) => `${call.method} ${call.pathname}`))}`
		).toHaveLength(0);
		expect(transportsFor(await handleOf(ts)), "the hostile shutdown is terminal — the binding is gone").toBe(null);
	});

	test("H-page — a hostile body toJSON on a LocalAPI call refuses with the typed error (the unifi r7 H-class invariant)", async () => {
		// The same class on the LocalAPI side: the body stringify ran as a fetch
		// argument — after the closed checks — so a toJSON driving the terminal
		// shutdown landed between the last check and the send, and the dispatch
		// died on the now-null injected fetch instead of refusing. The stringify
		// now runs BEFORE the final closed check, so no caller code runs between
		// it and the send (red-first: this was a raw TypeError before the fix).
		const lcalls = [];
		const lf = async (url, init = {}) => {
			lcalls.push({ url: String(url), method: init?.method ?? "GET" });
			return new Response(JSON.stringify({ ok: true }), { status: 200 });
		};
		lf.calls = lcalls;
		const ts = await createTailscale({
			fetch: mockFetch([oauthTokenRoute()]),
			tailnet: TAILNET,
			oauth: READ,
			localApi: { fetch: lf, socket: "/var/run/tailscale/tailscaled.socket" }
		});
		const entry = transportsFor(await handleOf(ts));
		expect(entry, "the entry is bound while the instance is live").not.toBe(null);
		const lc = storeOf(ts.slothlet.instanceID).config.lifecycle;
		const tok = await capturedToken(ts, "lt6hpage");
		const hostile = {
			toJSON: () => (lc.shutdown({ instanceID: ts.slothlet.instanceID }, tok), { MaskedPrefs: {} })
		};
		await expect(entry.page("local.prefs.patch", { body: hostile })).rejects.toMatchObject({ code: "TRANSPORT_UNAVAILABLE" });
		expect(lcalls, "nothing rode the local wire").toHaveLength(0);
		expect(transportsFor(await handleOf(ts)), "the hostile shutdown is terminal — the binding is gone").toBe(null);
	});

	test("M-2 — a stranger that drives the lifecycle before the factory's init poisons the compose, which fails closed", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const before = new Set(CA.asyncContextManager.instances.keys());
		const evil = Symbol("evil-pin");
		let raced = null;
		let stop = false;
		// Probe P (r5): the store exists — config.lifecycle on it — before the
		// genuine init emits, so a stranger polling the context manager pins its
		// own token first. The factory counts every init invocation and refuses
		// the composed api unless exactly its own init bound the entry.
		const poll = () => {
			if (stop) return;
			for (const [id, store] of CA.asyncContextManager.instances) {
				if (!before.has(id) && store?.config?.lifecycle?.init && raced === null) {
					try {
						store.config.lifecycle.init({ instanceID: "evil" }, evil);
						raced = { id, pinned: true };
					} catch (error) {
						raced = { id, pinned: false, error: error?.message };
					}
				}
			}
			setImmediate(poll);
		};
		setImmediate(poll);
		let composeError = null;
		try {
			await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		} catch (error) {
			composeError = error;
		}
		stop = true;
		// Fail-closed either way: whether the stranger's init pinned its own
		// token (the probe P race) or was refused after the genuine one, the
		// lifecycle was driven by more than the factory's one init.
		expect(composeError, `the compose must fail closed (race: ${JSON.stringify(raced)})`).toMatchObject({
			code: "CONFIG_LIFECYCLE_RACE"
		});
		// No credentialed call rode the wire in the poisoned compose either way.
		expect(fetch.calls.filter(credentialed)).toHaveLength(0);
	});

	test("M-2 companion — the pinned-token race logs exactly the init handler warning, and that is an accepted signal (the race-warning ruling)", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const before = new Set(CA.asyncContextManager.instances.keys());
		const evil = Symbol("evil-pin");
		let raced = null;
		let stop = false;
		// The probe P shape again, this time pinned: the stranger pins its own
		// token BEFORE the genuine init, so the factory's init refuses by throw
		// against the stranger's token — and slothlet logs that handler throw.
		// The race path's own shutdown is quiet: the factory's fail-closed
		// release terminates the closure first, and a shutdown after that
		// returns without throwing (the r5 review's N-2), so no shutdown
		// warning is logged. The race-warning ruling: the remaining
		// WARNING_LIFECYCLE_HANDLER_ERROR entry is ACCEPTED — it only appears
		// during an attack and is a useful signal. This test pins exactly that
		// set: a later change that silences the init warning — or reintroduces
		// a shutdown one — gets caught.
		const poll = () => {
			if (stop) return;
			for (const [id, store] of CA.asyncContextManager.instances) {
				if (!before.has(id) && store?.config?.lifecycle?.init && raced === null) {
					try {
						store.config.lifecycle.init({ instanceID: "evil" }, evil);
						raced = { id, pinned: true };
					} catch (error) {
						raced = { id, pinned: false, error: error?.message };
					}
				}
			}
			setImmediate(poll);
		};
		setImmediate(poll);
		const warnings = [];
		const spy = vi.spyOn(console, "warn").mockImplementation((...parts) => warnings.push(parts.map(String).join(" ")));
		let composeError = null;
		try {
			await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		} catch (error) {
			composeError = error;
		} finally {
			stop = true;
			spy.mockRestore();
		}
		expect(raced?.pinned, "the stranger must have pinned first for this test to mean anything").toBe(true);
		expect(composeError, "the pinned race still fails closed").toMatchObject({ code: "CONFIG_LIFECYCLE_RACE" });
		expect(fetch.calls.filter(credentialed), "no credentialed call rides the wire in the poisoned compose").toHaveLength(0);
		expect(
			warnings.some((line) => line.includes("WARNING_LIFECYCLE_HANDLER_ERROR") && line.includes("event 'init'")),
			"the pinned-token race must log the init handler warning — accepted signal, not to be silenced"
		).toBe(true);
		expect(
			warnings.some((line) => line.includes("WARNING_LIFECYCLE_HANDLER_ERROR") && line.includes("event 'shutdown'")),
			"the pinned race's own shutdown must stay quiet — the fail-closed release terminated the closure first (the r5 review's N-2), so no shutdown warning joins the init one"
		).toBe(false);
	});

	test("M-3 — a token captured from a public lifecycle event cannot revive the instance after its shutdown", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const handle = await handleOf(ts);
		const lc = storeOf(ts.slothlet.instanceID).config.lifecycle;
		// Slothlet hands the per-instance token to every PUBLIC lifecycle
		// subscriber too (the r5 review's probe T3a) — a holder of the composed
		// api can capture it at the victim's own shutdown.
		let tok = null;
		ts.slothlet.lifecycle.on("shutdown", (data, token) => {
			if (typeof token === "symbol") tok = token;
		});
		const from = fetch.calls.length;
		await ts.slothlet.shutdown();
		expect(typeof tok, "the public subscriber received the lifecycle token").toBe("symbol");
		expect(transportsFor(handle)).toBe(null);
		// The revive with the captured token is refused — the non-restart
		// shutdown was TERMINAL inside the closure (ruling (a)); a fresh compose
		// is the only revival. The refusal is matched by its reason, not by
		// "any throw" (r5 follow-up S-1).
		expect(() => lc.init({ instanceID: ts.slothlet.instanceID }, tok)).toThrow(/terminally shut down/);
		expect(transportsFor(handle)).toBe(null);
		// And no credentialed call rode the wire after the shutdown.
		expect(fetch.calls.slice(from)).toHaveLength(0);
	});

	test("S-1 — the real factory handlers driven with the real token: a restart keeps working, a genuine shutdown is terminal", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const handle = await handleOf(ts);
		const lc = storeOf(ts.slothlet.instanceID).config.lifecycle;
		// The token-capture route the r5 review proved: the store-holder mounts
		// a toy api dir and the PUBLIC impl:created / impl:changed events carry
		// the same token the config handlers get (a runtime subscription does
		// not survive a reload or a restart — the old emitter drops it).
		const toy = await mkdtemp(join(tmpdir(), "lt5-toy-"));
		try {
			await writeFile(join(toy, "ping.mjs"), "export function ping() { return 'pong'; }\n");
			let tok = null;
			for (const event of ["impl:created", "impl:changed", "shutdown"]) {
				ts.slothlet.lifecycle.on(event, (data, token) => {
					if (typeof token === "symbol") tok = token;
				});
			}
			await ts.slothlet.api.add(["lt5toy"], toy);
			expect(typeof tok, "the real lifecycle token is reachable from a public subscriber").toBe("symbol");
			// The REAL handlers with the REAL token: a restart-style shutdown
			// (restart: true) releases the binding and KEEPS the credentials, and
			// the restart's init re-binds the same entry — the instance works on.
			// This is the accepted denial-of-service (r5 ruling (a)): a holder
			// of the store can release and re-bind a live instance, and the DoS
			// yields no use of the credentials.
			lc.shutdown({ instanceID: ts.slothlet.instanceID, restart: true }, tok);
			expect(transportsFor(handle), "the restart's shutdown releases the binding").toBe(null);
			lc.init({ instanceID: ts.slothlet.instanceID, restart: true }, tok);
			expect(transportsFor(handle), "the restart's init re-binds the entry").not.toBe(null);
			expect((await ts.dns.get()).nameservers).toHaveLength(2);
			// The genuine shutdown is TERMINAL: even the captured token cannot
			// revive it afterwards — the binding is gone until a fresh compose.
			const from = fetch.calls.length;
			await ts.slothlet.shutdown();
			expect(transportsFor(handle)).toBe(null);
			expect(() => lc.init({ instanceID: ts.slothlet.instanceID }, tok)).toThrow(/refused until a fresh compose/);
			expect(transportsFor(handle)).toBe(null);
			expect(fetch.calls.slice(from), "nothing rode the wire after the shutdown").toHaveLength(0);
		} finally {
			await rm(toy, { recursive: true, force: true });
		}
	});
});

describe("SIMULATED — a slothlet that re-inits a shut-down instance (the 4.0 sequence)", () => {
	/** A stand-in entry for the handler-driven sequence; the handlers never invoke it. */
	const standIn = Object.freeze({ call: async () => ({}), page: null });

	test("a NON-RESTART shutdown is TERMINAL — no later init, even with the pinned token, re-binds the entry", () => {
		const { key, lifecycle } = bindInstance(standIn);
		const token = Symbol("slothlet-lifecycle-token");
		// Cold start: the first genuine init pins the token and binds the entry.
		lifecycle.init({ instanceID: "slothlet_cold", restart: false }, token);
		expect(transportsFor(key)).toBe(standIn);
		// A stranger's init and shutdown, while the instance is LIVE, are
		// refused — no second key, no release, no interference. Each refusal is
		// matched by its reason (r5 follow-up S-1): tokenless and wrong-token
		// calls both hit the does-not-match branch, which is why they run here,
		// before the terminal state where the terminal branch answers instead.
		expect(() => lifecycle.init({ instanceID: "evil-1" })).toThrow(/does not match/);
		expect(transportsFor(key)).toBe(standIn);
		expect(() => lifecycle.init({ instanceID: "evil-1" }, Symbol("wrong"))).toThrow(/does not match/);
		expect(transportsFor(key)).toBe(standIn);
		expect(() => lifecycle.shutdown({ instanceID: "slothlet_cold" })).toThrow(/does not match/);
		expect(transportsFor(key)).toBe(standIn);
		// The 4.0 shutdown (restart: false) is TERMINAL inside the closure
		// (r5 ruling (a)): the binding is released, and the 4.0 order's later
		// init — the instance loading again with the very same token — is
		// refused until a fresh compose.
		lifecycle.shutdown({ instanceID: "slothlet_cold", restart: false }, token);
		expect(transportsFor(key)).toBe(null);
		// The handlers ignore data.instanceID — a 4.0-format id is just data,
		// and the pinned token no longer binds anything.
		expect(() => lifecycle.init({ instanceID: "slothlet_cold_reload_1796000000000_k3x9q", restart: false }, token)).toThrow(
			/refused until a fresh compose/
		);
		// After the terminal state every init refusal names it (r5 follow-up
		// S-1): a tokenless or wrong-token init hits the same terminal branch,
		// not the token branches.
		expect(() => lifecycle.init({ instanceID: "evil-1" })).toThrow(/terminally shut down/);
		expect(() => lifecycle.init({ instanceID: "evil-1" }, Symbol("wrong"))).toThrow(/terminally shut down/);
		// And once terminated, a later shutdown returns quietly (r5 follow-up
		// N-2): the token binds nothing, and the race path's own best-effort
		// teardown must not log a handler error for it.
		expect(() => lifecycle.shutdown({ instanceID: "slothlet_cold", restart: false }, token)).not.toThrow();
		expect(transportsFor(key)).toBe(null);
	});

	test("a RESTART shutdown keeps the credentials — shutdown{restart:true} then init re-binds", () => {
		const { key, lifecycle } = bindInstance(standIn);
		const token = Symbol("slothlet-lifecycle-token");
		lifecycle.init({ instanceID: "slothlet_cold", restart: true }, token);
		expect(transportsFor(key)).toBe(standIn);
		// The restart's shutdown releases the binding for the reload, but it is
		// NOT terminal (data.restart is true): the credentials stay inside the
		// closures and the restart's init re-binds the same entry.
		lifecycle.shutdown({ instanceID: "slothlet_cold", restart: true }, token);
		expect(transportsFor(key)).toBe(null);
		lifecycle.init({ instanceID: "slothlet_cold", restart: true }, token);
		expect(transportsFor(key)).toBe(standIn);
		// The genuine shutdown at the end of the restart's life is terminal.
		lifecycle.shutdown({ instanceID: "slothlet_cold", restart: false }, token);
		expect(transportsFor(key)).toBe(null);
		expect(() => lifecycle.init({ instanceID: "slothlet_cold", restart: false }, token)).toThrow(/refused until a fresh compose/);
		expect(transportsFor(key)).toBe(null);
	});

	test("a first init without any token cannot pin one — the instance is never bound", () => {
		const { key, lifecycle } = bindInstance(standIn);
		// Matched by its reason (r5 follow-up S-1): the first init carries no
		// token at all, so the no-lifecycle-token branch is the one that fires.
		expect(() => lifecycle.init({ instanceID: "slothlet_no_token" })).toThrow(/no lifecycle token/);
		expect(transportsFor(key)).toBe(null);
		// And once the genuine init pins the real token, a tokenless stranger
		// still cannot bind or release.
		const token = Symbol("slothlet-lifecycle-token");
		lifecycle.init({ instanceID: "slothlet_real" }, token);
		expect(transportsFor(key)).toBe(standIn);
		expect(() => lifecycle.shutdown({ instanceID: "slothlet_real" })).toThrow(/does not match/);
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
