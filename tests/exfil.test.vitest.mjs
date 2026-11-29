/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/exfil.test.vitest.mjs
 *	@Date: 2026-11-29T05:10:00-08:00 (1795948200)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T05:10:00-08:00 (1795948200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { createTailscale } from "@cldmv/lib-tailscale";
import { createRestTransport, createLocalTransport } from "../src/lib/auth-client.mjs";
import { registerTransports, transportsFor, registeredIds } from "#registry";
import {
	mockFetch,
	createMockFetch,
	oauthTokenRoute,
	API_BASE,
	TAILNET,
	DEVICE_ID,
	CLIENT_ID,
	CLIENT_SECRET,
	WRITE_CLIENT_ID,
	WRITE_CLIENT_SECRET,
	tokenRequestOf
} from "./helpers/routes.mjs";

/**
 * @fileoverview The MA-1 sweep (r3): the credentials live in a module-private
 * transport registry keyed by slothlet's runtime instanceID — the composed
 * context carries NO transport and NO key of any kind, and the registry itself
 * never touches globalThis. These tests run the r2 reviewer's exact probes
 * (the two-line `context.get()` + `globalThis[Symbol.for(...)]` walk, the
 * keys-write-labelled-"dns" probe, and the getOwnPropertySymbols variant — a
 * caller holding the context AND globalThis cannot reach a credentialed
 * function), pin the transport closures' route-table contract (leaf names
 * only; the closure owns the method, the path, the scope and the dry-run
 * gate; every id slot is validated here), pin the S-A apiBase validation and
 * the S-B ScopeError passthrough, and prove the one-copy property the design
 * rides on: the entry's registration is visible to the leaves (and to this
 * test) through ONE shared `#registry` copy.
 */

const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read", "devices:core:read"] };
const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["dns", "devices:core", "auth_keys"] };
const LOCAL_SOCKET = "/var/run/tailscale/tailscaled.socket";
const LOCAL_HOST = "local-tailscaled.sock";

/** Every recorded wire call that carries a bearer token or a non-GET write. */
const credentialed = (fetch) =>
	fetch.calls.filter(
		(call) => String(call.headers?.Authorization ?? call.headers?.authorization ?? "").startsWith("Bearer") || call.method !== "GET"
	);

const show = (calls) => JSON.stringify(calls.map((call) => `${call.method} ${call.url} auth=${String(call.headers?.Authorization ?? "")}`));

describe("globalThis hygiene (run first — the probes below must not pre-pollute)", () => {
	test("composing an instance adds no library-owned key to globalThis", async () => {
		const before = Reflect.ownKeys(globalThis);
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		// Slothlet's own instance-import machinery and undici's dispatcher land
		// process-wide symbols during any composition; they are not ours.
		const foreign = /Symbol\(undici\.globalDispatcher|Symbol\(@cldmv\/slothlet\.instanceImport/;
		const added = Reflect.ownKeys(globalThis).filter((key) => !before.includes(key) && !foreign.test(String(key)));
		expect(added, `composing an instance added library keys to globalThis: ${added.map(String)}`).toEqual([]);
		await ts.slothlet.shutdown();
	});
});

describe("MA-1: the context and globalThis reach no credentialed transport", () => {
	test("the reviewer's probe — the two lines cannot send DELETE /api/v2/device/<id>", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		// The reviewer's exact two lines (r2 review, MA-1). At the r2 tip the
		// first line read the instance symbol off the context and the second
		// walked the globalThis registry to a credentialed rest().
		const key = (await ts.slothlet.context.get()).tailscale.instance;
		let reached = false;
		try {
			const closure = globalThis[Symbol.for("@cldmv/lib-tailscale.transportRegistry")].get(key);
			await closure.rest(`${API_BASE}/api/v2/device/${DEVICE_ID}`, { method: "DELETE", headers: {} }, "write", "devices:core");
			reached = true;
		} catch {
			/* the safe side: the probe could not reach a credentialed function */
		}
		expect(reached, "the reviewer's probe reached a credentialed transport and sent its request").toBe(false);
		expect(credentialed(fetch), show(credentialed(fetch))).toEqual([]);
		await ts.slothlet.shutdown();
	});

	test('the reviewer\'s keys probe — a POST /tailnet/-/keys labelled scope "dns" cannot ride the write client', async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		const key = (await ts.slothlet.context.get()).tailscale.instance;
		let reached = false;
		try {
			const closure = globalThis[Symbol.for("@cldmv/lib-tailscale.transportRegistry")].get(key);
			await closure.rest(
				`${API_BASE}/api/v2/tailnet/-/keys`,
				{ method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) },
				"write",
				"dns"
			);
			reached = true;
		} catch {
			/* the safe side */
		}
		expect(reached, "the reviewer's keys probe reached a credentialed transport").toBe(false);
		expect(credentialed(fetch), show(credentialed(fetch))).toEqual([]);
		await ts.slothlet.shutdown();
	});

	test("the getOwnPropertySymbols variant — every symbol on globalThis is a dead end", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		const key = (await ts.slothlet.context.get()).tailscale.instance;
		expect(Object.getOwnPropertySymbols((await ts.slothlet.context.get()).tailscale)).toHaveLength(0);
		let reached = false;
		for (const symbol of Object.getOwnPropertySymbols(globalThis)) {
			const value = globalThis[symbol];
			if (!value || typeof value.get !== "function") continue;
			try {
				const closure = value.get(key);
				if (closure && typeof closure.rest === "function") {
					await closure.rest(`${API_BASE}/api/v2/device/${DEVICE_ID}`, { method: "DELETE", headers: {} }, "write", "devices:core");
					reached = true;
				}
			} catch {
				/* a symbol that refuses is the safe side */
			}
		}
		expect(reached, "a probe walking every globalThis symbol reached a credentialed transport").toBe(false);
		expect(credentialed(fetch), show(credentialed(fetch))).toEqual([]);
		await ts.slothlet.shutdown();
	});
});

describe("the one-copy registry: registered by the entry, visible to the leaves, released on shutdown", () => {
	test("shutting an instance down releases its registry entry — the credentials do not outlive it", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const id = ts.slothlet.instanceID;
		// The entry registered under the runtime instanceID, and THIS test sees
		// the same map through its own `#registry` import — one copy (the r2
		// registry needed the reviewer's globalThis walk to say this).
		expect(transportsFor(id)).not.toBe(null);
		await ts.slothlet.shutdown();
		expect(transportsFor(id)).toBe(null);
	});

	test("two instances in one process keep their transports (and tokens) separate", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const first = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const second = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		expect(transportsFor(first.slothlet.instanceID)).not.toBe(transportsFor(second.slothlet.instanceID));
		const firstDns = await first.dns.get();
		const secondDns = await second.dns.get();
		// Each instance exchanged its own token on its own fetch — nothing shared.
		expect(firstDns.nameservers).toHaveLength(2);
		expect(secondDns.nameservers).toHaveLength(2);
		expect(tokenRequestOf(fetch, 0).call).not.toBe(tokenRequestOf(fetch, 1).call);
		await first.slothlet.shutdown();
		await second.slothlet.shutdown();
		expect(transportsFor(first.slothlet.instanceID)).toBe(null);
		expect(transportsFor(second.slothlet.instanceID)).toBe(null);
	});
});

describe("the REST closure answers route-table leaf names only (MA-1 fix contract)", () => {
	/** A REST closure over the mock, composed exactly as the factory composes it. */
	function restClosure(fetch, oauth = READ, writeOauth = WRITE) {
		return createRestTransport({
			fetch,
			oauth,
			writeOauth,
			apiBase: API_BASE,
			tailnet: TAILNET,
			timeoutMs: 30000,
			userAgent: "@cldmv/lib-tailscale"
		});
	}

	test("call() resolves a route name to its pinned request — no URL, method or scope from the caller", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const transport = restClosure(fetch);
		await transport.call("keys.delete", { id: "k0123456789abcdef" });
		const del = fetch.calls.find((call) => call.method === "DELETE");
		expect(del?.pathname).toBe(`/api/v2/tailnet/${TAILNET}/keys/k0123456789abcdef`);
		expect(String(del?.headers.Authorization)).toMatch(/^Bearer tskey-/);
		await expect(transport.call("no.such.leaf", {})).rejects.toMatchObject({ code: "ROUTE_REFUSED" });
		await expect(transport.call("../../etc/passwd", {})).rejects.toMatchObject({ code: "ROUTE_REFUSED" });
	});

	test("call() validates the id slot itself — missing, empty, dot, dot-dot and slash refused, nothing sent", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const transport = restClosure(fetch);
		for (const id of [undefined, null, "", ".", "..", "a/b"]) {
			await expect(transport.call("keys.delete", { id }), `id ${JSON.stringify(id)}`).rejects.toMatchObject({
				code: "KEY_ID_INVALID"
			});
		}
		expect(fetch.calls.some((call) => call.method === "DELETE")).toBe(false);
		// A slash-carrying id is refused outright — it never reaches the URL.
		// Nothing was sent at all: the id validation runs before the token
		// exchange (the closure owns the whole request build).
		expect(fetch.calls, JSON.stringify(fetch.calls)).toHaveLength(0);
	});

	test("call() with dryRun answers the plan and sends nothing — the closure owns the gate", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const transport = restClosure(fetch);
		const plan = await transport.call("keys.delete", { id: "k0123456789abcdef", dryRun: true });
		expect(plan).toEqual({
			dryRun: true,
			method: "DELETE",
			path: `/api/v2/tailnet/${TAILNET}/keys/k0123456789abcdef`,
			body: undefined,
			headers: expect.objectContaining({ "Accept": "application/json" })
		});
		// The Authorization header is not in the plan — the token never leaves the closure.
		expect(JSON.stringify(plan.headers)).not.toMatch(/Bearer|tskey-/);
		expect(fetch.calls.some((call) => call.method === "DELETE")).toBe(false);
	});

	test("call() asserts the scope itself — a read-only client cannot drive a write, the exchange included", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const transport = restClosure(fetch, READ, null);
		await expect(transport.call("keys.create", { body: {} })).rejects.toMatchObject({ code: "SCOPE_WRITE_NOT_GRANTED" });
		// Zero requests in total — the token exchange included (the scope
		// assertion runs before any wire traffic).
		expect(fetch.calls, JSON.stringify(fetch.calls)).toHaveLength(0);
	});

	test("call() with no configured client refuses with SCOPE_CLIENT_MISSING", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const transport = restClosure(fetch, null, null);
		await expect(transport.call("dns.nameservers.get")).rejects.toMatchObject({ code: "SCOPE_CLIENT_MISSING" });
		expect(fetch.calls).toHaveLength(0);
	});
});

describe("S-A: the apiBase is validated at the factory", () => {
	test("a plain-http apiBase is refused — the bearer token must not ride cleartext to a remote host", async () => {
		await expect(createTailscale({ fetch: mockFetch(), apiBase: "http://api.tailscale.com", oauth: READ })).rejects.toMatchObject({
			code: "CONFIG_API_BASE_INVALID"
		});
	});

	test("an apiBase carrying userinfo is refused — the OAuth secret belongs to the exchange, never a URL", async () => {
		await expect(
			createTailscale({ fetch: mockFetch(), apiBase: "https://user:pass@api.tailscale.com", oauth: READ })
		).rejects.toMatchObject({ code: "CONFIG_API_BASE_INVALID" });
	});

	test("a javascript: apiBase is refused", async () => {
		await expect(createTailscale({ fetch: mockFetch(), apiBase: "javascript:alert(1)", oauth: READ })).rejects.toMatchObject({
			code: "CONFIG_API_BASE_INVALID"
		});
	});

	test("an ftp: apiBase is refused", async () => {
		await expect(createTailscale({ fetch: mockFetch(), apiBase: "ftp://api.tailscale.com", oauth: READ })).rejects.toMatchObject({
			code: "CONFIG_API_BASE_INVALID"
		});
	});

	test("https is accepted, and http is accepted on a loopback host only", async () => {
		const fetch = mockFetch();
		const https = await createTailscale({ fetch, apiBase: "https://api.tailscale.com", oauth: READ });
		const v4 = await createTailscale({ fetch, apiBase: "http://127.0.0.1:52001", oauth: READ });
		const localhost = await createTailscale({ fetch, apiBase: "http://localhost:52001", oauth: READ });
		const v6 = await createTailscale({ fetch, apiBase: "http://[::1]:52001", oauth: READ });
		expect(https).toBeTruthy();
		expect(v4).toBeTruthy();
		expect(localhost).toBeTruthy();
		expect(v6).toBeTruthy();
		await Promise.all([https, v4, localhost, v6].map((instance) => instance.slothlet.shutdown()));
	});
});

describe("S-B: a ScopeError from the transport closure is rethrown, not rebranded", () => {
	test("a closure-thrown ScopeError surfaces as the ScopeError, not REST_REQUEST_FAILED", async () => {
		const fetch = mockFetch();
		// The READ client declares no auth_keys scope, so the closure's own
		// scope assertion throws the ScopeError inside transport.call — through
		// restRequest's catch, which must rethrow it untouched (rebranding it
		// REST_REQUEST_FAILED was the r3 review's S-B; the write-once registry
		// no longer lets a test inject a stub closure, so the real path carries
		// the assertion).
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await expect(ts.keys.delete("k0123456789abcdef")).rejects.toMatchObject({
			code: "SCOPE_WRITE_NOT_GRANTED",
			name: "ScopeError"
		});
		// The refusal happened inside the closure, before any wire traffic.
		expect(fetch.calls).toHaveLength(0);
		await ts.slothlet.shutdown();
	});
});

describe("the registry path — imported by file path: private, write-once, released only by its own wiring", () => {
	// The registry FILE the active condition serves — src/ in a checkout (the
	// lib-tailscale-dev condition), dist/ in the built package (npm run
	// test:dist). The literal-relative specifier resolves through the same
	// resolver the package's #registry subpath resolves through, so the import
	// lands on the ONE copy the entry and the leaves share — a computed
	// file:// URL is externalized by the ssr runner and loads a SECOND copy
	// of the module, which is why this is not a URL import.
	const registrySpecifier = import.meta.env?.MODE === "dist" ? "../dist/lib/registry.mjs" : "../src/lib/registry.mjs";
	/** The registry module reached by its file path. */
	const byPath = () => import(registrySpecifier);

	test("the file-path import is the ONE copy the leaves see — the enumeration shows the live ids", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const registry = await byPath();
		// The entry the factory's init registered is visible through BOTH
		// reads — the file-path import and this test's own #registry import —
		// one module copy shared by the entry, the leaves and this test (the
		// same-module proof and the enumeration together).
		expect(registry.registeredIds()).toContain(ts.slothlet.instanceID);
		expect(registeredIds()).toContain(ts.slothlet.instanceID);
		expect(registry.transportsFor(ts.slothlet.instanceID)).toBe(transportsFor(ts.slothlet.instanceID));
		await ts.slothlet.shutdown();
		// And the enumeration answers release, too: the shut-down id is gone.
		expect(registry.registeredIds()).not.toContain(ts.slothlet.instanceID);
	});

	test("the registry exports no release — a stranger that can name the id cannot drop the entry", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const registry = await byPath();
		// The whole export surface: register (write-once), read, enumerate, and
		// the lifecycle handler factory. No release, no delete, no clear — the
		// bulk release is not exported.
		expect(Object.keys(registry).sort()).toEqual(["lifecycleHandlers", "registerTransports", "registeredIds", "transportsFor"]);
		// A stranger registering over the live id throws — the entry cannot be
		// swapped, and nothing else reaches the map to drop it.
		expect(() => registerTransports(ts.slothlet.instanceID, { call: async () => {}, page: null })).toThrow(/write-once/);
		expect(registry.registeredIds()).toContain(ts.slothlet.instanceID);
		// The entry still serves the leaf exactly as before the stranger's move.
		const dns = await ts.dns.get();
		expect(dns.nameservers).toHaveLength(2);
		await ts.slothlet.shutdown();
	});

	test("a stolen entry can do nothing a leaf cannot", async () => {
		const fetch = mockFetch();
		// The localApi lane rides along so the entry carries a real page too.
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: READ,
			localApi: { fetch: mockFetch(), socket: LOCAL_SOCKET }
		});
		const entry = transportsFor(ts.slothlet.instanceID);
		// The entry exposes ONLY call and page — nothing else to steal.
		expect(Object.keys(entry).sort()).toEqual(["call", "page"]);
		// The r2 reviewer's probe in the entry's own terms: a caller-chosen URL
		// and method are not expressible — the route name is not a URL, and a
		// real route name with a write the READ client never declared is
		// scope-refused before any wire traffic.
		await expect(entry.call(`${API_BASE}/api/v2/device/${DEVICE_ID}`, { method: "DELETE" })).rejects.toMatchObject({
			code: "ROUTE_REFUSED"
		});
		await expect(entry.call("devices.authorize", { id: DEVICE_ID })).rejects.toMatchObject({
			code: "SCOPE_WRITE_NOT_GRANTED"
		});
		expect(credentialed(fetch), show(credentialed(fetch))).toEqual([]);
		// What it CAN do is exactly what the leaf can: the pinned route, with
		// the closure owning the method, the path, the scope and the dry-run
		// gate — a READ-served route's dry-run plan carries no credential (and
		// a write route's dry run is scope-refused exactly as the leaf's would
		// be — the closure asserts the scope before the gate).
		const plan = await entry.call("dns.nameservers.get", { dryRun: true });
		expect(plan).toMatchObject({ dryRun: true, method: "GET", path: `/api/v2/tailnet/${TAILNET}/dns/nameservers` });
		expect(JSON.stringify(plan.headers)).not.toMatch(/Bearer|tskey-/);
		await expect(entry.call("keys.delete", { id: "k0123456789abcdef", dryRun: true })).rejects.toMatchObject({
			code: "SCOPE_WRITE_NOT_GRANTED"
		});
		// The page lane refuses everything outside the LocalAPI route table.
		await expect(entry.page("logout", {})).rejects.toMatchObject({ code: "LOCALAPI_PATH_REFUSED" });
		await ts.slothlet.shutdown();
	});
});

describe("the LocalAPI closure answers route-table leaf names only", () => {
	function localClosure(routes) {
		const fetch = createMockFetch(routes);
		const transport = createLocalTransport({ fetch, socket: LOCAL_SOCKET, timeoutMs: 30000, userAgent: "@cldmv/lib-tailscale" });
		return { fetch, transport };
	}

	test("page() resolves a route name to its pinned request and refuses everything else", async () => {
		const { fetch, transport } = localClosure([{ path: "/localapi/v0/status", body: { Version: "1.90.4" } }]);
		const response = await transport.page("local.status", {});
		expect(response.status).toBe(200);
		expect(fetch.calls[0].pathname).toBe("/localapi/v0/status");
		expect(new URL(fetch.calls[0].url).search).toBe("?peers=false");
		// The URL the closure builds carries no authority credentials.
		expect(new URL(fetch.calls[0].url).host).toBe(LOCAL_HOST);
		expect(new URL(fetch.calls[0].url).username).toBe("");
		expect(new URL(fetch.calls[0].url).password).toBe("");
		// The lifecycle and debug surfaces have no route-table entry — logout is
		// unreachable through the library.
		for (const route of ["logout", "reset-auth", "shutdown", "start", "profiles/x", "../status"]) {
			await expect(transport.page(route, {}), route).rejects.toMatchObject({ code: "LOCALAPI_PATH_REFUSED" });
		}
		// And the URLs the closure builds never carry userinfo.
		expect(fetch.calls.every((call) => new URL(call.url).username === "" && new URL(call.url).password === "")).toBe(true);
	});

	test("page() with dryRun answers the plan and sends nothing", async () => {
		const { fetch, transport } = localClosure([{ path: "/localapi/v0/prefs", body: { WantRunning: true } }]);
		const plan = await transport.page("local.prefs.patch", { body: { WantRunning: true, WantRunningSet: true }, dryRun: true });
		expect(plan).toEqual({
			dryRun: true,
			method: "PATCH",
			path: "/localapi/v0/prefs",
			body: { WantRunning: true, WantRunningSet: true },
			headers: expect.objectContaining({ "Accept": "application/json" })
		});
		expect(fetch.calls.some((call) => call.method === "PATCH")).toBe(false);
	});
});
