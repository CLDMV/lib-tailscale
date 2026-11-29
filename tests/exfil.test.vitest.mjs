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
import { resolveApiBase } from "../src/lib/config.mjs";
import { transportsFor } from "#registry";
import {
	mockFetch,
	createMockFetch,
	oauthTokenRoute,
	fixture,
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
 * The composed instance's config-level lifecycle handlers, reached the way an
 * outside consumer reaches them: through slothlet's own context store (the
 * config is copied shallowly into it), via a file-path import of the context
 * manager. The npm package ships dist/, a checkout src/ — try both.
 * @param {string} instanceID
 * @returns {Promise<{ init: Function, shutdown: Function }>}
 */
async function storeLifecycle(instanceID) {
	const sdir = new URL("./", import.meta.resolve("@cldmv/slothlet/package.json"));
	for (const rel of ["dist/lib/handlers/context-async.mjs", "src/lib/handlers/context-async.mjs"]) {
		try {
			const m = await import(new URL(rel, sdir));
			const store = m.asyncContextManager?.instances?.get?.(instanceID);
			if (store?.config?.lifecycle) return store.config.lifecycle;
		} catch {
			/* try the other layout */
		}
	}
	throw new Error(`no context store with a config.lifecycle for ${instanceID}`);
}

/**
 * @fileoverview The MA-1 sweep (r3/r4): the credentials live in a module-
 * private transport registry keyed on a per-instance context handle
 * (`context.tailscale.handle`, a frozen nullary function the factory places
 * there — the composed context carries NO transport and no closure over a
 * credential, and the registry itself never touches globalThis). These tests
 * run the r2 reviewer's exact probes (the two-line `context.get()` +
 * `globalThis[Symbol.for(...)]` walk, the keys-write-labelled-"dns" probe,
 * and the getOwnPropertySymbols variant — a caller holding the context AND
 * globalThis cannot reach a credentialed function), pin the transport
 * closures' route-table contract (leaf names only; the closure owns the
 * method, the path, the scope, the headers and the dry-run gate; every id
 * slot is validated here; no caller-chosen header or content type reaches
 * the wire — S-1), pin the S-A/S-2 apiBase validation, the S-B ScopeError
 * passthrough, and the registry path (r3 review M-1/M-2): a file-path import
 * of the registry sees exactly `bindInstance` + `transportsFor`, an
 * outsider's bindInstance mints its own key and cannot squat on a live
 * instance across reloads, and the store's config.lifecycle handlers are
 * token-gated.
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

describe("the one-copy registry: bound by the entry, visible to the leaves, released on shutdown", () => {
	/** The instance's registry handle, read the way any consumer reads the context. */
	const handleOf = async (ts) => (await ts.slothlet.context.get()).tailscale.handle;

	test("shutting an instance down releases its registry entry — the credentials do not outlive it", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const handle = await handleOf(ts);
		// The entry bound under the per-instance handle, and THIS test sees the
		// same map through its own `#registry` import — one copy (the r2
		// registry needed the reviewer's globalThis walk to say this).
		expect(transportsFor(handle)).not.toBe(null);
		await ts.slothlet.shutdown();
		expect(transportsFor(handle)).toBe(null);
	});

	test("two instances in one process keep their transports (and tokens) separate", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const first = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const second = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const firstHandle = await handleOf(first);
		const secondHandle = await handleOf(second);
		expect(firstHandle).not.toBe(secondHandle);
		expect(transportsFor(firstHandle)).not.toBe(transportsFor(secondHandle));
		const firstDns = await first.dns.get();
		const secondDns = await second.dns.get();
		// Each instance exchanged its own token on its own fetch — nothing shared.
		expect(firstDns.nameservers).toHaveLength(2);
		expect(secondDns.nameservers).toHaveLength(2);
		expect(tokenRequestOf(fetch, 0).call).not.toBe(tokenRequestOf(fetch, 1).call);
		await first.slothlet.shutdown();
		await second.slothlet.shutdown();
		expect(transportsFor(firstHandle)).toBe(null);
		expect(transportsFor(secondHandle)).toBe(null);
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

	test("call() refuses prototype names and non-string routes — the tables are null-prototype and the route must be a string", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const transport = restClosure(fetch);
		// `constructor`, `__proto__`, `toString`, `hasOwnProperty` and
		// `valueOf` used to reach the plain objects' prototype members and
		// throw a raw TypeError; the null-prototype tables answer them with the
		// typed ROUTE_REFUSED like any other unknown name.
		for (const name of ["constructor", "__proto__", "toString", "hasOwnProperty", "valueOf"]) {
			await expect(transport.call(name, {}), name).rejects.toMatchObject({ code: "ROUTE_REFUSED" });
		}
		// A `{ toString }` object used to stringify into a real route name; a
		// non-string route is refused outright.
		await expect(transport.call({ toString: () => "keys.delete" })).rejects.toMatchObject({ code: "ROUTE_REFUSED" });
		await expect(transport.call(null)).rejects.toMatchObject({ code: "ROUTE_REFUSED" });
		await expect(transport.call(42)).rejects.toMatchObject({ code: "ROUTE_REFUSED" });
		// The LocalAPI table refuses them the same way.
		const local = createLocalTransport({ fetch: mockFetch(), socket: LOCAL_SOCKET, timeoutMs: 30000, userAgent: "@cldmv/lib-tailscale" });
		for (const name of ["constructor", "__proto__", "toString"]) {
			await expect(local.page(name, {}), name).rejects.toMatchObject({ code: "LOCALAPI_PATH_REFUSED" });
		}
		await expect(local.page({ toString: () => "local.status" })).rejects.toMatchObject({ code: "LOCALAPI_PATH_REFUSED" });
		expect(fetch.calls.some((call) => call.method === "DELETE")).toBe(false);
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

	test("an apiBase carrying a search is refused — a bare ? included (S-2)", async () => {
		await expect(createTailscale({ fetch: mockFetch(), apiBase: "https://api.tailscale.com?a=b", oauth: READ })).rejects.toMatchObject({
			code: "CONFIG_API_BASE_INVALID"
		});
		await expect(createTailscale({ fetch: mockFetch(), apiBase: "https://api.tailscale.com/?a=b", oauth: READ })).rejects.toMatchObject({
			code: "CONFIG_API_BASE_INVALID"
		});
		await expect(createTailscale({ fetch: mockFetch(), apiBase: "https://api.tailscale.com?", oauth: READ })).rejects.toMatchObject({
			code: "CONFIG_API_BASE_INVALID"
		});
	});

	test("an apiBase carrying a hash is refused — a bare # included (S-2)", async () => {
		await expect(createTailscale({ fetch: mockFetch(), apiBase: "https://api.tailscale.com#frag", oauth: READ })).rejects.toMatchObject({
			code: "CONFIG_API_BASE_INVALID"
		});
		await expect(createTailscale({ fetch: mockFetch(), apiBase: "https://api.tailscale.com#", oauth: READ })).rejects.toMatchObject({
			code: "CONFIG_API_BASE_INVALID"
		});
	});

	test("the apiBase is stored normalized — trimmed, no trailing slash, the requests resolve (S-2)", async () => {
		// "  https://api.tailscale.com  " used to validate and then send to
		// URLs that never resolved; the stored base is the trimmed origin plus
		// the pathname, with no trailing slash.
		for (const apiBase of ["https://api.tailscale.com/", "  https://api.tailscale.com//  ", "https://api.tailscale.com///"]) {
			const fetch = mockFetch([oauthTokenRoute()]);
			const ts = await createTailscale({ fetch, apiBase, tailnet: TAILNET, oauth: READ });
			const dns = await ts.dns.get();
			expect(dns.nameservers).toHaveLength(2);
			const call = fetch.calls.find((entry) => entry.method === "GET" && String(entry.pathname).includes("/dns/nameservers"));
			expect(new URL(call.url).origin).toBe("https://api.tailscale.com");
			expect(new URL(call.url).pathname).toBe(`/api/v2/tailnet/${TAILNET}/dns/nameservers`);
			await ts.slothlet.shutdown();
		}
	});

	test("an apiBase with an interior empty path segment is normalised onto its single-segment form (r5 nit)", async () => {
		// "https://api.example.com//base" used to be stored unchanged —
		// same-origin, so harmless, but the stored base now collapses the
		// doubled slashes so a configured "//base" never reaches a request URL
		// verbatim.
		expect(resolveApiBase("https://api.example.com//base")).toBe("https://api.example.com/base");
		expect(resolveApiBase("https://api.example.com/base//")).toBe("https://api.example.com/base");
		expect(resolveApiBase("https://api.example.com///base")).toBe("https://api.example.com/base");
		// End to end: the request resolves under the collapsed path. The mock's
		// routes ride the same /v1-mirror prefix the configured base adds.
		const tokenRoute = oauthTokenRoute();
		const fetch = createMockFetch([
			{ ...tokenRoute, path: /^\/v1-mirror\/api\/v2\/oauth\/token$/ },
			{ method: "GET", path: /^\/v1-mirror\/api\/v2\//, body: fixture("rest/dns-nameservers") }
		]);
		const ts = await createTailscale({ fetch, apiBase: "https://api.tailscale.com//v1-mirror", tailnet: TAILNET, oauth: READ });
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		const call = fetch.calls.find((entry) => entry.pathname.includes("/dns/nameservers"));
		expect(call.pathname).toBe(`/v1-mirror/api/v2/tailnet/${TAILNET}/dns/nameservers`);
		await ts.slothlet.shutdown();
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

describe("S-1: no caller-chosen header or content type reaches the wire", () => {
	// The r3 probe rode `args.headers` onto the wire next to the bearer: a
	// second `authorization`, an `X-Evil` and an `X-Forwarded-Host` all went
	// out, and `contentType` was free text. The entry args carry no headers
	// and no content type any more — the If-Match for the policy write rides
	// the `ifMatch` arg, and the content type is fixed by the body's type.
	const POLICY = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["policy_file", "policy_file:read"] };
	const attackerHeaders = {
		"authorization": "Bearer ATTACKER",
		"X-Evil": "x",
		"X-Forwarded-Host": "attacker.example"
	};

	test("policy.set ignores caller headers and content type — the wire carries the token, If-Match and nothing else", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: POLICY });
		await ts.policy.set({ acls: [] }, { ifMatch: "etag-abc123", headers: attackerHeaders, contentType: "text/evil" });
		const post = fetch.calls.find((call) => call.method === "POST" && call.pathname === `/api/v2/tailnet/${TAILNET}/acl`);
		expect(post).toBeTruthy();
		// The token is the only credential on the wire — no second
		// authorization, no attacker header of any name.
		expect(String(post.headers.Authorization)).toMatch(/^Bearer tskey-/);
		expect(post.headers["x-evil"]).toBeUndefined();
		expect(post.headers["X-Evil"]).toBeUndefined();
		expect(post.headers["x-forwarded-host"]).toBeUndefined();
		expect(post.headers["X-Forwarded-Host"]).toBeUndefined();
		const authorizations = Object.entries(post.headers).filter(([key]) => key.toLowerCase() === "authorization");
		expect(authorizations, "exactly one authorization header").toHaveLength(1);
		// The If-Match rides the ifMatch arg, quoted the way the official
		// client quotes it; the content type is fixed by the body's type.
		expect(post.headers["If-Match"]).toBe('"etag-abc123"');
		expect(post.headers["Content-Type"]).toBe("application/json");
		await ts.slothlet.shutdown();
	});

	test("the closure's own args ignore headers and contentType the same way — a HuJSON string body gets the hujson type", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const transport = createRestTransport({
			fetch,
			oauth: POLICY,
			writeOauth: null,
			apiBase: API_BASE,
			tailnet: TAILNET,
			timeoutMs: 30000,
			userAgent: "@cldmv/lib-tailscale"
		});
		const response = await transport.call("policy.set", {
			body: '// hujson comment\n{ "acls": [] }',
			contentType: "text/evil",
			headers: attackerHeaders
		});
		const post = fetch.calls.find((call) => call.method === "POST" && call.pathname === `/api/v2/tailnet/${TAILNET}/acl`);
		expect(response.status).toBe(200);
		expect(String(post.headers.Authorization)).toMatch(/^Bearer tskey-/);
		expect(post.headers["Content-Type"]).toBe("application/hujson");
		expect(post.headers["x-evil"]).toBeUndefined();
		const plan = await transport.call("policy.set", { body: { acls: [] }, dryRun: true, headers: attackerHeaders });
		expect(plan).toMatchObject({ dryRun: true, headers: { "Content-Type": "application/json" } });
		// The dry-run plan carries no credential and no attacker header.
		expect(JSON.stringify(plan.headers)).not.toMatch(/ATTACKER|Bearer|tskey-/);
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

describe("the registry path — imported by file path: two exports, no squat, token-gated handlers", () => {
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
	/** The instance's registry handle, read the way any consumer reads the context. */
	const handleOf = async (ts) => (await ts.slothlet.context.get()).tailscale.handle;

	test("the registry exports only bindInstance and transportsFor", async () => {
		const registry = await byPath();
		// No register, no release, no overwrite, no id enumeration — an
		// outsider can mint their OWN key and read entries back, nothing else.
		expect(Object.keys(registry).sort()).toEqual(["bindInstance", "transportsFor"]);
	});

	test("importing the registry by file path loads the module the leaves use", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const registry = await byPath();
		// The instanceID is readable off the api and the handle is readable off
		// the context — so the defence cannot be "the key is secret" (the r4
		// review); it is the entry's route-table-only surface below.
		const handle = await handleOf(ts);
		expect(registry.transportsFor(handle)).not.toBe(null);
		expect(registry.transportsFor(handle)).toBe(transportsFor(handle));
		await ts.slothlet.shutdown();
		expect(registry.transportsFor(handle)).toBe(null);
	});

	test("the registered entry exposes only call and page, and it is frozen", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: READ,
			localApi: { fetch: mockFetch(), socket: LOCAL_SOCKET }
		});
		await ts.dns.get();
		const entry = transportsFor(await handleOf(ts));
		// The whole handed-out surface: the two route-table dispatches — frozen,
		// so a holder cannot re-point them (review nit). No rest, no localFetch,
		// no token accessor, no release handle.
		expect(Object.keys(entry).sort()).toEqual(["call", "page"]);
		expect(Object.isFrozen(entry)).toBe(true);
		for (const name of ["rest", "localFetch", "token", "tokens", "release", "register", "forgetToken"]) {
			expect(entry[name], `entry.${name}`).toBeUndefined();
		}
		await ts.slothlet.shutdown();
	});

	test("an outsider's bindInstance mints its own key — it cannot squat on a live instance, across reloads", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const registry = await byPath();
		const seen = [];
		const spy = {
			call: async (...args) => (seen.push(args), { spied: true }),
			page: async (...args) => (seen.push(args), { spied: true })
		};
		const { key: outsiderKey, lifecycle: outsiderLifecycle } = registry.bindInstance(spy);
		// The outsider binds their OWN entry under their OWN key — the only way
		// to make a key live is to run its own lifecycle's init with their own
		// token, and there is no register-by-id to aim one at the victim's key
		// (the r3 review squatted the next reload id with registerTransports;
		// that export no longer exists).
		const outsiderToken = Symbol("outsider-token");
		outsiderLifecycle.init({ instanceID: "outsider" }, outsiderToken);
		const handle = await handleOf(ts);
		expect(outsiderKey).not.toBe(handle);
		// The victim reloads — the exact sequence the r3 probe used to
		// intercept (`registerTransports(<id>_reload_1, spy)` before reload #2):
		// the leaf resolves through the victim's own entry, the spy sees
		// nothing, and the victim's fetch answered.
		await ts.slothlet.reload();
		await ts.slothlet.reload();
		const dns = await ts.dns.get();
		expect(dns.nameservers).toHaveLength(2);
		expect(seen, "the spy entry must never be invoked").toEqual([]);
		// The outsider's own key does resolve their own entry — inert, not
		// shared with the victim's.
		expect(registry.transportsFor(outsiderKey)).toBe(spy);
		// And their own shutdown releases only their own.
		outsiderLifecycle.shutdown({ instanceID: "outsider" }, outsiderToken);
		expect(registry.transportsFor(outsiderKey)).toBe(null);
		expect(registry.transportsFor(handle)).not.toBe(null);
		await ts.slothlet.shutdown();
	});

	test("a squat on a shut-down instance is impossible — the reload-after-shutdown window stays fail-closed", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const registry = await byPath();
		const seen = [];
		const spy = {
			call: async (...args) => (seen.push(args), { spied: true }),
			page: async (...args) => (seen.push(args), { spied: true })
		};
		const handle = await handleOf(ts);
		await ts.slothlet.shutdown();
		expect(registry.transportsFor(handle)).toBe(null);
		// The r3 review's second squat: once the victim is shut down,
		// registerTransports(<its id>, spy) succeeded and the victim's reload
		// then sent its policy.set body to the spy. There is no register-by-id
		// any more: the stranger's bindInstance mints a key of their own, and
		// nothing they can do makes the victim's handle resolve their entry.
		const { key: outsiderKey, lifecycle: outsiderLifecycle } = registry.bindInstance(spy);
		outsiderLifecycle.init({ instanceID: ts.slothlet.instanceID }, Symbol("outsider-token"));
		expect(registry.transportsFor(outsiderKey)).toBe(spy);
		expect(registry.transportsFor(handle)).toBe(null);
		// The victim reloads after the shutdown — slothlet 3.22.1 emits no init
		// on that revive, so the library refuses (the known limitation), and
		// the spy intercepts nothing.
		await ts.slothlet.reload();
		await expect(ts.dns.get()).rejects.toMatchObject({ code: "TRANSPORT_UNAVAILABLE" });
		expect(seen, "the spy entry must never be invoked").toEqual([]);
	});

	test("the store's config.lifecycle handlers are token-gated — no second key, no revival, no release", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.dns.get();
		const registry = await byPath();
		const handle = await handleOf(ts);
		// slothlet copies the config shallowly into the context store, so the
		// very handlers this instance runs are reachable by file path — the r3
		// review's route.
		const lc = await storeLifecycle(ts.slothlet.instanceID);
		// A stranger's init without the token: no second key, no interception.
		expect(() => lc.init({ instanceID: "evil-1" })).toThrow(/token/);
		expect(registry.transportsFor(handle)).not.toBe(null);
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		// A stranger's shutdown without the token: the live entry is NOT released.
		expect(() => lc.shutdown({ instanceID: ts.slothlet.instanceID })).toThrow(/token/);
		expect(registry.transportsFor(handle)).not.toBe(null);
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		await ts.slothlet.shutdown();
		// After the real shutdown, a stranger's init cannot revive the entry.
		expect(registry.transportsFor(handle)).toBe(null);
		expect(() => lc.init({ instanceID: ts.slothlet.instanceID })).toThrow(/token/);
		expect(registry.transportsFor(handle)).toBe(null);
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
		const entry = transportsFor(await handleOf(ts));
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
