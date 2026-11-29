/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/credentials.test.vitest.mjs
 *	@Date: 2026-11-28T04:03:40-08:00 (1795867420)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { inspect } from "node:util";
import { createTailscale } from "@cldmv/lib-tailscale";
import { mockFetch, TAILNET, CLIENT_ID, CLIENT_SECRET, WRITE_CLIENT_ID, WRITE_CLIENT_SECRET, tokenRequestOf } from "./helpers/routes.mjs";

// Every credential the factory takes — and everything the library mints from
// them — in one place for the leak assertions. The access tokens are matched
// by their tskey- prefix (the mock hands out a per-exchange sequence, and the
// minted auth key carries the same prefix family).
const SECRETS = [CLIENT_ID, CLIENT_SECRET, WRITE_CLIENT_ID, WRITE_CLIENT_SECRET];
const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] };
const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["dns", "auth_keys"] };

/** True when a rendered value leaks any credential value. */
const leaks = (rendered) => SECRETS.some((secret) => rendered.includes(secret));
/** True when a rendered value carries a bearer token or a minted auth key. */
const leaksToken = (rendered) => /tskey-/.test(rendered);

/**
 * Renders a value every way a leak could surface: JSON, inspect at depth 10
 * with hidden (non-enumerable and symbol) properties shown, and String. A
 * credential that hides behind a getter, a symbol key or deep nesting still
 * shows here.
 */
const rendered = (value) => `${JSON.stringify(value) ?? "null"} ${inspect(value, { depth: 10, showHidden: true })} ${String(value)}`;

/** The credential forms the factory accepts, each resolved once at compose time. */
const FORMS = [
	["plain", (c) => c],
	["sync-getter", (c) => () => c],
	["async-getter", (c) => async () => c],
	["promise", (c) => Promise.resolve(c)]
];

describe("credentials enter through the factory and stay there", () => {
	for (const [form] of FORMS) {
		test(`the ${form} form resolves once at compose time and works end-to-end`, async () => {
			const fetch = mockFetch();
			let getterCalls = 0;
			// The form is the caller's own shape: the getter forms hand the
			// factory a function, the promise form a promise, plain a plain object.
			const oauth =
				form === "sync-getter"
					? () => {
							getterCalls += 1;
							return READ;
						}
					: form === "async-getter"
						? async () => {
								getterCalls += 1;
								return READ;
							}
						: form === "promise"
							? Promise.resolve(READ)
							: READ;
			const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth });
			const dns = await ts.dns.get();
			expect(dns.nameservers).toHaveLength(2);
			expect(getterCalls === 0 || getterCalls === 1).toBe(true);
			await ts.slothlet.shutdown();
		});
	}
});

describe("nothing the returned api exposes reads a credential back (M2)", () => {
	for (const [form, wrap] of FORMS) {
		test(`[${form}] the context carries no callable transport and no credential value`, async () => {
			const fetch = mockFetch();
			const ts = await createTailscale({
				fetch,
				tailnet: TAILNET,
				oauth: wrap(READ),
				writeOauth: wrap(WRITE),
				localApi: { fetch: mockFetch(), socket: "/var/run/tailscale/tailscaled.socket" }
			});
			const contextValue = await ts.slothlet.context.get();
			// The context's one function is the registry binding's handle — a
			// frozen NULLARY function at context.tailscale.handle (slothlet
			// keeps context functions by reference through run()/scope()
			// envelopes, #408). It takes and returns nothing and owns nothing —
			// it is a key, not a transport — and it is pinned below; everything
			// else in the render sweeps stays plain data.
			const handle = contextValue.tailscale.handle;
			expect(typeof handle).toBe("function");
			expect(Object.isFrozen(handle)).toBe(true);
			expect(handle.length).toBe(0);
			expect(await handle()).toBeUndefined();
			// JSON.stringify: plain data only — a function renders to nothing.
			const json = JSON.stringify(contextValue);
			expect(leaks(json)).toBe(false);
			expect(leaksToken(json)).toBe(false);
			// util.inspect at depth 10 with hidden properties: no function other
			// than the handle (excluded from the sweep — inspect prints the
			// function itself), no credential, no token anywhere in the tree.
			const { tailscale } = contextValue;
			const { handle: _theHandle, ...settings } = tailscale;
			void _theHandle;
			const inspected = inspect(contextValue, { depth: 10, showHidden: true });
			expect(leaks(inspected)).toBe(false);
			expect(leaksToken(inspected)).toBe(false);
			const functionsIn = inspected.match(/\[Function[^]*/g) ?? [];
			expect(functionsIn, `functions in the context render: ${functionsIn.join(" | ")}`).toEqual([
				expect.stringContaining("[Function (anonymous)]")
			]);
			// The handle is an anonymous frozen arrow (the r5 nit): nothing can
			// construct it with `new`, and it carries no `.prototype` to mutate.
			expect(handle.name).toBe("");
			expect("prototype" in handle).toBe(false);
			expect(inspect(settings, { depth: 10, showHidden: true })).not.toMatch(/\[Function/);
			// And the scopes ride along as declared intent — but no client ids.
			expect(json).toContain("dns:read");
			await ts.slothlet.shutdown();
		});

		test(`[${form}] the api object, its answers and the minted key carry no credential outside their answers`, async () => {
			const fetch = mockFetch();
			const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: wrap(READ), writeOauth: wrap(WRITE) });
			const caps = await ts.capabilities();
			expect(leaks(rendered(caps))).toBe(false);
			expect(leaksToken(rendered(caps))).toBe(false);
			expect(leaks(rendered(ts))).toBe(false);
			const dns = await ts.dns.get();
			expect(leaks(rendered(dns))).toBe(false);
			expect(leaksToken(rendered(dns))).toBe(false);
			// The minted key document is the caller's credential to use — but it
			// must not ride anything else (the context, inspect of the api).
			const created = await ts.keys.create({ tags: ["tag:gateway"] });
			expect(created.key).toMatch(/^tskey-auth-/);
			const contextValue = await ts.slothlet.context.get();
			for (const value of [contextValue, ts, caps, dns]) {
				const text = rendered(value);
				expect(leaksToken(text), text).toBe(false);
			}
			expect(inspect(contextValue, { depth: 10, showHidden: true })).not.toContain(created.key);
			await ts.slothlet.shutdown();
		});
	}

	test("the bearer token never rides anything but the Authorization header", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const dns = await ts.dns.get();
		// No leaf answer carries the token.
		expect(rendered(dns)).not.toMatch(/tskey-/);
		// No non-Authorization header and no request body carries it either.
		for (const call of fetch.calls) {
			for (const [header, value] of Object.entries(call.headers)) {
				if (header.toLowerCase() === "authorization") continue;
				expect(String(value)).not.toMatch(/tskey-/);
			}
			if (call.pathname !== "/api/v2/oauth/token") {
				expect(String(call.body ?? "")).not.toMatch(/tskey-/);
			}
		}
		// And the exchange request never carries a token at all (it mints one).
		const { call } = tokenRequestOf(fetch);
		expect(String(call.body)).not.toMatch(/tskey-/);
		await ts.slothlet.shutdown();
	});
});

describe("credentials never leak into errors (every failure shape, rendered at depth 10)", () => {
	/** Composes a failing instance, drives one leaf, and renders the thrown error. */
	async function thrownFrom(fetchOrOptions, call) {
		const fetch = typeof fetchOrOptions === "function" ? fetchOrOptions : mockFetch(fetchOrOptions);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		let thrown = null;
		try {
			await call(ts);
		} catch (error) {
			thrown = error;
		}
		await ts.slothlet.shutdown().catch(() => {});
		return thrown;
	}

	test("an auth failure's error carries no credential value (both clients)", async () => {
		const thrown = await thrownFrom({ token: { fail: 401 } }, (ts) => ts.dns.get());
		expect(thrown).toBeTruthy();
		expect(leaks(rendered(thrown))).toBe(false);
		expect(leaksToken(rendered(thrown))).toBe(false);
	});

	test("an unauthorized REST answer's error carries no credential value", async () => {
		const fetch = mockFetch();
		// Serve 401 on every non-token request (the exchange succeeds first).
		const guarded = async (url, init) => {
			if (!String(url).includes("/oauth/token")) {
				return new Response(JSON.stringify({ message: "access token is not valid" }), {
					status: 401,
					headers: { "Content-Type": "application/json" }
				});
			}
			return fetch(url, init);
		};
		const thrown = await thrownFrom(guarded, (ts) => ts.dns.get());
		expect(thrown).toMatchObject({ code: "REST_UNAUTHORIZED", status: 401 });
		expect(leaks(rendered(thrown))).toBe(false);
		expect(leaksToken(rendered(thrown))).toBe(false);
	});

	test("a REST 500's error carries no credential value", async () => {
		const fetch = mockFetch();
		const guarded = async (url, init) => {
			if (!String(url).includes("/oauth/token")) {
				return new Response(JSON.stringify({ message: "internal error" }), {
					status: 500,
					headers: { "Content-Type": "application/json" }
				});
			}
			return fetch(url, init);
		};
		const thrown = await thrownFrom(guarded, (ts) => ts.dns.get());
		expect(thrown).toMatchObject({ code: "REST_ERROR", status: 500 });
		expect(leaks(rendered(thrown))).toBe(false);
		expect(leaksToken(rendered(thrown))).toBe(false);
	});

	test("a scope refusal's error carries no credential value", async () => {
		const thrown = await thrownFrom(mockFetch(), (ts) => ts.policy.set({ acls: [] }));
		expect(thrown.code).toBe("SCOPE_WRITE_NOT_GRANTED");
		expect(leaks(rendered(thrown))).toBe(false);
		expect(leaksToken(rendered(thrown))).toBe(false);
	});

	test("a network failure's error carries no credential value", async () => {
		const failing = async () => {
			throw new TypeError("fetch failed");
		};
		const thrown = await thrownFrom(failing, (ts) => ts.dns.get());
		// Either the exchange or the request failed; both are typed and clean.
		expect(["AUTH_TOKEN_EXCHANGE_FAILED", "REST_REQUEST_FAILED"]).toContain(thrown.code);
		expect(leaks(rendered(thrown))).toBe(false);
		expect(leaksToken(rendered(thrown))).toBe(false);
	});
});
