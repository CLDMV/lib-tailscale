/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/credentials.test.vitest.mjs
 *	@Date: 2026-11-28T04:03:40-08:00 (1795867420)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { inspect } from "node:util";
import { createTailscale } from "@cldmv/lib-tailscale";
import { mockFetch, TAILNET, CLIENT_ID, CLIENT_SECRET, WRITE_CLIENT_ID, WRITE_CLIENT_SECRET, tokenRequestOf } from "./helpers/routes.mjs";

// Every credential the factory takes, in one place for the leak assertions.
const SECRETS = [CLIENT_ID, CLIENT_SECRET, WRITE_CLIENT_ID, WRITE_CLIENT_SECRET];
const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] };
const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["dns"] };

/** True when a rendered value leaks any credential value. */
const leaks = (rendered) => SECRETS.some((secret) => rendered.includes(secret));

/** Renders a value every way a leak could surface: JSON, inspect, String. */
const rendered = (value) => `${JSON.stringify(value) ?? "null"} ${inspect(value)} ${String(value)}`;

describe("credentials enter through the factory and stay there", () => {
	test("a getter form (sync and async) resolves once at compose time", async () => {
		const fetch = mockFetch();
		let getterCalls = 0;
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: () => {
				getterCalls += 1;
				return READ;
			}
		});
		await ts.dns.get();
		expect(getterCalls).toBe(1);

		const fetchAsync = mockFetch();
		const tsAsync = await createTailscale({ fetch: fetchAsync, tailnet: TAILNET, oauth: async () => READ });
		await tsAsync.dns.get();
		await ts.slothlet.shutdown();
		await tsAsync.slothlet.shutdown();
	});

	test("a promise form resolves at compose time", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: Promise.resolve(READ) });
		await ts.dns.get();
		await ts.slothlet.shutdown();
	});
});

describe("nothing the returned api exposes reads a credential back", () => {
	test("the context carries only non-secret config and transport functions", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		const contextValue = await ts.slothlet.context.get();
		// JSON.stringify: the closures are dropped outright.
		const json = JSON.stringify(contextValue);
		expect(leaks(json)).toBe(false);
		// util.inspect: the closures appear as functions, never as values.
		const inspected = inspect(contextValue, { depth: 5, showHidden: true });
		expect(leaks(inspected)).toBe(false);
		// And the scopes ride along as declared intent — but no client ids.
		expect(json).toContain("dns:read");
		await ts.slothlet.shutdown();
	});

	test("the api object and its leaves carry no credential value", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		const caps = await ts.capabilities();
		expect(leaks(rendered(caps))).toBe(false);
		expect(leaks(rendered(ts))).toBe(false);
		const dns = await ts.dns.get();
		expect(leaks(rendered(dns))).toBe(false);
		await ts.slothlet.shutdown();
	});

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

describe("credentials never leak into errors", () => {
	test("an auth failure's error carries no credential value (both clients)", async () => {
		const fetch = mockFetch({ token: { fail: 401 } });
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ, writeOauth: WRITE });
		let thrown = null;
		try {
			await ts.dns.get();
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toBeTruthy();
		expect(leaks(rendered(thrown))).toBe(false);
		await ts.slothlet.shutdown();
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
		const ts = await createTailscale({ fetch: guarded, tailnet: TAILNET, oauth: READ });
		let thrown = null;
		try {
			await ts.dns.get();
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({ code: "REST_UNAUTHORIZED", status: 401 });
		expect(leaks(rendered(thrown))).toBe(false);
		expect(rendered(thrown)).not.toMatch(/tskey-/);
		await ts.slothlet.shutdown();
	});

	test("a scope refusal's error carries no credential value", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		let thrown = null;
		try {
			await ts.policy.set({ acls: [] });
		} catch (error) {
			thrown = error;
		}
		expect(thrown.code).toBe("SCOPE_WRITE_NOT_GRANTED");
		expect(leaks(rendered(thrown))).toBe(false);
		await ts.slothlet.shutdown();
	});

	test("a network failure's error carries no credential value", async () => {
		const failing = async () => {
			throw new TypeError("fetch failed");
		};
		const ts = await createTailscale({ fetch: failing, tailnet: TAILNET, oauth: READ });
		let thrown = null;
		try {
			await ts.dns.get();
		} catch (error) {
			thrown = error;
		}
		// Either the exchange or the request failed; both are typed and clean.
		expect(["AUTH_TOKEN_EXCHANGE_FAILED", "REST_REQUEST_FAILED"]).toContain(thrown.code);
		expect(leaks(rendered(thrown))).toBe(false);
		await ts.slothlet.shutdown();
	});
});
