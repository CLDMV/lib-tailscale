/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/oauth.test.vitest.mjs
 *	@Date: 2026-11-28T04:00:53-08:00 (1795867253)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:33-08:00 (1795907493)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { createTailscale } from "@cldmv/lib-tailscale";
import {
	mockFetch,
	oauthTokenRoute,
	TAILNET,
	API_BASE,
	TOKEN_PATH,
	CLIENT_ID,
	CLIENT_SECRET,
	tokenRequestOf,
	tokenIssuedCount
} from "./helpers/routes.mjs";

describe("the OAuth token exchange lives inside the library", () => {
	test("the exchange is a documented client-credentials request (Basic auth, form body)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] }
		});
		await ts.dns.get();

		const { call, params } = tokenRequestOf(fetch);
		expect(call.method).toBe("POST");
		expect(call.url).toBe(`${API_BASE}${TOKEN_PATH}`);
		// RFC 6749 §2.3.1: the client id and secret ride the Basic auth header,
		// never the body or the URL.
		const basic = Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`, "utf8").toString("base64");
		expect(call.headers.Authorization).toBe(`Basic ${basic}`);
		expect(params.get("grant_type")).toBe("client_credentials");
		expect(params.get("scope")).toBe("dns:read");
		expect(call.url).not.toContain(CLIENT_ID);
		expect(call.body).not.toContain(CLIENT_SECRET);
		// The API calls then carry the issued token as the Bearer header.
		const reads = fetch.calls.filter((c) => c.pathname !== TOKEN_PATH);
		for (const read of reads) {
			expect(read.headers.Authorization).toMatch(/^Bearer tskey-/);
		}
		await ts.slothlet.shutdown();
	});

	test("tags ride the exchange when the client declares them", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["auth_keys"], tags: ["tag:gateway"] }
		});
		// A keys leaf (the declared scope's own family — the write scope includes
		// its read); devices.list would be refused: a different family.
		await ts.keys.list();
		const { params } = tokenRequestOf(fetch);
		expect(params.get("scope")).toBe("auth_keys");
		expect(params.get("tags")).toBe("tag:gateway");
		await ts.slothlet.shutdown();
	});

	test("one exchange serves every subsequent call until expiry (60s skew)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		await ts.devices.list();
		await ts.dns.get();
		await ts.policy.get();
		expect(tokenIssuedCount(fetch)).toBe(1);
		// All API calls used the same token.
		const tokens = new Set(fetch.calls.filter((c) => c.pathname !== TOKEN_PATH).map((c) => c.headers.Authorization));
		expect(tokens.size).toBe(1);
		await ts.slothlet.shutdown();
	});

	test("an expired token is re-exchanged before the next call", async () => {
		// The 60s pre-expiry skew makes a 60s token stale immediately, so each
		// call exchanges again — the deterministic way to prove refresh happens.
		const fetch = mockFetch({ token: { expiresIn: 60 } });
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		await ts.devices.list();
		await ts.dns.get();
		expect(tokenIssuedCount(fetch)).toBe(2);
		await ts.slothlet.shutdown();
	});

	test("a rejected exchange is a typed AuthError with no credential value in it", async () => {
		const fetch = mockFetch({ token: { fail: 401 } });
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		let thrown = null;
		try {
			await ts.devices.list();
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({ code: "AUTH_TOKEN_REJECTED" });
		const rendered = `${JSON.stringify(thrown)} ${String(thrown)} ${JSON.stringify(Object.getOwnPropertyNames(thrown))}`;
		expect(rendered).not.toContain(CLIENT_ID);
		expect(rendered).not.toContain(CLIENT_SECRET);
		// Only the token request went out; no API call carried a broken state.
		expect(fetch.calls).toHaveLength(1);
		await ts.slothlet.shutdown();
	});

	test("a network failure during the exchange is a typed AuthError too", async () => {
		const failing = async () => {
			throw new TypeError("fetch failed");
		};
		const ts = await createTailscale({ fetch: failing, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		await expect(ts.devices.list()).rejects.toMatchObject({ code: "AUTH_TOKEN_EXCHANGE_FAILED" });
		await ts.slothlet.shutdown();
	});

	test("a token with no expires_in is cached for the documented hour, not forever (S2)", async () => {
		// The mock answers the exchange without expires_in. The library defaults
		// the TTL to the documented 3600s (minus the 60s skew), so the second
		// call inside the hour reuses the token — one exchange for both calls —
		// and the cached token is not treated as eternally valid.
		const routes = [
			{
				method: "POST",
				path: TOKEN_PATH,
				status: 200,
				body: { access_token: "tskey-01-DOC0123456789abcdefghijklmnopqrstuvwxyz", token_type: "Bearer", scope: "x" }
			},
			{ method: "GET", path: `/api/v2/tailnet/${TAILNET}/devices`, status: 200, body: { devices: [] } }
		];
		const { createMockFetch } = await import("./helpers/mock-fetch.mjs");
		const fetch = createMockFetch(routes);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		await ts.devices.list();
		await ts.devices.list();
		expect(tokenIssuedCount(fetch)).toBe(1);
		await ts.slothlet.shutdown();
	});

	test("a REST 401 drops the cached token and retries the exchange once (S2)", async () => {
		// The first token is revoked: the first read answers 401, the exchange
		// runs again, and the retry succeeds with the fresh token.
		let reads = 0;
		const routes = [
			oauthTokenRoute(),
			{
				method: "GET",
				path: `/api/v2/tailnet/${TAILNET}/devices`,
				match: () => {
					reads += 1;
					return reads === 1;
				},
				status: 401,
				body: { message: "access token is not valid" }
			},
			{ method: "GET", path: `/api/v2/tailnet/${TAILNET}/devices`, status: 200, body: { devices: [] } }
		];
		const { createMockFetch } = await import("./helpers/mock-fetch.mjs");
		const fetch = createMockFetch(routes);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		const devices = await ts.devices.list();
		expect(devices).toEqual([]);
		// Two exchanges: the original and the post-401 re-exchange.
		expect(tokenIssuedCount(fetch)).toBe(2);
		expect(reads).toBe(2);
		await ts.slothlet.shutdown();
	});

	test("concurrent calls at expiry share one exchange (S2)", async () => {
		// A 60s token is stale immediately (60s pre-expiry skew): both concurrent
		// first calls must share the single in-flight exchange.
		const fetch = mockFetch({ token: { expiresIn: 60 } });
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } });
		await Promise.all([ts.devices.list(), ts.devices.list()]);
		expect(tokenIssuedCount(fetch)).toBe(1);
		await ts.slothlet.shutdown();
	});
});
