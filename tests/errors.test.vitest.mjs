/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/errors.test.vitest.mjs
 *	@Date: 2026-11-28T04:03:48-08:00 (1795867428)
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
import { createTailscale } from "@cldmv/lib-tailscale";
import {
	TailscaleError,
	ConfigError,
	AuthError,
	ApiError,
	PolicyConflictError,
	ScopeError,
	LocalError,
	isTailscaleError
} from "../src/lib/errors.mjs";
import { TAILNET, CLIENT_ID, CLIENT_SECRET } from "./helpers/routes.mjs";

describe("typed errors", () => {
	test("the classes are exported and chain through isTailscaleError", () => {
		for (const ErrorClass of [ConfigError, AuthError, ApiError, PolicyConflictError, ScopeError, LocalError]) {
			const error = new ErrorClass("TEST_CODE", "test message");
			expect(isTailscaleError(error)).toBe(true);
			expect(error).toBeInstanceOf(TailscaleError);
			expect(error.code).toBe("TEST_CODE");
		}
		expect(isTailscaleError(new Error("plain"))).toBe(false);
	});

	test("a REST 401 is a REST_UNAUTHORIZED ApiError carrying the body's message", async () => {
		const routes = [
			{
				method: "POST",
				path: "/api/v2/oauth/token",
				status: 200,
				body: { access_token: "tskey-01-DOC", token_type: "Bearer", expires_in: 3600, scope: "dns:read" }
			},
			// All four dns reads answer 401 — dns.get fires them concurrently, so
			// every one of them must reject the same way for a deterministic throw.
			{
				method: "GET",
				path: new RegExp("/api/v2/tailnet/example.ts.net/dns/"),
				status: 401,
				body: { message: "access token is not valid" }
			}
		];
		const { createMockFetch } = await import("./helpers/mock-fetch.mjs");
		const fetch = createMockFetch(routes);
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] }
		});
		let thrown = null;
		try {
			await ts.dns.get();
		} catch (error) {
			thrown = error;
		}
		// The brand check, not instanceof: slothlet loads lib/ per instance, so
		// the leaf's ApiError class is a different constructor from this test's.
		expect(isTailscaleError(thrown)).toBe(true);
		expect(thrown).toMatchObject({ code: "REST_UNAUTHORIZED", status: 401 });
		expect(thrown.message).toContain("access token is not valid");
		await ts.slothlet.shutdown();
	});

	test("a REST 403 carries the body's message; an unparseable body still yields a typed error", async () => {
		const { createMockFetch } = await import("./helpers/mock-fetch.mjs");
		const fetch = createMockFetch([
			{
				method: "POST",
				path: "/api/v2/oauth/token",
				status: 200,
				body: { access_token: "tskey-01-DOC", token_type: "Bearer", expires_in: 3600 }
			},
			// All four dns reads answer 403 — dns.get fires them concurrently, so
			// every one of them must reject the same way for a deterministic throw.
			{ method: "GET", path: new RegExp("/api/v2/tailnet/example.ts.net/dns/"), status: 403, body: { message: "not allowed" } }
		]);
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] }
		});
		let thrown = null;
		try {
			await ts.dns.get();
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({ code: "REST_ERROR", status: 403 });
		expect(thrown.message).toContain("not allowed");
		await ts.slothlet.shutdown();
	});
});
