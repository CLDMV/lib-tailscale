/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/timeout.test.vitest.mjs
 *	@Date: 2026-11-28T15:07:54-08:00 (1795907274)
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
import { TAILNET, CLIENT_ID, CLIENT_SECRET } from "./helpers/routes.mjs";

/**
 * @fileoverview Timeouts are real even when the injected fetch ignores
 * AbortSignal (S1): a consumer's fetch — a Unix-socket fetch, a pinned-TLS
 * fetch — may never resolve and never observe the signal. Every wire step is
 * raced against a plain timer, so the call fails typed at the timeout instead
 * of hanging forever.
 */

const TIMEOUT_MS = 100;

/** A fetch that never resolves and ignores the abort signal entirely. */
function hangingFetch() {
	const calls = [];
	const mock = (url, init = {}) => {
		calls.push({ url: String(url), method: init.method ?? "GET" });
		return new Promise(() => {});
	};
	mock.calls = calls;
	return mock;
}

describe("the timeouts hold even when the fetch ignores the abort signal (S1)", () => {
	test("a hung REST fetch fails typed at the timeout", async () => {
		const fetch = hangingFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET },
			timeoutMs: TIMEOUT_MS
		});
		const started = Date.now();
		let thrown = null;
		try {
			await ts.devices.list();
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toBeTruthy();
		// The exchange ran first and hung — its timeout is the typed AuthError.
		expect(["AUTH_TOKEN_EXCHANGE_FAILED", "REST_REQUEST_FAILED"]).toContain(thrown.code);
		expect(Date.now() - started).toBeLessThan(5000);
		await ts.slothlet.shutdown().catch(() => {});
	});

	test("a hung exchange fails typed at the timeout", async () => {
		const fetch = hangingFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] },
			timeoutMs: TIMEOUT_MS
		});
		let thrown = null;
		try {
			await ts.dns.get();
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({ code: "AUTH_TOKEN_EXCHANGE_FAILED" });
		await ts.slothlet.shutdown().catch(() => {});
	});

	test("a hung LocalAPI fetch fails typed at the timeout", async () => {
		const ts = await createTailscale({
			fetch: hangingFetch(),
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET },
			timeoutMs: TIMEOUT_MS,
			// The consumer's socket fetch hangs and ignores the signal.
			localApi: { fetch: hangingFetch(), socket: "/var/run/tailscale/tailscaled.socket" }
		});
		let thrown = null;
		try {
			await ts.local.status();
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({ code: "LOCALAPI_REQUEST_FAILED" });
		await ts.slothlet.shutdown().catch(() => {});
	});

	test("a hung response body read fails typed at the timeout", async () => {
		// The fetch resolves but .text() never does — and it ignores the signal.
		const calls = [];
		const mock = async (url) => {
			calls.push(String(url));
			if (String(url).includes("/oauth/token")) {
				return new Response(JSON.stringify({ access_token: "tskey-01-DOC", token_type: "Bearer", expires_in: 3600 }), {
					status: 200,
					headers: { "Content-Type": "application/json" }
				});
			}
			return { ok: true, status: 200, headers: new Headers(), text: () => new Promise(() => {}) };
		};
		const ts = await createTailscale({
			fetch: mock,
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] },
			timeoutMs: TIMEOUT_MS
		});
		let thrown = null;
		try {
			await ts.dns.get();
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({ code: "REST_REQUEST_FAILED" });
		await ts.slothlet.shutdown().catch(() => {});
	});
});
