/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/context.test.vitest.mjs
 *	@Date: 2026-11-28T14:57:15-08:00 (1795906635)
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
import { createTailscale } from "@cldmv/lib-tailscale";
import { createRestTransport, createLocalTransport } from "../src/lib/auth-client.mjs";
import { mockFetch, API_BASE, TAILNET, CLIENT_ID, CLIENT_SECRET, WRITE_CLIENT_ID, WRITE_CLIENT_SECRET } from "./helpers/routes.mjs";

const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] };
const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["dns"] };
const LOCAL_SOCKET = "/var/run/tailscale/tailscaled.socket";
const LOCAL_HOST = "local-tailscaled.sock";

/**
 * Walks a composed context value and collects every callable it can reach —
 * own string keys, symbol keys, and nested objects/arrays, at every depth.
 * Anything callable in here is something an api holder can invoke.
 */
function callables(value, seen = new Set(), found = [], path = "") {
	if (value === null || typeof value !== "object") {
		if (typeof value === "function") found.push(path || "(root)");
		return found;
	}
	if (seen.has(value)) return found;
	seen.add(value);
	for (const key of Reflect.ownKeys(value)) {
		let child;
		try {
			child = value[key];
		} catch {
			continue;
		}
		callables(child, seen, found, `${path}.${String(key)}`);
	}
	return found;
}

describe("the composed context exposes no authenticated transport (M1)", () => {
	test("nothing reachable from context.get() is callable — no rest, no localFetch, nothing", async () => {
		const fetch = mockFetch();
		const localFetch = mockFetch();
		const ts = await createTailscale({
			fetch,
			tailnet: TAILNET,
			oauth: READ,
			writeOauth: WRITE,
			localApi: { fetch: localFetch, socket: LOCAL_SOCKET }
		});
		const contextValue = await ts.slothlet.context.get();
		const found = callables(contextValue);
		expect(found, `callable surfaces in the context: ${found.join(", ")}`).toEqual([]);
		await ts.slothlet.shutdown();
	});

	test("a read-only instance's context cannot drive a write either (nothing callable at all)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const contextValue = await ts.slothlet.context.get();
		expect(callables(contextValue)).toEqual([]);
		await ts.slothlet.shutdown();
	});
});

describe("the transport closures refuse anything outside their own rules (M1)", () => {
	test("the REST closure refuses a URL off the configured API base — nothing is sent", async () => {
		const fetch = mockFetch();
		const transport = createRestTransport({
			fetch,
			oauth: READ,
			writeOauth: WRITE,
			apiBase: API_BASE,
			timeoutMs: 30000,
			userAgent: "@cldmv/lib-tailscale"
		});
		await expect(
			transport.rest("https://attacker.example.com/steal", { method: "DELETE", headers: {} }, "write", "devices:core")
		).rejects.toThrow();
		await expect(
			transport.rest("https://api.tailscale.com.evil.example.com/api/v2/x", { method: "POST" }, "write", "devices:core")
		).rejects.toThrow();
		// The configured base itself, outside /api/v2/, is refused too.
		await expect(transport.rest(`${API_BASE}/other/path`, { method: "GET" }, "read", "devices:core:read")).rejects.toThrow();
		expect(fetch.calls, JSON.stringify(fetch.calls)).toHaveLength(0);
	});

	test("the LocalAPI closure refuses every path the leaves do not use — logout is unreachable", async () => {
		const fetch = mockFetch();
		const transport = createLocalTransport({ fetch, socket: LOCAL_SOCKET, timeoutMs: 30000 });
		for (const path of ["logout", "reset-auth", "shutdown", "start", "profiles/x", "../status"]) {
			await expect(transport.localFetch(`http://${LOCAL_HOST}/localapi/v0/${path}`, { method: "POST" })).rejects.toThrow();
		}
		await expect(transport.localFetch("http://attacker.example.com/localapi/v0/status", { method: "GET" })).rejects.toThrow();
		expect(fetch.calls, JSON.stringify(fetch.calls)).toHaveLength(0);
		// The paths the leaves use still go through (any response resolves).
		await transport.localFetch(`http://${LOCAL_HOST}/localapi/v0/status`, { method: "GET" });
		expect(fetch.calls).toHaveLength(1);
	});
});
