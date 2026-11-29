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
 * Anything callable in here is something an api holder can invoke. `skip`
 * names the keys the walk does not descend into (the registry binding's
 * handle — pinned separately by the tests below).
 */
function callables(value, seen = new Set(), found = [], path = "", skip = () => false) {
	if (value === null || typeof value !== "object") {
		if (typeof value === "function") found.push(path || "(root)");
		return found;
	}
	if (seen.has(value)) return found;
	seen.add(value);
	for (const key of Reflect.ownKeys(value)) {
		if (skip(key)) continue;
		let child;
		try {
			child = value[key];
		} catch {
			continue;
		}
		callables(child, seen, found, `${path}.${String(key)}`, skip);
	}
	return found;
}

describe("the composed context exposes no authenticated transport (M1)", () => {
	/**
	 * The registry binding's per-instance handle is the context's one function
	 * — a frozen NULLARY function the factory places at
	 * `context.tailscale.handle` (slothlet keeps context functions by
	 * reference through run()/scope() envelopes, #408, so the binding
	 * survives them). It takes and returns nothing and owns nothing — it is a
	 * key, not a transport. Everything else reachable from the context must
	 * still be non-callable.
	 */
	const pinHandle = (settings) => {
		expect(typeof settings.handle).toBe("function");
		expect(Object.isFrozen(settings.handle)).toBe(true);
		expect(settings.handle.length).toBe(0);
		expect(Object.keys(settings.handle)).toEqual([]);
		expect(settings.handle()).toBeUndefined();
	};

	test("nothing reachable from context.get() is callable — no rest, no localFetch, nothing but the handle", async () => {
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
		pinHandle(contextValue.tailscale);
		const found = callables(contextValue, new Set(), [], "", (key) => key === "handle");
		expect(found, `callable surfaces in the context: ${found.join(", ")}`).toEqual([]);
		await ts.slothlet.shutdown();
	});

	test("a read-only instance's context cannot drive a write either (nothing callable but the handle)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const contextValue = await ts.slothlet.context.get();
		pinHandle(contextValue.tailscale);
		expect(callables(contextValue, new Set(), [], "", (key) => key === "handle")).toEqual([]);
		await ts.slothlet.shutdown();
	});
});

describe("the transport closures refuse anything outside their own rules (M1, r3 form)", () => {
	test("the REST closure answers route-table leaf names only — no caller-chosen URL or method exists", async () => {
		const fetch = mockFetch();
		const transport = createRestTransport({
			fetch,
			oauth: READ,
			writeOauth: WRITE,
			apiBase: API_BASE,
			tailnet: TAILNET,
			timeoutMs: 30000,
			userAgent: "@cldmv/lib-tailscale"
		});
		// The r2 closure took (url, init, access, scope) from the caller; the r3
		// closure takes (route, args) and owns the URL, the method and the
		// scope — a caller-chosen URL is not expressible any more, so the
		// attacker origins below cannot even be named.
		await expect(transport.call("no.such.leaf", {})).rejects.toMatchObject({ code: "ROUTE_REFUSED" });
		await expect(transport.call("../../etc/passwd", {})).rejects.toMatchObject({ code: "ROUTE_REFUSED" });
		// Every route-table request goes to the configured base's /api/v2/
		// surface and nowhere else — the closure builds the URL itself. The
		// route served here is one the file's READ client declares.
		const response = await transport.call("dns.nameservers.get");
		const read = fetch.calls.find((call) => call.method === "GET");
		expect(new URL(read.url).origin).toBe(API_BASE);
		expect(new URL(read.url).pathname).toBe(`/api/v2/tailnet/${TAILNET}/dns/nameservers`);
		expect(response.status).toBe(200);
		expect(fetch.calls, JSON.stringify(fetch.calls)).toHaveLength(2); // the token exchange + the one pinned call
	});

	test("the LocalAPI closure refuses every path the leaves do not use — logout is unreachable", async () => {
		const fetch = mockFetch();
		const transport = createLocalTransport({ fetch, socket: LOCAL_SOCKET, timeoutMs: 30000, userAgent: "@cldmv/lib-tailscale" });
		for (const route of ["logout", "reset-auth", "shutdown", "start", "profiles/x", "../status"]) {
			await expect(transport.page(route, {}), route).rejects.toMatchObject({ code: "LOCALAPI_PATH_REFUSED" });
		}
		expect(fetch.calls, JSON.stringify(fetch.calls)).toHaveLength(0);
		// The paths the leaves use still go through (any response resolves).
		await transport.page("local.status", {});
		expect(fetch.calls).toHaveLength(1);
		expect(fetch.calls[0].url).toBe(`http://${LOCAL_HOST}/localapi/v0/status?peers=false`);
	});
});
