/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/helpers/mock-fetch.mjs
 *	@Date: 2026-11-28T03:59:33-08:00 (1795867173)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The fixture harness for the REST side. The library takes its
 * `fetch` from the factory, so a test hands in a mock that routes by method
 * and path to hand-written fixture responses and records every call. Fixtures
 * are hand-written from Tailscale's published documentation and the official
 * Go client's sources (each fixture carries a `_source` field) — never
 * captured from a live API, and every name in them is an example.com /
 * example.ts.net documentation name.
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const fixturesDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../fixtures");

/**
 * Loads a fixture JSON file.
 * @param {string} name path under tests/fixtures/, without ".json"
 * @returns {any}
 */
export function fixture(name) {
	return JSON.parse(readFileSync(path.join(fixturesDir, `${name}.json`), "utf8"));
}

/**
 * Builds a mock fetch. Routes are matched in order; the first route whose
 * method and path match (and whose optional `match` predicate passes) serves
 * the response. `calls` records every request the library made, so tests can
 * assert what was sent — the Authorization headers included, so a test can
 * prove the read client's token rode the reads and the write client's token
 * the writes.
 *
 * @param {Array<{
 *   method?: string,
 *   path: string|RegExp,
 *   status?: number,
 *   headers?: Record<string, string>,
 *   body?: any,
 *   match?: (context: { url: URL, init: object }) => boolean,
 * }>} routes
 * @returns {typeof fetch & { calls: object[] }}
 */
export function createMockFetch(routes) {
	/** @type {object[]} */
	const calls = [];
	/** @type {any} */
	const mock = async (url, init = {}) => {
		const method = (init.method ?? "GET").toUpperCase();
		const parsed = new URL(String(url));
		calls.push({
			url: parsed.toString(),
			pathname: parsed.pathname,
			method,
			headers: init.headers ?? {},
			body: init.body ?? null,
			index: calls.length
		});
		for (const route of routes) {
			if (route.method && route.method.toUpperCase() !== method) continue;
			const pathMatches = typeof route.path === "string" ? parsed.pathname === route.path : route.path.test(parsed.pathname);
			if (!pathMatches) continue;
			if (route.match && !route.match({ url: parsed, init, method })) continue;
			const headers = new Headers(route.headers ?? {});
			// Read route.body exactly once — a getter body (the token route counts
			// its exchanges per read) must not multi-fire.
			const served = route.body;
			const body = served !== null && typeof served === "object" && !Array.isArray(served) ? { ...served } : served;
			// `_source` is fixture provenance for the reader, not API data.
			if (body && typeof body === "object" && !Array.isArray(body)) delete body._source;
			const raw = body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body);
			return new Response(raw, { status: route.status ?? 200, headers });
		}
		return new Response(JSON.stringify({ message: `no route for ${method} ${parsed.pathname}` }), {
			status: 404,
			headers: { "Content-Type": "application/json" }
		});
	};
	mock.calls = calls;
	return mock;
}
