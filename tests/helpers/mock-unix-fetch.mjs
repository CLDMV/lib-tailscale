/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/helpers/mock-unix-fetch.mjs
 *	@Date: 2026-11-28T03:59:37-08:00 (1795867177)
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
 * @fileoverview The LocalAPI harness: a mock Unix-socket fetch. The real
 * transport is a fetch bound to the tailscaled socket
 * (/var/run/tailscale/tailscaled.socket); the mock ignores the URL's host
 * (`local-tailscaled.sock` — tailscaled's own LocalAPI URL host) and routes by
 * path under /localapi/v0/, recording every call so tests can assert the
 * request shapes (the MaskedPrefs PATCH body in particular).
 *
 * The LocalAPI fixture responses are hand-written from tailscaled's own
 * sources (ipn/ipnstate.go, ipn/prefs.go — each fixture carries a `_source`),
 * never from a live socket.
 */

/**
 * Builds a mock Unix-socket fetch for the LocalAPI.
 * @param {Array<{
 *   method?: string,
 *   path: string|RegExp,
 *   status?: number,
 *   body?: any,
 *   rawBody?: string,
 *   match?: (context: { url: URL, init: object }) => boolean,
 * }>} routes
 * @returns {typeof fetch & { calls: object[] }}
 */
export function createMockUnixFetch(routes) {
	/** @type {object[]} */
	const calls = [];
	/** @type {any} */
	const mock = async (url, init = {}) => {
		const method = (init.method ?? "GET").toUpperCase();
		const parsed = new URL(String(url));
		calls.push({
			url: parsed.toString(),
			host: parsed.host,
			pathname: parsed.pathname,
			search: parsed.search,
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
			const body = route.rawBody !== undefined ? route.rawBody : route.body !== undefined ? JSON.stringify(route.body) : "";
			return new Response(body, { status: route.status ?? 200, headers: { "Content-Type": "application/json" } });
		}
		return new Response(`no route for ${method} ${parsed.pathname}`, { status: 404 });
	};
	mock.calls = calls;
	return mock;
}
