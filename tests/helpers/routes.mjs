/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/helpers/routes.mjs
 *	@Date: 2026-11-28T04:05:08-08:00 (1795867508)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:33-08:00 (1795907493)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Standard route sets built from the hand-written fixtures —
 * one per documented endpoint the library's leaves cover, plus the OAuth
 * token endpoint. Fixture names and addresses are example.com /
 * example.ts.net documentation names throughout; see each fixture's `_source`.
 */

import { createMockFetch, fixture } from "./mock-fetch.mjs";

/** The documentation tailnet used in every fixture and test. */
export const TAILNET = "example.ts.net";

/** The documented default API base. */
export const API_BASE = "https://api.tailscale.com";

/** The OAuth token endpoint path. */
export const TOKEN_PATH = "/api/v2/oauth/token";

/** A documentation device id (the gateway node in devices-page.json). */
export const DEVICE_ID = "7000000000000001";

/** A second documentation device id (the shared-in node). */
export const SHARED_DEVICE_ID = "7000000000000003";

/** Documentation credentials — not real; the leak tests assert they never leak. */
export const CLIENT_ID = "k1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
export const CLIENT_SECRET = "tskey-client-docsecret-0123456789abcdefghijklmnopqrstuvwxyz";
export const WRITE_CLIENT_ID = "k9999999999999999999999999999999999999999999999999999999999999999";
export const WRITE_CLIENT_SECRET = "tskey-client-docwrite-0123456789abcdefghijklmnopqrstuvwxyz";

/**
 * The OAuth token endpoint route. Each successful exchange hands out the next
 * token in a deterministic sequence (tskey-01, tskey-02, ...) so tests can
 * tell the read client's tokens from the write client's and count exchanges.
 * @param {{ fail?: number, expiresIn?: number, scope?: string }} [options]
 */
export function oauthTokenRoute(options = {}) {
	let issued = 0;
	return {
		method: "POST",
		path: TOKEN_PATH,
		status: options.fail ?? 200,
		get body() {
			if (options.fail) return { message: "invalid client credentials" };
			issued += 1;
			return {
				// The response shape is the documented one (oauth-token.json); the
				// token value is a per-exchange sequence so tests can tell clients
				// and exchanges apart.
				access_token: `tskey-${String(issued).padStart(2, "0")}-DOC0123456789abcdefghijklmnopqrstuvwxyz`,
				token_type: "Bearer",
				expires_in: options.expiresIn ?? 3600,
				scope: options.scope ?? "devices:core:read dns:read"
			};
		}
	};
}

/** How many token exchanges a mock's token route served. */
export function tokenIssuedCount(mockFetch) {
	return mockFetch.calls.filter((call) => call.pathname === TOKEN_PATH).length;
}

/** Extracts the issued token from a token-endpoint request body (form-encoded). */
export function tokenRequestOf(mockFetch, index = 0) {
	const calls = mockFetch.calls.filter((call) => call.pathname === TOKEN_PATH);
	const call = calls[index];
	return { call, params: new URLSearchParams(call.body ?? "") };
}

/**
 * The standard REST route set: devices, device routes, dns (the four reads +
 * the split-dns PUT), policy (GET + POST), with every documented success body.
 * @param {{ devices?: boolean, routes?: "get"|"approved", splitDnsSet?: boolean, policySet?: boolean }} [options]
 */
export function restRoutes(options = {}) {
	const routes = [];
	if (options.devices !== false) {
		routes.push({ method: "GET", path: `/api/v2/tailnet/${TAILNET}/devices`, body: fixture("rest/devices-page") });
	}
	routes.push({
		method: "GET",
		path: `/api/v2/device/${DEVICE_ID}/routes`,
		body: options.routes === "approved" ? fixture("rest/device-routes-approved") : fixture("rest/device-routes")
	});
	routes.push({
		method: "POST",
		path: `/api/v2/device/${DEVICE_ID}/routes`,
		body: fixture("rest/device-routes-approved"),
		headers: { "Content-Type": "application/json" }
	});
	routes.push({ method: "GET", path: `/api/v2/tailnet/${TAILNET}/dns/nameservers`, body: fixture("rest/dns-nameservers") });
	routes.push({ method: "GET", path: `/api/v2/tailnet/${TAILNET}/dns/searchpaths`, body: fixture("rest/dns-searchpaths") });
	routes.push({ method: "GET", path: `/api/v2/tailnet/${TAILNET}/dns/preferences`, body: fixture("rest/dns-preferences") });
	routes.push({ method: "GET", path: `/api/v2/tailnet/${TAILNET}/dns/split-dns`, body: fixture("rest/dns-split-dns") });
	routes.push({
		method: "PUT",
		path: `/api/v2/tailnet/${TAILNET}/dns/split-dns`,
		body: options.splitDnsSet === false ? fixture("rest/dns-split-dns") : fixture("rest/dns-split-dns-set")
	});
	// The PATCH merge answers the stored map with the request's domains merged
	// in — the merge is server-side; the test asserts the request body.
	const stored = fixture("rest/dns-split-dns");
	let patched = { ...stored };
	routes.push({
		method: "PATCH",
		path: `/api/v2/tailnet/${TAILNET}/dns/split-dns`,
		match: ({ init }) => {
			patched = { ...stored, ...JSON.parse(init.body ?? "{}") };
			return true;
		},
		get body() {
			return patched;
		}
	});
	// The alpha DNS configuration endpoint (M7).
	routes.push({ method: "GET", path: `/api/v2/tailnet/${TAILNET}/dns/configuration`, body: fixture("rest/dns-configuration") });
	routes.push({
		method: "GET",
		path: `/api/v2/tailnet/${TAILNET}/acl`,
		headers: { ETag: "etag-abc123" },
		body: fixture("rest/policy-acl")
	});
	routes.push({
		method: "POST",
		path: `/api/v2/tailnet/${TAILNET}/acl`,
		headers: { ETag: "etag-def456" },
		body: options.policySet === false ? fixture("rest/policy-acl") : fixture("rest/policy-acl-set")
	});
	// A validate pass answers 200 with an empty body; a failing validate is a
	// 400-class ACL-test error body — tests that need it build their own mock
	// (see tests/policy.test.vitest.mjs).
	routes.push({ method: "POST", path: `/api/v2/tailnet/${TAILNET}/acl/validate`, status: 200, body: "" });
	// The device writes answer 200 with an empty body (the official client
	// decodes nothing for SetAuthorized/SetName/SetTags/SetKey).
	for (const segment of ["authorized", "name", "tags", "key"]) {
		routes.push({ method: "POST", path: `/api/v2/device/${DEVICE_ID}/${segment}`, status: 200, body: "" });
	}
	routes.push({ method: "GET", path: `/api/v2/device/${DEVICE_ID}`, body: fixture("rest/devices-page").devices[0] });
	routes.push({ method: "GET", path: `/api/v2/tailnet/${TAILNET}/keys`, body: fixture("rest/keys-page") });
	routes.push({ method: "POST", path: `/api/v2/tailnet/${TAILNET}/keys`, status: 200, body: fixture("rest/key-created") });
	routes.push({ method: "DELETE", path: new RegExp(`^/api/v2/tailnet/${TAILNET}/keys/[^/]+$`), status: 200, body: "" });
	routes.push({
		method: "POST",
		path: `/api/v2/tailnet/${TAILNET}/dns/nameservers`,
		body: { dns: ["192.0.2.53", "198.51.100.53"], magicDNS: true }
	});
	routes.push({ method: "POST", path: `/api/v2/tailnet/${TAILNET}/dns/searchpaths`, body: { searchPaths: ["homelab.example.com"] } });
	routes.push({ method: "POST", path: `/api/v2/tailnet/${TAILNET}/dns/preferences`, body: { magicDNS: true } });
	return routes;
}

/**
 * Builds a mock fetch carrying the standard route set plus the token endpoint.
 * @param {Parameters<typeof restRoutes>[0]} [options]
 */
export function mockFetch(options = {}) {
	return createMockFetch([oauthTokenRoute(options.token), ...restRoutes(options)]);
}

export { createMockFetch, fixture };
