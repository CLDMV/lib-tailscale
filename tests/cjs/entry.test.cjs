/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/cjs/entry.test.cjs
 *	@Date: 2026-11-28T04:40:00-07:00 (1795866000)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The `test:cjs` entry — composes the BUILT package. Run after
 * `npm run build` (npm test does not build), it requires dist/index.cjs, calls
 * the factory, and exercises leaves through the composed api, so a missing or
 * misplaced file under dist/api/ fails here. Also asserts the expected
 * dist/api/** and dist/lib/** files exist.
 *
 * Usage: npm run build && npm run test:cjs
 */

const assert = require("node:assert");
const { existsSync, statSync } = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..", "..");
const dist = path.join(root, "dist");

// dist/ keeps the src/ tree one file per module: the api/ folder slothlet
// scans at runtime, the lib/ internals it imports relatively, both entries.
const required = [
	"index.mjs",
	"index.cjs",
	"api/capabilities.mjs",
	"api/devices/list.mjs",
	"api/devices/get.mjs",
	"api/devices/authorize.mjs",
	"api/devices/rename.mjs",
	"api/devices/tags/set.mjs",
	"api/devices/key/set.mjs",
	"api/devices/routes/get.mjs",
	"api/devices/routes/approve.mjs",
	"api/dns/get.mjs",
	"api/dns/nameservers/set.mjs",
	"api/dns/search/paths/set.mjs",
	"api/dns/preferences/set.mjs",
	"api/dns/split/routes/set.mjs",
	"api/dns/split/routes/replace.mjs",
	"api/policy/get.mjs",
	"api/policy/set.mjs",
	"api/policy/validate.mjs",
	"api/keys/list.mjs",
	"api/keys/create.mjs",
	"api/keys/delete.mjs",
	"api/local/status.mjs",
	"api/local/whois.mjs",
	"api/local/prefs/get.mjs",
	"api/local/prefs/patch.mjs",
	"api/local/prefs/check.mjs",
	"api/local/ip/forwarding.mjs",
	"api/local/dns/query.mjs",
	"lib/config.mjs",
	"lib/errors.mjs",
	"lib/auth-client.mjs",
	"lib/scopes.mjs",
	"lib/scope-match.mjs",
	"lib/localapi-paths.mjs",
	"lib/prefs.mjs",
	"lib/registry.mjs",
	"lib/timeout.mjs",
	"lib/policy-validate.mjs",
	"lib/transport/rest.mjs",
	"lib/transport/local.mjs"
];
for (const file of required) {
	const p = path.join(dist, file);
	assert.ok(existsSync(p) && statSync(p).isFile(), `dist/${file} is missing — the build must mirror src/ one file per module`);
}
assert.ok(
	existsSync(path.join(dist, "api/devices")) && statSync(path.join(dist, "api/devices")).isDirectory(),
	"dist/api/ must keep the directory namespaces"
);

// The shim returns the factory itself: the ESM namespace carries exactly one
// distinct value (createTailscale, default and named).
const createTailscale = require(path.join(dist, "index.cjs"));
assert.strictEqual(typeof createTailscale, "function", "require(dist) must yield the createTailscale factory");

const TAILNET = "example.ts.net";
let called = 0;
/** A tiny fetch stub: the token exchange plus one documented read. */
const fetch = async (url, _) => {
	called += 1;
	const parsed = new URL(String(url));
	const json = (body) => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
	if (parsed.pathname === "/api/v2/oauth/token")
		return json({
			access_token: "tskey-01-DOC0123456789abcdefghijklmnopqrstuvwxyz",
			token_type: "Bearer",
			expires_in: 3600,
			scope: "dns:read"
		});
	if (parsed.pathname === `/api/v2/tailnet/${TAILNET}/dns/preferences`) return json({ magicDNS: true });
	if (parsed.pathname === `/api/v2/tailnet/${TAILNET}/dns/nameservers`) return json({ dns: [] });
	if (parsed.pathname === `/api/v2/tailnet/${TAILNET}/dns/searchpaths`) return json({ searchPaths: [] });
	if (parsed.pathname === `/api/v2/tailnet/${TAILNET}/dns/split-dns`) return json({});
	return new Response(JSON.stringify({ message: `no route for ${parsed.pathname}` }), {
		status: 404,
		headers: { "Content-Type": "application/json" }
	});
};

(async () => {
	const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: { clientId: "k0doc", clientSecret: "doc-secret" } });
	assert.strictEqual(typeof ts.devices.list, "function", "the composed api carries the leaves");
	assert.strictEqual(typeof ts.local.prefs.patch, "function", "the composed api carries the LocalAPI leaves");
	const caps = await ts.capabilities();
	assert.strictEqual(caps.writes, "primary");
	const dns = await ts.dns.get();
	assert.deepStrictEqual(dns, { nameservers: [], searchPaths: [], magicDns: true, override: null, splitRoutes: {} });
	assert.ok(called >= 3, `expected the exchange and the reads to go through the injected fetch, got ${called} calls`);
	await ts.slothlet.shutdown();
	console.log("test:cjs: dist/ composes and serves the api");
})().catch((err) => {
	console.error(err);
	process.exit(1);
});
