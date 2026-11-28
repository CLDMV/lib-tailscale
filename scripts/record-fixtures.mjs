/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: scripts/record-fixtures.mjs
 *	@Date: 2026-11-28T15:08:56-08:00 (1795907336)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The fixture recorder (PLAN §6.2, "Fixtures") — MAINTAINER ONLY.
 * AGENTS NEVER RUN THIS — not directly, not via a subagent, not in CI. It
 * talks to a live tailnet with real credentials; only the maintainer, on a
 * host that can reach api.tailscale.com and the tailscaled socket, runs it.
 *
 * It reads the endpoints the committed fixtures document, scrubs every name,
 * address, key, id and token out of each answer (tests/helpers/scrub.mjs) and
 * writes the scrubbed JSON to `tmp/recordings/` — a gitignored scratch
 * directory. Nothing recorded is ever committed: the committed fixtures stay
 * hand-written; the recorded output exists so the maintainer can eyeball real
 * response shapes (field presence, envelope variants) against the hand-written
 * ones.
 *
 * READ-ONLY BY CONSTRUCTION: the script carries a hard-coded allowlist of GET
 * calls and refuses anything else. The only non-GET it ever sends is the OAuth
 * token-exchange POST. It never writes to the tailnet, never touches a device,
 * never changes DNS or the policy file.
 *
 * Usage (maintainer):
 *
 *   TAILSCALE_CLIENT_ID=<id> TAILSCALE_CLIENT_SECRET=<secret> \
 *     [TAILSCALE_TAILNET=<tailnet>] node scripts/record-fixtures.mjs
 *
 * The credentials come from the environment ONLY — never argv, where they
 * would show in `ps`. They are held in memory only, never written to the
 * output, and never logged. The LocalAPI reads ride the maintainer's own
 * socket fetch (TAILSCALE_SOCKET_FETCH=module — see below); the recorder never
 * opens sockets itself.
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createScrubber, scrub, survivors } from "../tests/helpers/scrub.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const OUT_DIR = process.env.TAILSCALE_OUT_DIR || join(root, "tmp", "recordings");

/** The API base — the recorder never sends anywhere else. */
const API_BASE = (process.env.TAILSCALE_API_BASE || "https://api.tailscale.com").replace(/\/+$/, "");
/** The tailnet id ("-": the credential's own tailnet). */
const TAILNET = process.env.TAILSCALE_TAILNET || "-";

// The credentials come from the environment ONLY — never argv, where they
// would show in `ps`.
const CLIENT_ID = process.env.TAILSCALE_CLIENT_ID ?? null;
const CLIENT_SECRET = process.env.TAILSCALE_CLIENT_SECRET ?? null;

const scrubber = createScrubber();
const tailnetPath = encodeURIComponent(TAILNET);

/**
 * The hard-coded read allowlist. `local:` entries ride the maintainer's socket
 * fetch; every other entry rides the network fetch with the bearer token.
 * The only non-GET in the whole script is the token-exchange POST below.
 */
const READS = [
	["rest-devices", () => `${API_BASE}/api/v2/tailnet/${tailnetPath}/devices?fields=all`],
	["rest-device", (ctx) => `${API_BASE}/api/v2/device/${ctx.firstDeviceId}`],
	["rest-device-routes", (ctx) => `${API_BASE}/api/v2/device/${ctx.firstDeviceId}/routes`],
	["rest-dns-nameservers", () => `${API_BASE}/api/v2/tailnet/${tailnetPath}/dns/nameservers`],
	["rest-dns-searchpaths", () => `${API_BASE}/api/v2/tailnet/${tailnetPath}/dns/searchpaths`],
	["rest-dns-preferences", () => `${API_BASE}/api/v2/tailnet/${tailnetPath}/dns/preferences`],
	["rest-dns-split-dns", () => `${API_BASE}/api/v2/tailnet/${tailnetPath}/dns/split-dns`],
	["rest-dns-configuration", () => `${API_BASE}/api/v2/tailnet/${tailnetPath}/dns/configuration`],
	["rest-acl", () => `${API_BASE}/api/v2/tailnet/${tailnetPath}/acl`],
	["rest-keys", () => `${API_BASE}/api/v2/tailnet/${tailnetPath}/keys`],
	["local-status", () => `http://local-tailscaled.sock/localapi/v0/status?peers=false`],
	["local-prefs", () => `http://local-tailscaled.sock/localapi/v0/prefs`],
	["local-check-ip-forwarding", () => `http://local-tailscaled.sock/localapi/v0/check-ip-forwarding`]
];

/** The LocalAPI reads and their fetch (the maintainer's socket fetch). */
const LOCAL_READS = new Set(["local-status", "local-prefs", "local-check-ip-forwarding"]);

/** Refuses any URL that is not exactly one of the allowlist's reads. */
function assertAllowedRead(url, ctx) {
	const allowed = new Set(READS.map(([, build]) => build(ctx)));
	if (!allowed.has(url)) {
		throw new Error(`record-fixtures refuses to send ${url} — it is not on the read allowlist`);
	}
}

/** One authenticated read: fetch, parse, scrub, return the answer (or null). */
async function read(name, url, ctx, token, fetchImpl) {
	assertAllowedRead(url, ctx);
	const headers = { "Accept": "application/json", ...(LOCAL_READS.has(name) ? {} : { Authorization: `Bearer ${token}` }) };
	try {
		const res = await fetchImpl(url, { headers, redirect: "manual" });
		if (!res.ok) {
			console.error(`read failed ${res.status} ${name}`);
			return null;
		}
		const text = await res.text();
		if (text.trim() === "") return null;
		return scrub(JSON.parse(text), scrubber);
	} catch (err) {
		console.error(`read failed ${name}: ${err?.message ?? err}`);
		return null;
	}
}

/** Writes one scrubbed answer with the recorder's provenance marker. */
function write(name, answer) {
	if (answer === null) return;
	mkdirSync(OUT_DIR, { recursive: true });
	writeFileSync(
		join(OUT_DIR, `${name}.json`),
		`${JSON.stringify({ _source: "recorded from a live tailnet by the maintainer and scrubbed (scripts/record-fixtures.mjs); never committed", ...answer }, null, "\t")}\n`
	);
	console.log(`wrote ${name}.json`);
}

/** The recorder's main — only runs when invoked directly (never on import). */
async function main() {
	if (!CLIENT_ID || !CLIENT_SECRET) {
		console.error(
			"usage: TAILSCALE_CLIENT_ID=<id> TAILSCALE_CLIENT_SECRET=<secret> node scripts/record-fixtures.mjs\n" +
				"MAINTAINER ONLY — agents never run this."
		);
		process.exit(1);
	}

	// The token exchange — the script's only non-GET. The Basic header carries
	// the credentials; they never appear anywhere else.
	const basic = Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`, "utf8").toString("base64");
	const res = await fetch(`${API_BASE}/api/v2/oauth/token`, {
		method: "POST",
		redirect: "manual",
		headers: { Authorization: `Basic ${basic}`, "Content-Type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({ grant_type: "client_credentials" }).toString()
	});
	if (!res.ok) {
		console.error(`token exchange failed: ${res.status}`);
		process.exit(1);
	}
	const tokenJson = await res.json();
	const token = typeof tokenJson.access_token === "string" ? tokenJson.access_token : null;
	if (!token) {
		console.error("token exchange answered no access_token");
		process.exit(1);
	}

	// The LocalAPI reads ride the maintainer's own socket fetch; without one,
	// those reads are skipped. The recorder never opens sockets itself.
	let socketFetch = null;
	if (process.env.TAILSCALE_SOCKET_FETCH === "1") {
		// The maintainer wires their unix fetch here (a one-line edit in their
		// checkout — the committed script stays socket-free).
		socketFetch = globalThis.__tailscaleSocketFetch ?? null;
		if (!socketFetch) {
			console.error("TAILSCALE_SOCKET_FETCH=1 but no __tailscaleSocketFetch was installed — the LocalAPI reads are skipped");
		}
	}
	const fetchFor = (name) => (LOCAL_READS.has(name) ? socketFetch : fetch);

	const ctx = { firstDeviceId: null };

	// Devices first — the device-scoped reads need a real device id.
	const devices = await read("rest-devices", READS[0][1](ctx), ctx, token, fetchFor("rest-devices"));
	ctx.firstDeviceId = typeof devices?.devices?.[0]?.id === "string" ? devices.devices[0].id : null;

	write("rest-devices", devices);
	for (const [name, build] of READS.slice(1)) {
		if (LOCAL_READS.has(name) && !socketFetch) continue;
		write(name, await read(name, build(ctx), ctx, token, fetchFor(name)));
	}

	// The self-check: re-read everything written and fail the run if any
	// original value the tables replaced (or any token-shaped string) survived.
	const written = {};
	for (const [name] of READS) {
		try {
			written[name] = JSON.parse(readFileSync(join(OUT_DIR, `${name}.json`), "utf8"));
		} catch {
			/* not written — fine */
		}
	}
	const found = survivors(written, scrubber);
	if (found.length > 0) {
		console.error("SELF-CHECK FAILED — original values survived scrubbing:");
		for (const line of found) console.error(`  ${line}`);
		process.exit(1);
	}
	console.log("self-check clean");
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
	await main();
}
