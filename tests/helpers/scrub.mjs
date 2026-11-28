/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/helpers/scrub.mjs
 *	@Date: 2026-11-28T15:09:22-08:00 (1795907362)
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
 * @fileoverview The fixture recorder's scrubber (PLAN §6.2, "Fixtures";
 * scripts/record-fixtures.mjs is the maintainer-only reader). Everything the
 * recorder writes goes through `scrub()`: device names and hostnames become
 * node-NN.example.ts.net, the tailnet id and MagicDNS suffix become
 * example.ts.net, login names, emails and display names become
 * userN@example.com, Tailscale's 100.64/10 addresses become 100.64.0.N, the
 * ULA prefix fd7a:115c:a1e0::/48 becomes 2001:db8::/32, every other IPv4
 * (LAN and public) becomes an RFC 5737 address, node/machine/disco keys become
 * patterned placeholders, device/node/stable/key/user ids become patterned
 * ids, `tskey-*` token values, `access_token` values and auth-key material are
 * DROPPED (never stand-ins), ETags become placeholders, and in the policy file
 * the emails, groups, hosts and tag owners are replaced — the LocalAPI side
 * scrubs CapMap, Self.PublicKey, PrimaryRoutes, CertDomains and
 * MagicDNSSuffix.
 *
 * Replacement is consistent within one run — the same source value always maps
 * to the same stand-in, so the recorded answers keep their internal
 * references. `createScrubber()` carries the run's mapping table;
 * `survivors()` is the self-check: it re-scans scrubbed output for any
 * original value the table knew and reports what survived.
 *
 * The scrubber is a pure function with no I/O; tests/recorder.test.vitest.mjs
 * asserts its behaviour on synthetic input.
 */

/** Keys whose string values carry names/labels worth scrubbing (substring match). */
const NAME_KEYS = /(name|hostname|user|email|displayname|login|comment|note|dnsname|machine|description)/i;

/** Keys whose string values are tokens or secrets (substring match). */
const SECRET_KEYS = /(token|secret|password|passwd|passphrase|authkey|machinekey|nodekey|discokey|publickey|privatekey|etag)/i;

/** Keys whose values are ids worth pattern-scrubbing. */
const ID_KEYS = /(^|[^a-z])(id|nodeid|stableid|keyid|userid|machinekey|nodekey)([^a-z]|$)/i;

/** Documentation stand-ins. */
const TAILNET_DOC = "example.ts.net";
const EMAIL_DOC = (n) => `user${n}@example.com`;
const NODE_DOC = (n) => `node-${String(n).padStart(2, "0")}.example.ts.net`;
const CGNAT_DOC = (n) => `100.64.0.${n}`;

/** The documentation IPv4 blocks (RFC 5737), cycled through. */
const DOC_IP_BLOCKS = [
	[192, 0, 2],
	[198, 51, 100],
	[203, 0, 113]
];

/** The documentation IPv6 prefix (2001:db8::/32 — RFC 3849). Tailscale's ULA
 * prefix (fd7a:115c:a1e0::/48) scrubs into it like any other IPv6. */
const DOC_IPV6_PREFIX = "2001:db8:";

const IPV4_PATTERN = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g;
const IPV6_TOKEN = /[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){1,7}/gi;
/** A candidate IPv6 address: 8 hex groups, or exactly one "::" with <=7 groups around it. */
function isIpv6(token) {
	if (!token.includes(":")) return false;
	const sides = token.split("::");
	if (sides.length > 2) return false;
	const group = (side) => (side === "" ? [] : side.split(":"));
	if (sides.length === 2) {
		const groups = [...group(sides[0]), ...group(sides[1])];
		return groups.length <= 7 && groups.every((part) => /^[0-9a-f]{1,4}$/i.test(part));
	}
	const groups = group(token);
	return groups.length === 8 && groups.every((part) => /^[0-9a-f]{1,4}$/i.test(part));
}

/** A Tailscale key value: nodekey:/mkey:/discokey: prefixed, or a bare 64-hex key. */
const KEY_PATTERN = /\b(?:nodekey|mkey|discokey):[0-9a-f]{64}\b/gi;
const HEX64_PATTERN = /\b[0-9a-f]{64}\b/gi;
/** A minted token: the tskey- family (client secrets, auth keys, access tokens). */
const TSKEY_PATTERN = /tskey-[A-Za-z0-9-]+/g;

/**
 * Builds one scrubbing run's mapping tables. The same source value maps to the
 * same stand-in everywhere in the run, so cross-file references stay consistent.
 * @returns {internal scrub state}
 */
export function createScrubber() {
	const names = new Map();
	const emails = new Map();
	const cgnats = new Map();
	const ips = new Map();
	const ipv6s = new Map();
	const keys = new Map();
	const hexIds = new Map();
	const etags = new Map();
	const numbers = new Map();
	const labels = new Map();
	let nameIndex = 0;
	let emailIndex = 0;
	let cgnatIndex = 1;
	let ipIndex = 0;
	let ipv6Index = 0;
	let hexIndex = 0;
	let etagIndex = 0;
	let numberIndex = 0;
	let labelIndex = 0;

	const docIp = () => {
		const [a, b, c] = DOC_IP_BLOCKS[Math.floor(ipIndex / 254) % DOC_IP_BLOCKS.length];
		const host = (ipIndex++ % 254) + 1;
		return `${a}.${b}.${c}.${host}`;
	};
	const docHexId = () => `1a2b3c4d5e6f7a8b${(hexIndex++).toString(16).padStart(8, "0")}`.slice(0, 64);

	return {
		/** Device name / hostname → node-NN.example.ts.net. */
		name(value) {
			if (!names.has(value)) names.set(value, NODE_DOC(++nameIndex));
			return names.get(value);
		},
		/** Login name / email / display name → userN@example.com. */
		email(value) {
			if (!emails.has(value)) emails.set(value, EMAIL_DOC(++emailIndex));
			return emails.get(value);
		},
		/** Tailnet id / MagicDNS suffix → example.ts.net. */
		tailnet() {
			return TAILNET_DOC;
		},
		/** A 100.64/10 address → 100.64.0.N. */
		cgnat(value) {
			if (!cgnats.has(value)) cgnats.set(value, CGNAT_DOC(cgnatIndex++));
			return cgnats.get(value);
		},
		/** Any other IPv4 (LAN or public) → RFC 5737. */
		ip(value) {
			if (!ips.has(value)) ips.set(value, docIp());
			return ips.get(value);
		},
		/** An IPv6 address (the ULA prefix included) → 2001:db8::/32. */
		ipv6(value) {
			if (!ipv6s.has(value)) ipv6s.set(value, `${DOC_IPV6_PREFIX}${(ipv6Index++).toString(16)}::1`);
			return ipv6s.get(value);
		},
		/** A node/machine/disco key (or bare 64-hex) → a patterned placeholder. */
		key(value) {
			if (!keys.has(value)) keys.set(value, `key:${docHexId()}`);
			return keys.get(value);
		},
		/** A device/node/stable/key/user id → a patterned id. */
		id(value) {
			if (!hexIds.has(value)) hexIds.set(value, `id-${docHexId().slice(0, 12)}`);
			return hexIds.get(value);
		},
		/** An ETag → a placeholder. */
		etag(value) {
			if (!etags.has(value)) etags.set(value, `etag-${++etagIndex}`);
			return etags.get(value);
		},
		/** A numeric id under a code/id/secret key → a patterned number. */
		number(value) {
			if (!numbers.has(value)) numbers.set(value, 100000 + numberIndex++);
			return numbers.get(value);
		},
		/** A label used as an object key (tag owners, groups, hosts, CapMap) → a patterned label. */
		label(value) {
			if (!labels.has(value)) {
				const prefix = /^(tag|group):/i.exec(value)?.[1]?.toLowerCase();
				labels.set(value, prefix ? `${prefix}:doc-${labelIndex++}` : `label-${labelIndex++}`);
			}
			return labels.get(value);
		},
		/** The mapping tables — the self-check's "what did we replace" list. */
		replacements() {
			return {
				names: [...names.keys()],
				emails: [...emails.keys()],
				cgnats: [...cgnats.keys()],
				ips: [...ips.keys()],
				ipv6s: [...ipv6s.keys()],
				keys: [...keys.keys()],
				ids: [...hexIds.keys()],
				labels: [...labels.keys()],
				etags: [...etags.keys()],
				numbers: [...numbers.keys()]
			};
		}
	};
}

/** True when a domain is an RFC 2606 reserved name (the only domains that survive). */
const RFC2606 = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*(?:example\.(?:com|net|org)|test|example|invalid|localhost)$/i;

/**
 * Scrubs one JSON value (recursively). Token/secret values are DROPPED (the
 * key is removed from its object) — a stand-in would still be a credential
 * shaped string. Everything else: names, emails, the tailnet suffix, the
 * CGNAT range, IPv6, other IPv4s, Tailscale keys, ids and ETags get
 * documentation-range stand-ins; RFC 2606 domains survive.
 *
 * @param {any} value
 * @param {ReturnType<typeof createScrubber>} [scrubber] a shared run (same source value → same stand-in)
 * @param {string} [key] the key the value sits under
 * @returns {any} the scrubbed value
 */
export function scrub(value, scrubber = createScrubber(), key = "") {
	if (typeof value === "string") {
		// Token material is dropped outright — never a stand-in.
		if (/tskey-/.test(value)) return "";
		if (/^(nodekey|mkey|discokey):/.test(value)) return scrubber.key(value);
		// The tailnet id / MagicDNS suffix (one label under ts.net)…
		if (/^[a-z0-9-]+\.ts\.net$/i.test(value)) return scrubber.tailnet();
		// …and any longer *.ts.net device name → node-NN.example.ts.net.
		if (/(^|\.)ts\.net$/i.test(value)) return scrubber.name(value);
		if (SECRET_KEYS.test(key)) return scrubber.key(value);
		if (NAME_KEYS.test(key) && value.trim() !== "") {
			return /@/.test(value) ? scrubber.email(value) : scrubber.name(value);
		}
		if (ID_KEYS.test(key) && value.trim() !== "") return scrubber.id(value);
		let out = value;
		out = out.replace(KEY_PATTERN, (k) => scrubber.key(k));
		out = out.replace(HEX64_PATTERN, (hex) => scrubber.key(hex));
		out = out.replace(TSKEY_PATTERN, () => "");
		out = out.replace(IPV6_TOKEN, (token) => (isIpv6(token) ? scrubber.ipv6(token) : token));
		out = out.replace(IPV4_PATTERN, (ip) => (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip) ? scrubber.cgnat(ip) : scrubber.ip(ip)));
		out = out.replace(/[a-z0-9-]+\.ts\.net/gi, () => scrubber.tailnet());
		out = out.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, (email) => scrubber.email(email));
		// tag:/group: identifiers are data wherever they appear (ACL rows,
		// tag owners, CapMap keys).
		out = out.replace(/\b(tag|group):[a-z0-9._-]+/gi, (label) => scrubber.label(label));
		out = out.replace(/\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b/gi, (domain) => (RFC2606.test(domain) ? domain : "example.com"));
		return out;
	}
	if (typeof value === "number" && Number.isFinite(value) && ID_KEYS.test(key) && key.toLowerCase().includes("id")) {
		return scrubber.number(value);
	}
	if (Array.isArray(value)) {
		// Policy-file ACL rows and the like: scrub in place.
		return value.map((entry) => scrub(entry, scrubber, key));
	}
	if (value !== null && typeof value === "object") {
		// Under the policy file's tagOwners/hosts/groups and the LocalAPI's
		// CapMap, the KEYS are data (tags, groups, hostnames, capabilities) —
		// scrub them as labels; everywhere else the keys are schema and stay.
		const keysAreLabels = /tagowners|hosts|groups|capmap/i.test(key);
		const out = {};
		for (const [childKey, childValue] of Object.entries(value)) {
			// access_token and its family: drop the whole entry.
			if (/^(access_token|refresh_token|authkey|auth_key|key|token)$/i.test(childKey) && typeof childValue === "string") continue;
			const outKey = keysAreLabels && typeof childKey === "string" ? scrubber.label(childKey) : childKey;
			out[outKey] = keysAreLabels ? scrubLabelValue(childValue, scrubber) : scrub(childValue, scrubber, childKey);
		}
		return out;
	}
	return value;
}

/**
 * Scrubs the VALUES under a label-keyed container (hosts' addresses, CapMap's
 * capability lists, a tag owner's email list): strings and string arrays
 * become labels, everything else scrubs normally.
 * @param {any} value
 * @param {ReturnType<typeof createScrubber>} scrubber
 * @returns {any}
 */
function scrubLabelValue(value, scrubber) {
	if (typeof value === "string") return scrubber.label(value);
	if (Array.isArray(value)) return value.map((entry) => scrubLabelValue(entry, scrubber));
	return scrub(value, scrubber, "");
}

/**
 * The self-check: re-scans scrubbed output for any original value the run's
 * tables replaced (and for any token-shaped string) and reports survivors. The
 * recorder fails the run when this comes back non-empty.
 * @param {any} scrubbed the scrubbed value
 * @param {ReturnType<typeof createScrubber>} scrubber the run's scrubber
 * @returns {string[]} human-readable survivor descriptions (empty = clean)
 */
export function survivors(scrubbed, scrubber) {
	const originals = Object.values(scrubber.replacements()).flat();
	const rendered = JSON.stringify(scrubbed) ?? "";
	const found = [];
	for (const original of originals) {
		if (original !== "" && rendered.includes(original)) found.push(`original value survived: ${original}`);
	}
	const tokenish = rendered.match(/tskey-[A-Za-z0-9-]+/g) ?? [];
	for (const token of tokenish) found.push(`token-shaped value survived: ${token}`);
	const raw64 = rendered.match(/"[0-9a-f]{64}"/g) ?? [];
	for (const hex of raw64) found.push(`bare 64-hex key survived: ${hex}`);
	return found;
}
