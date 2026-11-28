/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/recorder.test.vitest.mjs
 *	@Date: 2026-11-28T15:09:07-08:00 (1795907347)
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
import { createScrubber, scrub, survivors } from "./helpers/scrub.mjs";

/**
 * @fileoverview The fixture recorder's scrubber (scripts/record-fixtures.mjs)
 * on synthetic input. The recorder itself is the maintainer's tool and is
 * NEVER run by the suite — only its scrubber is tested here.
 */

const SYNTHETIC = {
	tailnet: "digger-homelab.ts.net",
	magicDNSSuffix: "digger-homelab.ts.net",
	devices: [
		{
			id: "7000000000000042",
			nodeId: "nK8f2mcq",
			stableId: "aa11bb22-cc33-dd44-ee55-ff66aa77bb88",
			user: "ops@digger-homelab.net",
			name: "gw-01.digger-homelab.ts.net",
			hostname: "gw-01",
			addresses: ["100.64.12.34", "fd7a:115c:a1e0:ab11:2233:4455:6677:8899"],
			primaryAddresses: ["10.0.14.22"],
			tags: ["tag:gateway"],
			machineKey: "mkey:aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999",
			nodeKey: "nodekey:9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa",
			keyExpiryDisabled: true,
			authorized: true,
			isExternal: false
		},
		{
			id: "7000000000000043",
			user: "friend@example.com",
			name: "laptop-shared.digger-homelab.ts.net",
			hostname: "laptop-shared",
			addresses: ["100.64.12.35"],
			isExternal: true
		}
	],
	acl: {
		acls: [{ action: "accept", src: ["tag:gateway"], dst: ["ops@digger-homelab.net:443"] }],
		tagOwners: { "tag:gateway": ["ops@digger-homelab.net"] },
		hosts: { "gateway-1": "10.0.14.1", "nas-1": "192.168.1.20" },
		groups: { "group:admins": ["ops@digger-homelab.net"] }
	},
	token: {
		access_token: "tskey-access-real-secret-value-1234567890",
		token_type: "Bearer",
		expires_in: 3600
	},
	authKey: { key: "tskey-auth-realkeyvalue1234567890abcdef", id: "k0999" },
	etag: "etag-abc123",
	local: {
		Status: "Running",
		MagicDNSSuffix: "digger-homelab.ts.net",
		CertDomains: ["digger-homelab.ts.net"],
		Self: {
			HostName: "gw-01",
			PublicKey: "mkey:aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999",
			PrimaryRoutes: ["10.0.14.0/24"]
		},
		CapMap: { "tag:gateway": ["capability-value"] },
		Peers: null
	},
	kept: { enabled: true, count: 3, version: "1.90.4", ratio: 1.5, nothing: null, magicDNS: true }
};

describe("the recorder's scrubber (M4)", () => {
	test("names, emails, tailnet, addresses, keys, ids, ETags and tokens are all replaced", () => {
		const out = scrub(SYNTHETIC);
		const rendered = JSON.stringify(out);
		for (const secret of [
			"digger-homelab.ts.net",
			"gw-01.digger-homelab.ts.net",
			"laptop-shared.digger-homelab.ts.net",
			"gw-01",
			"laptop-shared",
			"ops@digger-homelab.net",
			"100.64.12.3",
			"fd7a:115c:a1e0",
			"10.0.14.",
			"192.168.1.20",
			"mkey:aaaabbbb",
			"nodekey:99998888",
			"7000000000000042",
			"nK8f2mcq",
			"aa11bb22-cc33",
			"k0999",
			"etag-abc123",
			"tskey-access-real-secret-value",
			"tskey-auth-realkeyvalue",
			"group:admins",
			"tag:gateway",
			"capability-value",
			"10.0.14.0/24"
		]) {
			expect(rendered.includes(secret), secret).toBe(false);
		}
	});

	test("token material is dropped outright — never a stand-in", () => {
		const out = scrub({ access_token: "tskey-access-real-secret-value-1234567890", key: "tskey-auth-realkeyvalue1234567890abcdef" });
		expect(out).toEqual({});
	});

	test("the stand-ins stay in their documentation ranges and stay consistent within a run", () => {
		const scrubber = createScrubber();
		const out = scrub(
			{
				a: "gw-01.digger-homelab.ts.net",
				b: "gw-01.digger-homelab.ts.net",
				c: "nas-01.digger-homelab.ts.net",
				ips: ["100.64.12.34", "100.64.12.34", "10.0.14.22", "192.168.1.20"],
				ula: "fd7a:115c:a1e0:ab11:2233:4455:6677:8899"
			},
			scrubber
		);
		// Same source value → same stand-in.
		expect(out.a).toBe(out.b);
		expect(out.a).not.toBe(out.c);
		// Names map into the documented example.ts.net namespace.
		for (const name of [out.a, out.b, out.c]) {
			expect(name).toMatch(/^node-\d+\.example\.ts\.net$/);
		}
		// CGNAT addresses map into 100.64.0.N; other IPv4s into RFC 5737.
		const [cgnatA, cgnatB, lanA, lanB] = out.ips;
		expect(cgnatA).toBe(cgnatB);
		expect(cgnatA).toMatch(/^100\.64\.0\.\d+$/);
		for (const ip of [lanA, lanB]) {
			expect(ip).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$/);
		}
		expect(out.ula.startsWith("2001:db8:")).toBe(true);
	});

	test("RFC 2606 domains and structural values survive", () => {
		const out = scrub({
			domain: "example.com",
			enabled: true,
			count: 3,
			version: "1.90.4",
			ratio: 1.5,
			nothing: null,
			magicDNS: true
		});
		expect(out).toEqual({ domain: "example.com", enabled: true, count: 3, version: "1.90.4", ratio: 1.5, nothing: null, magicDNS: true });
	});

	test("the self-check reports survivors when an original value is still present", () => {
		const scrubber = createScrubber();
		const out = scrub({ hostname: "gw-01", addresses: ["100.64.12.34"] }, scrubber);
		// Clean output passes.
		expect(survivors(out, scrubber)).toEqual([]);
		// A deliberately unscrubbed value is caught.
		const dirty = { hostname: "gw-01", addresses: ["100.64.12.34"] };
		expect(survivors(dirty, scrubber).length).toBeGreaterThan(0);
		// So is a token-shaped string.
		expect(survivors({ access_token: "tskey-access-real-secret-value-1234567890" }, scrubber).length).toBeGreaterThan(0);
	});
});
