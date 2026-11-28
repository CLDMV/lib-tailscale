/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/local.test.vitest.mjs
 *	@Date: 2026-11-28T04:03:25-08:00 (1795867405)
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
import { createMockUnixFetch } from "./helpers/mock-unix-fetch.mjs";
import { fixture } from "./helpers/mock-fetch.mjs";
import { TAILNET, CLIENT_ID, CLIENT_SECRET } from "./helpers/routes.mjs";

const LOCAL = { fetch: createMockUnixFetch([]), socket: "/var/run/tailscale/tailscaled.socket" };

function localTs(routes) {
	const fetch = createMockUnixFetch(routes);
	return {
		fetch,
		ts: createTailscale({
			fetch: async () => {
				throw new Error("the REST fetch must not be used for LocalAPI calls");
			},
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET },
			localApi: { fetch, socket: LOCAL.socket }
		})
	};
}

describe("local.status", () => {
	test("answers the ipnstate.Status document, peers omitted by default", async () => {
		const { fetch, ts: tsPromise } = localTs([{ path: "/localapi/v0/status", body: fixture("local/status") }]);
		const ts = await tsPromise;
		const status = await ts.local.status();
		expect(status).toMatchObject({
			Version: "1.90.4-tbb051d813",
			BackendState: "Running",
			TailscaleIPs: ["100.64.0.1"],
			MagicDNSSuffix: "example.ts.net",
			Self: { HostName: "gw-01" }
		});
		const call = fetch.calls[0];
		expect(call.host).toBe("local-tailscaled.sock");
		expect(call.pathname).toBe("/localapi/v0/status");
		expect(call.search).toBe("?peers=false");
		await ts.slothlet.shutdown();
	});

	test("{ peers: true } asks for the peer map", async () => {
		const { fetch, ts: tsPromise } = localTs([{ path: "/localapi/v0/status", body: fixture("local/status") }]);
		const ts = await tsPromise;
		await ts.local.status({ peers: true });
		expect(fetch.calls[0].search).toBe("");
		await ts.slothlet.shutdown();
	});
});

describe("local.prefs", () => {
	test("get answers the ipn.Prefs with the internal profile blob dropped", async () => {
		const { fetch, ts: tsPromise } = localTs([
			{ path: "/localapi/v0/prefs", body: { ...fixture("local/prefs"), Config: { ProfileID: "internal" } } }
		]);
		const ts = await tsPromise;
		const prefs = await ts.local.prefs.get();
		expect(prefs).toMatchObject({ WantRunning: true, Hostname: "gw-01", OperatorUser: "digby" });
		expect(prefs.Config).toBeUndefined();
		expect(fetch.calls[0].pathname).toBe("/localapi/v0/prefs");
		await ts.slothlet.shutdown();
	});

	test("patch sends a MaskedPrefs — the patched fields plus their Set flags", async () => {
		const { fetch, ts: tsPromise } = localTs([{ method: "PATCH", path: "/localapi/v0/prefs", body: fixture("local/prefs-patched") }]);
		const ts = await tsPromise;
		const prefs = await ts.local.prefs.patch({ AdvertiseRoutes: ["192.0.2.0/24"] });
		expect(prefs).toMatchObject({ AdvertiseRoutes: ["192.0.2.0/24"] });
		const call = fetch.calls[0];
		expect(call.method).toBe("PATCH");
		expect(call.pathname).toBe("/localapi/v0/prefs");
		const body = JSON.parse(call.body);
		// Exactly the masked fields — no full-prefs ride-along, no unset fields.
		expect(body).toEqual({ AdvertiseRoutes: ["192.0.2.0/24"], AdvertiseRoutesSet: true });
		await ts.slothlet.shutdown();
	});

	test("patch validation: unknown fields, bad types and an empty patch are caller errors", async () => {
		const { ts: tsPromise } = localTs([{ method: "PATCH", path: "/localapi/v0/prefs", body: fixture("local/prefs-patched") }]);
		const ts = await tsPromise;
		await expect(ts.local.prefs.patch({ Egg: true })).rejects.toMatchObject({ code: "PREFS_FIELD_NOT_PATCHABLE" });
		await expect(ts.local.prefs.patch({ AdvertiseRoutes: "192.0.2.0/24" })).rejects.toMatchObject({ code: "PREFS_FIELD_INVALID" });
		await expect(ts.local.prefs.patch({ NoStatefulFiltering: true })).rejects.toMatchObject({ code: "PREFS_FIELD_INVALID" });
		await expect(ts.local.prefs.patch({})).rejects.toMatchObject({ code: "PREFS_PATCH_EMPTY" });
		await expect(ts.local.prefs.patch(null)).rejects.toMatchObject({ code: "PREFS_PATCH_INVALID" });
		await ts.slothlet.shutdown();
	});

	test("the internal field can never be patched (tailscaled refuses it)", async () => {
		const { ts: tsPromise } = localTs([{ method: "PATCH", path: "/localapi/v0/prefs", body: fixture("local/prefs-patched") }]);
		const ts = await tsPromise;
		await expect(ts.local.prefs.patch({ InternalExitNodePrior: "n123" })).rejects.toMatchObject({ code: "PREFS_FIELD_NOT_PATCHABLE" });
		await ts.slothlet.shutdown();
	});
});

describe("local.whois", () => {
	test("attributes a connection: the documented query and the WhoIsResponse", async () => {
		const { fetch, ts: tsPromise } = localTs([{ path: "/localapi/v0/whois", body: fixture("local/whois") }]);
		const ts = await tsPromise;
		const whois = await ts.local.whois("100.64.0.3:52344");
		expect(whois).toMatchObject({ UserProfile: { LoginName: "friend@example.com" } });
		const call = fetch.calls[0];
		expect(call.pathname).toBe("/localapi/v0/whois");
		expect(call.search).toBe("?addr=100.64.0.3%3A52344");
		await ts.slothlet.shutdown();
	});

	test("a bad addr is rejected before the wire", async () => {
		const { ts: tsPromise } = localTs([{ path: "/localapi/v0/whois", body: fixture("local/whois") }]);
		const ts = await tsPromise;
		await expect(ts.local.whois("")).rejects.toMatchObject({ code: "WHOIS_ADDR_INVALID" });
		await ts.slothlet.shutdown();
	});
});

describe("local.prefs.check (S5, the dry-run validator)", () => {
	test("check sends the patch's fields without their Set flags and answers the validation", async () => {
		const { fetch, ts: tsPromise } = localTs([{ method: "POST", path: "/localapi/v0/check-prefs", body: { error: "" } }]);
		const ts = await tsPromise;
		const check = await ts.local.prefs.check({ AdvertiseRoutes: ["192.0.2.0/24"] });
		expect(check).toEqual({ valid: true, error: null });
		const call = fetch.calls[0];
		expect(call.method).toBe("POST");
		expect(call.pathname).toBe("/localapi/v0/check-prefs");
		// serveCheckPrefs decodes a plain ipn.Prefs — no Set flags ride.
		expect(JSON.parse(call.body)).toEqual({ AdvertiseRoutes: ["192.0.2.0/24"] });
		await ts.slothlet.shutdown();
	});

	test("a failed check is an answer, not an exception", async () => {
		const { ts: tsPromise } = localTs([
			{ method: "POST", path: "/localapi/v0/check-prefs", body: { error: "AdvertiseRoutes: invalid prefix" } }
		]);
		const ts = await tsPromise;
		const check = await ts.local.prefs.check({ AdvertiseRoutes: ["not-a-prefix"] });
		expect(check).toEqual({ valid: false, error: "AdvertiseRoutes: invalid prefix" });
		await ts.slothlet.shutdown();
	});
});

describe("local.ip.forwarding (S5)", () => {
	test("an empty warning means forwarding is in order", async () => {
		const { ts: tsPromise } = localTs([{ path: "/localapi/v0/check-ip-forwarding", body: { Warning: "" } }]);
		const ts = await tsPromise;
		const forwarding = await ts.local.ip.forwarding();
		expect(forwarding).toEqual({ ok: true, warning: null });
		await ts.slothlet.shutdown();
	});

	test("a warning surfaces as the answer", async () => {
		const { ts: tsPromise } = localTs([
			{ path: "/localapi/v0/check-ip-forwarding", body: { Warning: "IP forwarding is not enabled on eth0" } }
		]);
		const ts = await tsPromise;
		const forwarding = await ts.local.ip.forwarding();
		expect(forwarding).toEqual({ ok: false, warning: "IP forwarding is not enabled on eth0" });
		await ts.slothlet.shutdown();
	});
});

describe("local.dns.query (S5)", () => {
	test("queries tailscaled's resolver with the documented query shape", async () => {
		const { fetch, ts: tsPromise } = localTs([
			{ path: "/localapi/v0/dns-query", body: { Bytes: "gf2AAQ==", Resolvers: [{ Addr: "192.0.2.53" }] } }
		]);
		const ts = await tsPromise;
		const answer = await ts.local.dns.query("gw-01.example.ts.net", "A");
		expect(answer).toEqual({ bytes: "gf2AAQ==", resolvers: [{ Addr: "192.0.2.53" }] });
		const call = fetch.calls[0];
		expect(call.pathname).toBe("/localapi/v0/dns-query");
		expect(call.search).toBe("?name=gw-01.example.ts.net&type=A");
		await ts.slothlet.shutdown();
	});

	test("a bad name is rejected before the wire", async () => {
		const { ts: tsPromise } = localTs([{ path: "/localapi/v0/dns-query", body: { Bytes: "", Resolvers: [] } }]);
		const ts = await tsPromise;
		await expect(ts.local.dns.query("")).rejects.toMatchObject({ code: "DNS_QUERY_NAME_INVALID" });
		await ts.slothlet.shutdown();
	});
});

describe("local.prefs.patch dry run (M5)", () => {
	test("a dry run validates through check-prefs and answers what would be sent — the PATCH does not go out", async () => {
		const { fetch, ts: tsPromise } = localTs([
			{ method: "POST", path: "/localapi/v0/check-prefs", body: { error: "" } },
			{ method: "PATCH", path: "/localapi/v0/prefs", body: fixture("local/prefs-patched") }
		]);
		const ts = await tsPromise;
		const answer = await ts.local.prefs.patch({ AdvertiseRoutes: ["192.0.2.0/24"] }, { dryRun: true });
		expect(answer).toMatchObject({ dryRun: true, method: "PATCH", path: "/localapi/v0/prefs" });
		expect(answer.body).toEqual({ AdvertiseRoutes: ["192.0.2.0/24"], AdvertiseRoutesSet: true });
		// Only the validator POST went out; no PATCH.
		expect(fetch.calls.map((call) => call.method)).toEqual(["POST"]);
		await ts.slothlet.shutdown();
	});

	test("a dry run whose patch does not validate is a typed LocalError with no PATCH sent", async () => {
		const { fetch, ts: tsPromise } = localTs([{ method: "POST", path: "/localapi/v0/check-prefs", body: { error: "bad prefs" } }]);
		const ts = await tsPromise;
		let thrown = null;
		try {
			await ts.local.prefs.patch({ WantRunning: true }, { dryRun: true });
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({ code: "LOCALAPI_ERROR" });
		expect(thrown.message).toContain("bad prefs");
		expect(fetch.calls.map((call) => call.method)).toEqual(["POST"]);
		await ts.slothlet.shutdown();
	});
});

describe("LocalAPI gating", () => {
	test("LocalAPI leaves without localApi configured are typed errors", async () => {
		const ts = await createTailscale({
			fetch: async () => {
				throw new Error("not used");
			},
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET }
		});
		await expect(ts.local.status()).rejects.toMatchObject({ code: "LOCALAPI_NOT_CONFIGURED" });
		await expect(ts.local.prefs.get()).rejects.toMatchObject({ code: "LOCALAPI_NOT_CONFIGURED" });
		await expect(ts.local.prefs.patch({ WantRunning: true })).rejects.toMatchObject({ code: "LOCALAPI_NOT_CONFIGURED" });
		await expect(ts.local.prefs.check({ WantRunning: true })).rejects.toMatchObject({ code: "LOCALAPI_NOT_CONFIGURED" });
		await expect(ts.local.ip.forwarding()).rejects.toMatchObject({ code: "LOCALAPI_NOT_CONFIGURED" });
		await expect(ts.local.dns.query("gw-01.example.ts.net")).rejects.toMatchObject({ code: "LOCALAPI_NOT_CONFIGURED" });
		await expect(ts.local.whois("100.64.0.3")).rejects.toMatchObject({ code: "LOCALAPI_NOT_CONFIGURED" });
		await ts.slothlet.shutdown();
	});

	test("a tailscaled error answer (plain text, 4xx) is a typed LocalError", async () => {
		const { ts: tsPromise } = localTs([{ path: "/localapi/v0/prefs", status: 403, rawBody: "prefs access denied" }]);
		const ts = await tsPromise;
		let thrown = null;
		try {
			await ts.local.prefs.get();
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({ code: "LOCALAPI_ERROR" });
		expect(thrown.message).toContain("prefs access denied");
		await ts.slothlet.shutdown();
	});

	test("the capability report reflects the LocalAPI config", async () => {
		const { ts: tsPromise } = localTs([{ path: "/localapi/v0/status", body: fixture("local/status") }]);
		const ts = await tsPromise;
		const caps = await ts.capabilities();
		expect(caps.localApi).toEqual({ configured: true, socket: "/var/run/tailscale/tailscaled.socket" });
		await ts.slothlet.shutdown();
	});

	test("REST and LocalAPI ride different transports (the REST fetch is never used locally)", async () => {
		const restCalls = [];
		const localFetch = createMockUnixFetch([{ path: "/localapi/v0/status", body: fixture("local/status") }]);
		const ts = await createTailscale({
			fetch: async (url, init) => {
				restCalls.push({ url, init });
				throw new Error("the REST transport must not serve a LocalAPI call");
			},
			tailnet: TAILNET,
			oauth: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET },
			localApi: { fetch: localFetch, socket: LOCAL.socket }
		});
		const status = await ts.local.status();
		expect(status.BackendState).toBe("Running");
		expect(restCalls).toHaveLength(0);
		await ts.slothlet.shutdown();
	});
});
