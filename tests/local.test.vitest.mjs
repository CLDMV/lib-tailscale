/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/local.test.vitest.mjs
 *	@Date: 2026-11-28T04:03:25-08:00 (1795867405)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:40-08:00 (1795867540)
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
		const prefs = await ts.local.prefs.patch({ AdvertiseRoutes: ["10.0.0.0/23"] });
		expect(prefs).toMatchObject({ AdvertiseRoutes: ["10.0.0.0/23"] });
		const call = fetch.calls[0];
		expect(call.method).toBe("PATCH");
		expect(call.pathname).toBe("/localapi/v0/prefs");
		const body = JSON.parse(call.body);
		// Exactly the masked fields — no full-prefs ride-along, no unset fields.
		expect(body).toEqual({ AdvertiseRoutes: ["10.0.0.0/23"], AdvertiseRoutesSet: true });
		await ts.slothlet.shutdown();
	});

	test("patch validation: unknown fields, bad types and an empty patch are caller errors", async () => {
		const { ts: tsPromise } = localTs([{ method: "PATCH", path: "/localapi/v0/prefs", body: fixture("local/prefs-patched") }]);
		const ts = await tsPromise;
		await expect(ts.local.prefs.patch({ Egg: true })).rejects.toMatchObject({ code: "PREFS_FIELD_NOT_PATCHABLE" });
		await expect(ts.local.prefs.patch({ AdvertiseRoutes: "10.0.0.0/23" })).rejects.toMatchObject({ code: "PREFS_FIELD_INVALID" });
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
