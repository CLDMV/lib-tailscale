/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/lifecycle.test.vitest.mjs
 *	@Date: 2026-11-29T06:30:00-08:00 (1795960200)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Shinrai <CLDMV> (git+npm@cldmv.net)
 *	@Last modified time: 2026-11-29T06:30:00-08:00 (1795960200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { createTailscale } from "@cldmv/lib-tailscale";
import { lifecycleHandlers, registeredIds, transportsFor } from "#registry";
import { mockFetch, oauthTokenRoute, TAILNET, CLIENT_ID, CLIENT_SECRET, tokenIssuedCount } from "./helpers/routes.mjs";

/**
 * @fileoverview The M-2 lifecycle tests: the registry entry's whole life is
 * wired through slothlet's CONFIG-LEVEL `lifecycle` subscribers — `init`
 * registers the transports under the instance's id, `shutdown` releases them
 * — never a runtime `api.slothlet.lifecycle.on(...)`, which a reload drops
 * with the old instance's emitter.
 *
 * Two behaviour sets are pinned here, and the commit body names them:
 *
 *   - **REAL — slothlet 3.22.1 as installed.** reload() (which rotates the
 *     instanceID to `<id>_reload_<ts>` and emits no init), reload({
 *     keepInstanceID: true }) + shutdown, restart(), and reload() after
 *     shutdown (3.22.1 emits no init on that revive, so the entry stays
 *     released and the leaves fail closed).
 *   - **SIMULATED — the slothlet 4.0 sequence (#1072/#1077: shutdown →
 *     reload() → the instance loads again).** 4.0 is not released; the
 *     sequence is driven by calling the config-level init/shutdown handlers
 *     through that event order directly (no unreleased installs, no
 *     node_modules patches). The slothlet 4.0 bump is the swap point: these
 *     handler-driven assertions then move onto the real api.
 */

const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["dns:read"] };

describe("REAL — slothlet 3.22.1 as installed", () => {
	test("reload() keeps the library working — the rotated instanceID reaches the one entry", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const coldId = ts.slothlet.instanceID;
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		await ts.slothlet.reload();
		// 3.22.1 rotates the id on a plain reload and emits no init — the same
		// instance re-reading its modules.
		expect(ts.slothlet.instanceID).toMatch(new RegExp(`^${coldId}_reload_\\d+$`));
		// The one entry is still reachable — under the rotated id, not
		// duplicated, not left stale under a second key.
		expect(transportsFor(ts.slothlet.instanceID)).not.toBe(null);
		expect(registeredIds()).toEqual([coldId]);
		// The library works after the load: the same closures answer the leaf.
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		// The token cache rode inside the same closures — no second exchange.
		expect(tokenIssuedCount(fetch)).toBe(1);
		await ts.slothlet.shutdown();
		expect(transportsFor(coldId)).toBe(null);
	});

	test("reload({ keepInstanceID: true }) keeps the id and the entry; shutdown then releases it", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const id = ts.slothlet.instanceID;
		await ts.slothlet.reload({ keepInstanceID: true });
		expect(ts.slothlet.instanceID).toBe(id);
		expect(transportsFor(id)).not.toBe(null);
		expect(registeredIds()).toEqual([id]);
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		await ts.slothlet.shutdown();
		expect(transportsFor(id)).toBe(null);
		expect(registeredIds()).toEqual([]);
	});

	test("restart() moves the entry to the new instance — the old id stays unknown", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const oldId = ts.slothlet.instanceID;
		await ts.slothlet.restart();
		const newId = ts.slothlet.instanceID;
		expect(newId).not.toBe(oldId);
		expect(transportsFor(oldId)).toBe(null);
		expect(transportsFor(newId)).not.toBe(null);
		expect(registeredIds()).toEqual([newId]);
		// The library works on the restarted instance.
		expect((await ts.dns.get()).nameservers).toHaveLength(2);
		await ts.slothlet.shutdown();
		expect(registeredIds()).toEqual([]);
	});

	test("reload() after shutdown stays released — 3.22.1 emits no init on that revive, so the credentials stay unreachable", async () => {
		const fetch = mockFetch([oauthTokenRoute()]);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await ts.slothlet.shutdown();
		expect(transportsFor(ts.slothlet.instanceID)).toBe(null);
		// 3.22.1 allows reload() after shutdown (the api reference stays
		// usable) but emits no init — the entry stays released and the leaves
		// fail closed. The 4.0 sequence that revives with an init is pinned
		// in the simulated block below.
		await ts.slothlet.reload();
		expect(transportsFor(ts.slothlet.instanceID)).toBe(null);
		expect(registeredIds()).toEqual([]);
		await expect(ts.dns.get()).rejects.toMatchObject({ code: "TRANSPORT_UNAVAILABLE" });
		// Nothing rode the wire after the shutdown — no credentialed call.
		expect(fetch.calls).toHaveLength(0);
	});
});

describe("SIMULATED — the slothlet 4.0 sequence (#1072/#1077: shutdown → reload() → the instance loads again)", () => {
	/** A stand-in entry pair; the handlers under test never invoke it. */
	const standIn = { call: async () => ({}), page: null };

	test("driving the config-level handlers through the 4.0 order re-registers on init — one entry per live id, none stale", () => {
		const handlers = lifecycleHandlers(standIn);
		// Cold start: init registers the entry.
		handlers.init({ instanceID: "slothlet_sim_a", restart: false });
		expect(registeredIds()).toContain("slothlet_sim_a");
		// Write-once: a second init for the still-live id throws.
		expect(() => handlers.init({ instanceID: "slothlet_sim_a" })).toThrow(/write-once/);
		// The 4.0 order: shutdown, then reload() → the instance loads again →
		// init fires for the re-loaded instance.
		handlers.shutdown({ instanceID: "slothlet_sim_a", restart: false });
		expect(registeredIds()).not.toContain("slothlet_sim_a");
		handlers.init({ instanceID: "slothlet_sim_b", restart: false });
		expect(registeredIds()).toEqual(["slothlet_sim_b"]);
		// The revive may also come back under the SAME id — an id whose entry
		// was released may be registered again.
		handlers.shutdown({ instanceID: "slothlet_sim_b" });
		handlers.init({ instanceID: "slothlet_sim_b" });
		expect(registeredIds()).toEqual(["slothlet_sim_b"]);
		// A second live instance coexists — one entry per live id.
		handlers.init({ instanceID: "slothlet_sim_c" });
		expect(registeredIds()).toEqual(["slothlet_sim_b", "slothlet_sim_c"]);
		handlers.shutdown({ instanceID: "slothlet_sim_c" });
		handlers.shutdown({ instanceID: "slothlet_sim_b" });
		expect(registeredIds()).toEqual([]);
	});

	test("a shutdown for an instance that never init'd is a defensive no-op — the registry is untouched", () => {
		const handlers = lifecycleHandlers(standIn);
		// init always precedes shutdown for a live instance (init fires at the
		// cold start, inside the composition) — a shutdown without one cannot
		// arise from slothlet, so the handler releases nothing and stays quiet.
		handlers.shutdown({ instanceID: "slothlet_sim_never_inited" });
		expect(registeredIds()).toEqual([]);
	});

	test("an init carrying a reload-rotated id keys the entry by the instance's base id", () => {
		const handlers = lifecycleHandlers(standIn);
		// Slothlet 3.22.1 rotates a plain reload's id to <id>_reload_<ts>; the
		// registry keys by the base so the cold-start entry and the reloaded
		// lookups meet (the 4.0 bump is the swap point for this normalization).
		handlers.init({ instanceID: "slothlet_sim_r_reload_1796000000000" });
		expect(registeredIds()).toEqual(["slothlet_sim_r"]);
		expect(transportsFor("slothlet_sim_r_reload_1796000000000")).toBe(standIn);
		expect(transportsFor("slothlet_sim_r")).toBe(standIn);
		// Write-once keys by the base too — a second init under another
		// rotation of the same instance throws.
		expect(() => handlers.init({ instanceID: "slothlet_sim_r_reload_1796000000001" })).toThrow(/write-once/);
		handlers.shutdown({ instanceID: "slothlet_sim_r_reload_1796000000000" });
		expect(registeredIds()).toEqual([]);
	});
});
