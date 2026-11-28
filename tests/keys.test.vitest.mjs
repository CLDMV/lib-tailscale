/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/keys.test.vitest.mjs
 *	@Date: 2026-11-28T04:03:54-08:00 (1795867434)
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
import { mockFetch, TAILNET, CLIENT_ID, CLIENT_SECRET, WRITE_CLIENT_ID, WRITE_CLIENT_SECRET } from "./helpers/routes.mjs";

const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["auth_keys", "auth_keys:read"] };
const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["auth_keys:read"] };

describe("auth keys leaves", () => {
	test("keys.list answers the documented envelope; { all: true } adds the query", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const keys = await ts.keys.list();
		expect(keys.map((key) => key.id)).toEqual(["k0123456789abcdef", "k0fedcba987654321"]);
		await ts.keys.list({ all: true });
		const all = fetch.calls.filter((call) => call.pathname === `/api/v2/tailnet/${TAILNET}/keys`);
		expect(all[0].url).not.toContain("all=true");
		expect(all[1].url).toContain("all=true");
		await ts.slothlet.shutdown();
	});

	test("keys.create sends the documented CreateKeyRequest and answers the key document", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const key = await ts.keys.create({
			reusable: true,
			preauthorized: true,
			tags: ["tag:gateway"],
			expirySeconds: 2592000,
			description: "digby node bootstrap"
		});
		expect(key).toMatchObject({ id: "k0999999999999999", keyType: "auth" });
		const post = fetch.calls.find((call) => call.method === "POST" && call.pathname === `/api/v2/tailnet/${TAILNET}/keys`);
		const body = JSON.parse(post.body);
		expect(body).toEqual({
			capabilities: { devices: { create: { reusable: true, ephemeral: false, preauthorized: true, tags: ["tag:gateway"] } } },
			expirySeconds: 2592000,
			description: "digby node bootstrap"
		});
		await ts.slothlet.shutdown();
	});

	test("keys.create never echoes the key material into anything but its answer", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const key = await ts.keys.create({ tags: ["tag:gateway"] });
		// The created key document is the caller's answer (their credential to
		// use); the library's own state (context, capabilities) never carries it.
		expect(key.key).toMatch(/^tskey-auth-/);
		const contextValue = JSON.stringify(await ts.slothlet.context.get());
		expect(contextValue).not.toContain("tskey-auth-");
		await ts.slothlet.shutdown();
	});

	test("keys.delete sends the documented DELETE", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		await ts.keys.delete("k0123456789abcdef");
		const del = fetch.calls.find((call) => call.method === "DELETE");
		expect(del.pathname).toBe(`/api/v2/tailnet/${TAILNET}/keys/k0123456789abcdef`);
		await ts.slothlet.shutdown();
	});

	test("bad input is rejected before the wire", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		await expect(ts.keys.create("key")).rejects.toMatchObject({ code: "KEY_INVALID" });
		await expect(ts.keys.create({ tags: "tag:gateway" })).rejects.toMatchObject({ code: "KEY_INVALID" });
		await expect(ts.keys.delete("a/b")).rejects.toMatchObject({ code: "KEY_ID_INVALID" });
		expect(fetch.calls.filter((call) => call.method === "POST" || call.method === "DELETE")).toHaveLength(0);
		await ts.slothlet.shutdown();
	});

	test("a read-only client cannot create or delete keys", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		await expect(ts.keys.create({})).rejects.toMatchObject({ code: "SCOPE_WRITE_NOT_GRANTED" });
		await expect(ts.keys.delete("k0123456789abcdef")).rejects.toMatchObject({ code: "SCOPE_WRITE_NOT_GRANTED" });
		await ts.keys.list();
		await ts.slothlet.shutdown();
	});
});
