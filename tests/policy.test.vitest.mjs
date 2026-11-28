/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/policy.test.vitest.mjs
 *	@Date: 2026-11-28T04:03:10-08:00 (1795867390)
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
import {
	mockFetch,
	createMockFetch,
	oauthTokenRoute,
	fixture,
	TAILNET,
	API_BASE,
	CLIENT_ID,
	CLIENT_SECRET,
	WRITE_CLIENT_ID,
	WRITE_CLIENT_SECRET
} from "./helpers/routes.mjs";

const WRITE = { clientId: WRITE_CLIENT_ID, clientSecret: WRITE_CLIENT_SECRET, scopes: ["policy_file", "policy_file:read"] };
const READ = { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["policy_file:read"] };

describe("policy leaves", () => {
	test("policy.get answers the document and its ETag (from the response header)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const { policy, etag } = await ts.policy.get();
		expect(policy).toMatchObject({ acls: [{ action: "accept", src: ["tag:gateway"], dst: ["tag:server:443"] }] });
		expect(etag).toBe("etag-abc123");
		// The ETag is a header, not a body field.
		expect(policy.etag).toBeUndefined();
		await ts.slothlet.shutdown();
	});

	test("policy.set POSTs the document with If-Match and answers the new ETag", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		const result = await ts.policy.set({ acls: [] }, { ifMatch: "etag-abc123" });
		expect(result).toMatchObject({ etag: "etag-def456" });
		const post = fetch.calls.find((call) => call.method === "POST" && call.pathname === `/api/v2/tailnet/${TAILNET}/acl`);
		// The ETag rides If-Match, quoted the way the official client quotes it.
		expect(post.headers["If-Match"]).toBe('"etag-abc123"');
		expect(JSON.parse(post.body)).toEqual({ acls: [] });
		await ts.slothlet.shutdown();
	});

	test("policy.set accepts a HuJSON string and sends it with the HuJSON content type", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		await ts.policy.set('// a comment\n{"acls": []}');
		const post = fetch.calls.find((call) => call.method === "POST" && call.pathname === `/api/v2/tailnet/${TAILNET}/acl`);
		expect(post.headers["Content-Type"]).toBe("application/hujson");
		expect(post.body).toContain("// a comment");
		await ts.slothlet.shutdown();
	});

	test("a 412 (stale If-Match) is a PolicyConflictError — the plan's refused write", async () => {
		const routes = [
			oauthTokenRoute(),
			{ method: "POST", path: `/api/v2/tailnet/${TAILNET}/acl`, status: 412, body: { message: "etag mismatch" } }
		];
		const fetch = createMockFetch(routes);
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		let thrown = null;
		try {
			await ts.policy.set({ acls: [] }, { ifMatch: "etag-stale" });
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({ code: "POLICY_ETAG_MISMATCH", status: 412 });
		expect(thrown.name).toBe("PolicyConflictError");
		await ts.slothlet.shutdown();
	});

	test("policy.validate answers { valid: true } on a pass and the ACL-test rows on a fail (M6)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: READ });
		const pass = await ts.policy.validate({ acls: [] });
		expect(pass).toEqual({ valid: true, failures: [] });

		// A failing policy answers 200 with a non-empty body — upstream
		// PolicyFileResource.Validate (policyfile.go 312–323 at f9e92a86): "If we
		// got a non-200 OK or a non-empty response body, parse it as an APIError".
		const failRoutes = [
			oauthTokenRoute(),
			{ method: "POST", path: `/api/v2/tailnet/${TAILNET}/acl/validate`, status: 200, body: fixture("rest/policy-validate-fail") }
		];
		const failFetch = createMockFetch(failRoutes);
		const tsFail = await createTailscale({ fetch: failFetch, tailnet: TAILNET, oauth: READ });
		const fail = await tsFail.policy.validate({ acls: [] });
		expect(fail).toEqual({ valid: false, failures: [{ user: "tag:gateway", tests: ["100.64.0.3:443"] }] });
		await ts.slothlet.shutdown();
		await tsFail.slothlet.shutdown();
	});

	test("policy.validate keeps the 4xx branch for an ACL-test error answer", async () => {
		const failRoutes = [
			oauthTokenRoute(),
			{ method: "POST", path: `/api/v2/tailnet/${TAILNET}/acl/validate`, status: 400, body: fixture("rest/policy-validate-fail") }
		];
		const failFetch = createMockFetch(failRoutes);
		const tsFail = await createTailscale({ fetch: failFetch, tailnet: TAILNET, oauth: READ });
		const fail = await tsFail.policy.validate({ acls: [] });
		expect(fail).toEqual({ valid: false, failures: [{ user: "tag:gateway", tests: ["100.64.0.3:443"] }] });
		await tsFail.slothlet.shutdown();
	});

	test("policy.validate reads a failing policy from a 200 with a non-empty body (M6)", async () => {
		// Upstream PolicyFileResource.Validate (policyfile.go 312–323): a 200 with
		// an EMPTY body means pass; a 200 with a non-empty body is parsed as the
		// ACL-test error — a failure is an answer, not an exception.
		const failRoutes = [
			oauthTokenRoute(),
			{ method: "POST", path: `/api/v2/tailnet/${TAILNET}/acl/validate`, status: 200, body: fixture("rest/policy-validate-fail") }
		];
		const failFetch = createMockFetch(failRoutes);
		const tsFail = await createTailscale({ fetch: failFetch, tailnet: TAILNET, oauth: READ });
		const fail = await tsFail.policy.validate({ acls: [] });
		expect(fail).toEqual({ valid: false, failures: [{ user: "tag:gateway", tests: ["100.64.0.3:443"] }] });
		await tsFail.slothlet.shutdown();
	});

	test("policy.set / policy.validate validate their input (null included, N3)", async () => {
		const fetch = mockFetch();
		const ts = await createTailscale({ fetch, tailnet: TAILNET, oauth: WRITE });
		await expect(ts.policy.set(42)).rejects.toMatchObject({ code: "POLICY_INVALID" });
		await expect(ts.policy.set(null)).rejects.toMatchObject({ code: "POLICY_INVALID" });
		await expect(ts.policy.validate(42)).rejects.toMatchObject({ code: "POLICY_INVALID" });
		await expect(ts.policy.validate(null)).rejects.toMatchObject({ code: "POLICY_INVALID" });
		// The refused inputs sent nothing — not even a null body.
		expect(fetch.calls.filter((call) => call.method === "POST" && !call.pathname.endsWith("/oauth/token"))).toHaveLength(0);
		// A tailnet-scoped call URL is built with the configured tailnet.
		expect(API_BASE).toBe("https://api.tailscale.com");
		await ts.slothlet.shutdown();
	});
});
