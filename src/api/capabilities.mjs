/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/capabilities.mjs
 *	@Date: 2026-11-28T04:02:24-08:00 (1795867344)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { context } from "@cldmv/slothlet/runtime";
import { scopeSatisfies } from "../lib/scopes.mjs";

/**
 * @fileoverview The capability report as a leaf: which scope families the
 * configured client(s) can serve, and how writes resolve. This is a report
 * about the factory's own configuration — no network call, no token exchange,
 * no scope assertion, no credential value in the answer.
 *
 *   `await ts.capabilities();`
 *   // {
 *   //   tailnet: "example.ts.net" | "-",
 *   //   rest: {
 *   //     devices: { read: "yes"|"no"|"unknown", write: ... },
 *   //     routes: { read, write },
 *   //     dns:    { read, write },
 *   //     policy: { read, write },
 *   //   },
 *   //   writes: "separate" | "primary" | "none",
 *   //   localApi: { configured: boolean, socket: string|null }
 *   // }
 *
 * A family is "yes" when some configured client's declared scopes satisfy it
 * (a write-scoped client includes the read access of its family — Tailscale's
 * scope table), "no" when every configured client declares scopes and none
 * satisfies it, and "unknown" when some configured client declares no scopes
 * (the token then carries whatever the client was created with — the library
 * cannot know, and the server decides; see lib/scopes.mjs).
 *
 * @returns {object} the capability report
 */
export async function capabilities() {
	const settings = context.tailscale;
	const families = {
		devices: { read: "devices:core:read", write: "devices:core" },
		routes: { read: "devices:routes:read", write: "devices:routes" },
		dns: { read: "dns:read", write: "dns" },
		policy: { read: "policy_file:read", write: "policy_file" },
		keys: { read: "auth_keys:read", write: "auth_keys" }
	};
	const clients = [settings.clients.read, settings.clients.write].filter(Boolean);
	const undeclared = clients.some((client) => !Array.isArray(client.scopes) || client.scopes.length === 0);
	const report = {
		tailnet: settings.tailnet,
		rest: {},
		writes: settings.clients.write ? "separate" : settings.clients.read ? "primary" : "none",
		localApi: { configured: settings.localApiConfigured === true, socket: settings.localApiSocket ?? null }
	};
	for (const [family, scopes] of Object.entries(families)) {
		const level = (access) => {
			if (undeclared) return "unknown";
			const satisfied = clients.some((client) => scopeSatisfies(client.scopes, scopes[access]));
			return satisfied ? "yes" : "no";
		};
		report.rest[family] = { read: level("read"), write: level("write") };
	}
	return report;
}
