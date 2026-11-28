/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/scopes.mjs
 *	@Date: 2026-11-28T04:02:23-08:00 (1795867343)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { context } from "@cldmv/slothlet/runtime";
import { ScopeError } from "./errors.mjs";

/**
 * @fileoverview Read/write scope separation — the plan's "read scopes and
 * write scopes are separate clients or separately granted; the library never
 * asks for more than the call needs."
 *
 * Which scope each leaf needs is grounded in Tailscale's published scope
 * table (https://tailscale.com/docs/reference/trust-credentials#scopes,
 * fetched 2026-11-28), which lists the exact endpoints per scope:
 *
 *   devices list / get          devices:core:read   (devices:core for writes)
 *   device routes read          devices:routes:read
 *   device routes approve       devices:routes      (POST /device/{id}/routes)
 *   dns reads                   dns:read            (nameservers, preferences,
 *                                                   searchpaths, split-dns)
 *   dns split-dns write         dns                 (PATCH, PUT split-dns)
 *   policy file read            policy_file:read    (GET /tailnet/{tailnet}/acl)
 *   policy file write           policy_file         (POST /tailnet/{tailnet}/acl)
 *
 * Matching rules, from the same page:
 *   - a scope without the `:read` suffix includes the read access ("Write:
 *     corresponds to the scope ID without a suffix … and includes Read access");
 *   - `all` includes every scope; `all:read` includes every read-only scope.
 *
 * A client that declares NO scopes is not enforced locally: the token
 * endpoint's `scope` parameter is optional, so such a token carries whatever
 * the client was created with — the library cannot know, and the server
 * decides. When scopes ARE declared, a leaf whose required scope is missing
 * fails with a typed ScopeError before any request is sent.
 *
 * The scope declarations are non-secret config (they ride in the context);
 * the credentials behind them stay in the factory's transport closures
 * (lib/auth-client.mjs).
 */

/**
 * The required scope per leaf, keyed by the leaf's api path. `read` leaves
 * resolve to the primary client (or the write client — a write-scoped client
 * includes read access); `write` leaves resolve to the separate write client
 * when one is configured, else the primary client.
 * @type {Record<string, { access: "read"|"write", scope: string }>}
 */
export const LEAF_SCOPES = {
	"devices.list": { access: "read", scope: "devices:core:read" },
	"devices.get": { access: "read", scope: "devices:core:read" },
	"devices.authorize": { access: "write", scope: "devices:core" },
	"devices.name.set": { access: "write", scope: "devices:core" },
	"devices.tags.set": { access: "write", scope: "devices:core" },
	"devices.key.set": { access: "write", scope: "devices:core" },
	"devices.routes.get": { access: "read", scope: "devices:routes:read" },
	"devices.routes.approve": { access: "write", scope: "devices:routes" },
	"dns.get": { access: "read", scope: "dns:read" },
	"dns.nameservers.set": { access: "write", scope: "dns" },
	"dns.searchPaths.set": { access: "write", scope: "dns" },
	"dns.preferences.set": { access: "write", scope: "dns" },
	"dns.splitRoutes.set": { access: "write", scope: "dns" },
	"policy.get": { access: "read", scope: "policy_file:read" },
	"policy.validate": { access: "read", scope: "policy_file:read" },
	"policy.set": { access: "write", scope: "policy_file" },
	"keys.list": { access: "read", scope: "auth_keys:read" },
	"keys.create": { access: "write", scope: "auth_keys" },
	"keys.delete": { access: "write", scope: "auth_keys" }
};

/**
 * True when a client's declared scopes satisfy the required scope.
 * @param {string[]|null} declared the client's declared scopes (null = undeclared)
 * @param {string} required the leaf's required scope
 * @returns {boolean}
 */
export function scopeSatisfies(declared, required) {
	if (!Array.isArray(declared)) return false;
	if (declared.includes("all")) return true;
	const readOnly = required.endsWith(":read");
	if (declared.includes(required)) return true;
	// A write scope includes its read access ("…includes Read access").
	if (readOnly && declared.includes(required.slice(0, -":read".length))) return true;
	// all:read includes every read-only scope.
	if (readOnly && declared.includes("all:read")) return true;
	return false;
}

/**
 * Resolves which configured client serves a role, by access class.
 * @param {"read"|"write"} access
 * @returns {{ scopes: string[]|null, tags: string[]|null }|null} the client's
 *   non-secret declaration, or null when none is configured
 */
export function clientFor(access) {
	const settings = context.tailscale;
	if (access === "write") return settings.clients.write ?? settings.clients.read;
	return settings.clients.read ?? settings.clients.write;
}

/**
 * Asserts the leaf's scope is servable, before any request is sent. No-op for
 * a client that declares no scopes (the server decides — see the file header).
 * @param {"read"|"write"} access the leaf's access class
 * @param {string} scope the leaf's required scope
 * @param {string} leaf the api path naming the caller in the error
 * @throws {ScopeError} SCOPE_CLIENT_MISSING when no client is configured, or
 *   SCOPE_WRITE_NOT_GRANTED / SCOPE_READ_NOT_GRANTED when the resolved
 *   client's declared scopes lack the required scope
 */
export function assertScope(access, scope, leaf) {
	const settings = context.tailscale;
	const client = clientFor(access);
	if (!client) {
		throw new ScopeError(
			"SCOPE_CLIENT_MISSING",
			`${leaf} needs an OAuth client — no client is configured (pass oauth${access === "write" ? " and/or writeOauth" : ""} to createTailscale)`
		);
	}
	if (!Array.isArray(client.scopes) || client.scopes.length === 0) return;
	if (scopeSatisfies(client.scopes, scope)) return;
	const detail =
		access === "write" && settings.clients.write
			? "the write client"
			: settings.clients.write
				? "the primary client (read leaves use it; write leaves use the write client)"
				: "the configured client";
	throw new ScopeError(
		access === "write" ? "SCOPE_WRITE_NOT_GRANTED" : "SCOPE_READ_NOT_GRANTED",
		`${leaf} needs the ${scope} scope and ${detail} declared ${JSON.stringify(client.scopes)}`
	);
}
