/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/scopes.mjs
 *	@Date: 2026-11-28T04:02:23-08:00 (1795867343)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T23:40:00-08:00 (1795934000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { pickClient, scopeSatisfies } from "./scope-match.mjs";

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
 *                                                   searchpaths, split-dns,
 *                                                   the alpha dns/configuration)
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
 * Which client serves a call: the candidates in preference order (a read leaf
 * prefers the primary client, a write leaf the separate write client), the
 * first candidate wins when it declares no scopes (the server decides), else
 * the first candidate whose declared scopes satisfy the required scope — so a
 * read leaf falls back to the write client when the primary's declarations
 * lack the family but the write client's include its read access (a write
 * scope always includes its family's read). `pickClient` (lib/scope-match.mjs)
 * is the one pure function both this assertion and the transport closure
 * resolve through, so the two can never disagree.
 *
 * The scope declarations are non-secret config (they ride in the context);
 * the credentials behind them stay in the factory's transport closures
 * (lib/auth-client.mjs), registered per instance in lib/registry.mjs.
 */

// The pure matching rules live in lib/scope-match.mjs (runtime-free — they sit
// in the entry's static require(esm) graph); re-exported here for the callers
// that think in terms of the scope module.
export { pickClient, scopeSatisfies };

/**
 * The required scope per leaf, keyed by the leaf's api path. This table pins
 * the api-facing side of the scope rule (capabilities() reports against it);
 * the transport closures (lib/auth-client.mjs) carry the same values on their
 * own route tables and enforce them at call time. `read` leaves resolve to
 * the primary client (or the write client — a write-scoped client includes
 * read access); `write` leaves resolve to the separate write client when one
 * is configured, else the primary client.
 * @type {Record<string, { access: "read"|"write", scope: string }>}
 */
export const LEAF_SCOPES = {
	"devices.list": { access: "read", scope: "devices:core:read" },
	"devices.get": { access: "read", scope: "devices:core:read" },
	"devices.authorize": { access: "write", scope: "devices:core" },
	"devices.rename": { access: "write", scope: "devices:core" },
	"devices.tags.set": { access: "write", scope: "devices:core" },
	"devices.key.set": { access: "write", scope: "devices:core" },
	"devices.routes.get": { access: "read", scope: "devices:routes:read" },
	"devices.routes.approve": { access: "write", scope: "devices:routes" },
	"dns.get": { access: "read", scope: "dns:read" },
	"dns.nameservers.set": { access: "write", scope: "dns" },
	"dns.search.paths.set": { access: "write", scope: "dns" },
	"dns.preferences.set": { access: "write", scope: "dns" },
	"dns.split.routes.set": { access: "write", scope: "dns" },
	"dns.split.routes.replace": { access: "write", scope: "dns" },
	"policy.get": { access: "read", scope: "policy_file:read" },
	"policy.validate": { access: "read", scope: "policy_file:read" },
	"policy.set": { access: "write", scope: "policy_file" },
	"keys.list": { access: "read", scope: "auth_keys:read" },
	"keys.create": { access: "write", scope: "auth_keys" },
	"keys.delete": { access: "write", scope: "auth_keys" }
};
