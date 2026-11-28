/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/localapi-paths.mjs
 *	@Date: 2026-11-28T23:40:00-08:00 (1795934000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T23:40:00-08:00 (1795934000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The LocalAPI host and the path allowlist, as plain constants —
 * shared by the LocalAPI request path (lib/transport/local.mjs) and the
 * transport closure (lib/auth-client.mjs). This module must stay free of the
 * slothlet runtime import: it sits in the entry's static `require(esm)`
 * graph, and the packed runtime carries a top-level await — a static edge to
 * it would make `require("@cldmv/lib-tailscale")` fail with
 * ERR_REQUIRE_ASYNC_MODULE.
 */

/** The documented LocalAPI URL host tailscale's own client uses. */
export const LOCAL_API_HOST = "local-tailscaled.sock";

/**
 * The exact LocalAPI paths (after /localapi/v0/) the library's leaves use.
 * The transport closure refuses everything else — the lifecycle and debug
 * surfaces (logout, reset-auth, shutdown, start, profiles/, debug*, ...) are
 * unreachable through the library.
 * @type {Set<string>}
 */
export const LOCALAPI_ALLOWED_PATHS = new Set(["status", "prefs", "whois", "check-prefs", "check-ip-forwarding", "dns-query"]);
