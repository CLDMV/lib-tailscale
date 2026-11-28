/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/dns/nameservers/set.mjs
 *	@Date: 2026-11-28T04:01:54-08:00 (1795867314)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:38-08:00 (1795867538)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { tailnetUrl, restRequest } from "../../../lib/transport/rest.mjs";
import { TailscaleError } from "../../../lib/errors.mjs";

/**
 * @fileoverview `dns.nameservers.set(servers)` — replaces the tailnet's
 * global DNS nameservers (the plan's mode switch: mode 1 points the tailnet
 * at the gateway's resolver). The official Go client's SetNameservers
 * (tailscale/tailscale-client-go-v2, dns.go at f9e92a86): `POST
 * /api/v2/tailnet/{tailnet}/dns/nameservers` with `{ dns: [...] }` — the full
 * list (replaces, not merges); an empty list removes all nameservers, which
 * also turns MagicDNS off. The answer carries the new list and the MagicDNS
 * status, since the change can affect it.
 *
 * The write needs the `dns` scope.
 *
 * @param {string[]} servers the full nameserver list (IP literals)
 * @returns {Promise<{ nameservers: string[], magicDns: boolean }>}
 * @throws {ScopeError} when no configured client serves dns
 * @throws {TailscaleError} NAMESERVERS_INVALID on bad input
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function set(servers) {
	if (!Array.isArray(servers) || servers.some((server) => typeof server !== "string" || server.trim() === "")) {
		throw new TailscaleError(
			"NAMESERVERS_INVALID",
			"dns.nameservers.set needs an array of nameserver strings (the full list — the POST replaces it)"
		);
	}
	const { json } = await restRequest({
		method: "POST",
		url: tailnetUrl("dns", "nameservers"),
		body: { dns: servers },
		access: "write",
		scope: "dns",
		leaf: "dns.nameservers.set"
	});
	return {
		nameservers: Array.isArray(json?.dns) ? json.dns : [],
		magicDns: json?.magicDNS === true
	};
}
