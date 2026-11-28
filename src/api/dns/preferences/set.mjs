/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/dns/preferences/set.mjs
 *	@Date: 2026-11-28T04:01:59-08:00 (1795867319)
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
 * @fileoverview `dns.preferences.set({ magicDns })` — turns MagicDNS on or
 * off for the tailnet (the official endpoint's name is "preferences"; MagicDNS
 * is the preference it carries). The official Go client's SetPreferences
 * (tailscale/tailscale-client-go-v2, dns.go at f9e92a86): `POST
 * /api/v2/tailnet/{tailnet}/dns/preferences` with `{ magicDNS: bool }`.
 * MagicDNS needs at least one nameserver; removing all nameservers disables it.
 *
 * The write needs the `dns` scope.
 *
 * @param {{ magicDns?: boolean }} preferences
 * @returns {Promise<{ magicDns: boolean }>} the preference as the API has it
 * @throws {ScopeError} when no configured client serves dns
 * @throws {TailscaleError} PREFERENCES_INVALID on bad input
 * @throws {AuthError} on a token-exchange or unauthorized failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function set(preferences = {}) {
	if (typeof preferences !== "object" || preferences === null || typeof preferences.magicDns !== "boolean") {
		throw new TailscaleError("PREFERENCES_INVALID", "dns.preferences.set needs { magicDns: boolean }");
	}
	const { json } = await restRequest({
		method: "POST",
		url: tailnetUrl("dns", "preferences"),
		body: { magicDNS: preferences.magicDns },
		access: "write",
		scope: "dns",
		leaf: "dns.preferences.set"
	});
	return { magicDns: json?.magicDNS === true };
}
