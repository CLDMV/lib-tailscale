/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/dns/preferences/set.mjs
 *	@Date: 2026-11-28T04:01:59-08:00 (1795867319)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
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
 * @param {{ dryRun?: boolean }} [options] `dryRun: true` validates and returns
 *   what would be sent — `{ dryRun: true, method, path, body, headers }` — and
 *   sends no write
 * @returns {Promise<{ magicDns: boolean } | { dryRun: true, method: string, path: string, body: unknown, headers: object }>} the preference as the API has it, or the dry-run answer
 * @throws {ScopeError} when no configured client serves dns
 * @throws {TailscaleError} PREFERENCES_INVALID on bad input
 * @throws {AuthError} on a token-exchange failure
 * @throws {ApiError} on any other non-2xx answer
 */
export default async function set(preferences = {}, options = {}) {
	if (typeof preferences !== "object" || preferences === null || typeof preferences.magicDns !== "boolean") {
		throw new TailscaleError("PREFERENCES_INVALID", "dns.preferences.set needs { magicDns: boolean }");
	}
	const result = await restRequest({
		method: "POST",
		url: tailnetUrl("dns", "preferences"),
		body: { magicDNS: preferences.magicDns },
		access: "write",
		scope: "dns",
		leaf: "dns.preferences.set",
		dryRun: options?.dryRun === true
	});
	if (result.dryRun) return result;
	return { magicDns: result.json?.magicDNS === true };
}
