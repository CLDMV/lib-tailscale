/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/api/local/dns/query.mjs
 *	@Date: 2026-11-28T15:05:41-08:00 (1795907141)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:31-08:00 (1795907491)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { localRequest } from "../../../lib/transport/local.mjs";
import { TailscaleError } from "../../../lib/errors.mjs";

/**
 * @fileoverview `local.dns.query(name, type)` — what tailscaled's own resolver
 * answers for a name: `GET /localapi/v0/dns-query?name=<name>&type=<type>`
 * (ipn/localapi/localapi.go serveDNSQuery → `LocalBackend.QueryDNS`), answering
 * the apitype.DNSQueryResponse — `Bytes` (the raw DNS response, base64 in the
 * JSON envelope) and `Resolvers` (the resolvers the forwarder deemed able to
 * answer). The plan's "split routes answered" check reads this: for each split
 * route, the name resolves through the route's nameservers, not the global
 * ones. Note the handler requires write-capable LocalAPI access
 * (`PermitWrite`) — the socket-side operator config must allow it.
 *
 * `type` is the DNS type string tailscaled accepts — "A" (the default), "AAAA",
 * "CNAME", "MX", "TXT", "SRV", "NS", "PTR", "SOA", "ANY" (serveDNSQuery's
 * dnsMessageTypeForString).
 *
 * The LocalAPI is local-trust: no OAuth client, no scopes — gated on the
 * localApi config only.
 *
 *   `await ts.local.dns.query("gw-01.example.ts.net");`
 *   // { bytes: "gf2A...", resolvers: [{ Addr: "192.0.2.53" }] }
 *
 * @param {string} name the name to query
 * @param {string} [type] the DNS type string, "A" when omitted
 * @returns {Promise<{ bytes: string|null, resolvers: object[] }>}
 * @throws {TailscaleError} DNS_QUERY_NAME_INVALID on a bad name
 * @throws {LocalError} LOCALAPI_NOT_CONFIGURED, LOCALAPI_REQUEST_FAILED, LOCALAPI_ERROR
 */
export default async function query(name, type) {
	if (typeof name !== "string" || name.trim() === "") {
		throw new TailscaleError("DNS_QUERY_NAME_INVALID", "local.dns.query needs a name to resolve");
	}
	if (type !== undefined && (typeof type !== "string" || type.trim() === "")) {
		throw new TailscaleError("DNS_QUERY_TYPE_INVALID", 'local.dns.query\'s type must be a DNS type string ("A", "AAAA", ...) when given');
	}
	const { json } = await localRequest({
		segments: ["dns-query"],
		query: `name=${encodeURIComponent(name.trim())}${type ? `&type=${encodeURIComponent(type.trim())}` : ""}`,
		leaf: "local.dns.query"
	});
	return {
		bytes: typeof json?.Bytes === "string" ? json.Bytes : null,
		resolvers: Array.isArray(json?.Resolvers) ? json.Resolvers : []
	};
}
