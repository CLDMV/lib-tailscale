/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/config.mjs
 *	@Date: 2026-11-28T03:59:05-08:00 (1795867145)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { ConfigError } from "./errors.mjs";

/**
 * @fileoverview Factory-config validation and normalization.
 *
 * The credential rule (binding): the secrets — both OAuth clients' id and
 * secret, and the token cache the exchange keeps — live in transport closures
 * the factory builds (`lib/auth-client.mjs`), registered in the module-private
 * per-instance registry (`lib/registry.mjs`, reached through the package
 * `#registry` subpath) under slothlet's runtime `instanceID`. The context
 * carries only non-secret config — never a transport, never a key, never a
 * closure over a credential (the r2 review's MA-1): `context.get()` hands
 * back plain data, and nothing reachable from the api is callable with auth.
 * Nothing is read from the environment; nothing is persisted.
 *
 * Config keys:
 *   tailnet    — the tailnet id for tailnet-scoped REST calls. Optional; the
 *                documented "-" shorthand (the credential's own tailnet) is
 *                the default.
 *   fetch      — REQUIRED. The fetch the library uses for every REST call,
 *                including the token exchange. The library never opens
 *                sockets itself.
 *   apiBase    — optional API base (default "https://api.tailscale.com").
 *                `https:` always; `http:` only for a loopback host (127.0.0.1,
 *                ::1, localhost); no userinfo; no other scheme — anything else
 *                (javascript:, ftp:, a plain-http remote host) is refused with
 *                CONFIG_API_BASE_INVALID (the r3 review's S-A).
 *   oauth      — the primary client: { clientId, clientSecret, scopes?, tags? }.
 *   writeOauth — optional separate write client, same shape. When present,
 *                write leaves use it and read leaves keep using `oauth`
 *                (read/write scope separation, decided in the plan).
 *   localApi   — optional LocalAPI config: { fetch, socket? }. `fetch` is the
 *                Unix-socket fetch (e.g. a unix fetch bound to
 *                /var/run/tailscale/tailscaled.socket); `socket` is carried
 *                for reporting only.
 *   timeoutMs  — optional per-request timeout in ms (default 30000).
 */

/** The documented default API base. */
export const DEFAULT_API_BASE = "https://api.tailscale.com";

/** The documented "-" shorthand: the credential's own tailnet. */
export const DEFAULT_TAILNET = "-";

/**
 * Validates one OAuth client shape.
 * @param {object|null} client
 * @param {string} label "oauth" | "writeOauth"
 * @throws {ConfigError} on a bad shape
 */
function validateClient(client, label) {
	if (client === null || client === undefined) return;
	if (typeof client !== "object" || Array.isArray(client)) {
		throw new ConfigError("CONFIG_CLIENT_INVALID", `${label} must be an object with clientId and clientSecret`);
	}
	if (typeof client.clientId !== "string" || client.clientId === "") {
		throw new ConfigError("CONFIG_CLIENT_ID_REQUIRED", `${label}.clientId must be a non-empty string`);
	}
	if (typeof client.clientSecret !== "string" || client.clientSecret === "") {
		throw new ConfigError("CONFIG_CLIENT_SECRET_REQUIRED", `${label}.clientSecret must be a non-empty string`);
	}
	if (client.scopes !== undefined && client.scopes !== null && !Array.isArray(client.scopes)) {
		throw new ConfigError("CONFIG_CLIENT_SCOPES_INVALID", `${label}.scopes must be an array of scope strings`);
	}
	if (client.scopes?.some((scope) => typeof scope !== "string")) {
		throw new ConfigError("CONFIG_CLIENT_SCOPES_INVALID", `${label}.scopes must be an array of scope strings`);
	}
	if (client.tags !== undefined && client.tags !== null) {
		if (!Array.isArray(client.tags) || client.tags.some((tag) => typeof tag !== "string")) {
			throw new ConfigError("CONFIG_CLIENT_TAGS_INVALID", `${label}.tags must be an array of tag strings`);
		}
	}
}

/**
 * Validates the API base (the r3 review's S-A): `https:` always; `http:` only
 * for a loopback host (127.0.0.1, ::1, localhost — a plain-http base on any
 * other host would carry the bearer token in cleartext); userinfo refused
 * (the OAuth client's id and secret belong to the exchange's Basic header,
 * never a URL); any other scheme — `javascript:`, `ftp:`, ... — refused.
 * @param {string|undefined|null} apiBase
 * @throws {ConfigError} CONFIG_API_BASE_INVALID on an unusable apiBase
 */
function validateApiBase(apiBase) {
	if (apiBase === undefined || apiBase === null) return;
	if (typeof apiBase !== "string" || apiBase.trim() === "") {
		throw new ConfigError("CONFIG_API_BASE_INVALID", "apiBase must be a non-empty URL string when given");
	}
	let url;
	try {
		url = new URL(apiBase);
	} catch {
		throw new ConfigError("CONFIG_API_BASE_INVALID", `apiBase must be an absolute URL, got ${JSON.stringify(apiBase)}`);
	}
	if (url.username !== "" || url.password !== "") {
		throw new ConfigError(
			"CONFIG_API_BASE_INVALID",
			"apiBase must not carry userinfo — the OAuth client's id and secret belong to the token exchange, never a URL"
		);
	}
	const loopback = new Set(["127.0.0.1", "::1", "[::1]", "localhost"]);
	if (url.protocol === "https:") return;
	if (url.protocol === "http:" && loopback.has(url.hostname)) return;
	throw new ConfigError(
		"CONFIG_API_BASE_INVALID",
		`apiBase must be https: (or http: on a loopback host for local development), got ${JSON.stringify(apiBase)}`
	);
}

/**
 * Validates the factory config.
 * @param {object} config the resolved factory config
 * @throws {ConfigError} on a missing fetch, a bad client shape, a bad localApi,
 *   or an unusable apiBase
 */
export function validateConfig(config) {
	if (typeof config?.fetch !== "function") {
		throw new ConfigError("CONFIG_FETCH_REQUIRED", "createTailscale needs a fetch function — the library never opens sockets itself");
	}
	if (config.tailnet !== undefined && config.tailnet !== null && (typeof config.tailnet !== "string" || config.tailnet.trim() === "")) {
		throw new ConfigError("CONFIG_TAILNET_INVALID", "tailnet must be a non-empty string (the documented '-' shorthand is the default)");
	}
	validateApiBase(config.apiBase);
	validateClient(config.oauth, "oauth");
	validateClient(config.writeOauth, "writeOauth");

	if (config.localApi !== undefined && config.localApi !== null) {
		if (typeof config.localApi !== "object" || Array.isArray(config.localApi)) {
			throw new ConfigError("CONFIG_LOCALAPI_INVALID", "localApi must be an object ({ fetch, socket? })");
		}
		if (typeof config.localApi.fetch !== "function") {
			throw new ConfigError(
				"CONFIG_LOCALAPI_FETCH_REQUIRED",
				"localApi.fetch must be a Unix-socket fetch bound to the tailscaled socket (e.g. a unix fetch for /var/run/tailscale/tailscaled.socket)"
			);
		}
	}
}

/**
 * Builds the NON-SECRET context settings — everything the lib modules read at
 * call time. The secrets never appear here: the two transport closures are
 * built by the factory over the secret state (see lib/auth-client.mjs), and a
 * client is represented by its declared scopes only.
 * @param {object} config the resolved factory config
 * @returns {{ tailnet: string, apiBase: string, timeoutMs: number, userAgent: string,
 *   clients: { read: { scopes: string[]|null, tags: string[]|null }|null,
 *              write: { scopes: string[]|null, tags: string[]|null }|null },
 *   localApiConfigured: boolean, localApiSocket: string|null }}
 */
export function buildContextSettings(config) {
	const describe = (client) =>
		client
			? {
					scopes: Array.isArray(client.scopes) && client.scopes.length > 0 ? [...client.scopes] : null,
					tags: Array.isArray(client.tags) && client.tags.length > 0 ? [...client.tags] : null
				}
			: null;
	return {
		tailnet: typeof config.tailnet === "string" && config.tailnet.trim() !== "" ? config.tailnet.trim() : DEFAULT_TAILNET,
		apiBase: typeof config.apiBase === "string" && config.apiBase.trim() !== "" ? config.apiBase.replace(/\/+$/, "") : DEFAULT_API_BASE,
		timeoutMs: Number.isFinite(config.timeoutMs) && config.timeoutMs > 0 ? config.timeoutMs : 30000,
		userAgent: typeof config.userAgent === "string" && config.userAgent !== "" ? config.userAgent : "@cldmv/lib-tailscale",
		clients: { read: describe(config.oauth), write: describe(config.writeOauth) },
		localApiConfigured: Boolean(config.localApi),
		localApiSocket: typeof config.localApi?.socket === "string" ? config.localApi.socket : null
	};
}
