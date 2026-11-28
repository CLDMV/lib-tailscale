/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/errors.mjs
 *	@Date: 2026-11-28T03:54:48-08:00 (1795866888)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T04:05:39-08:00 (1795867539)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Typed errors for the Tailscale library. Every error carries a
 * stable `code` and a message that names URLs, statuses and endpoint shapes —
 * never a credential. The OAuth client id and secret, the bearer token, and
 * the write client's values are deliberately absent from every message and
 * every attached field (tests assert this — see tests/credentials.test.vitest.mjs).
 *
 * The brand is a registry symbol, not instanceof: slothlet loads lib/ modules
 * per instance, so a leaf's `ApiError` class and a caller's imported
 * `ApiError` are different constructors — `instanceof` would answer false
 * for a perfectly ordinary library error. `Symbol.for` is global, survives
 * every module copy, and symbol keys are invisible to JSON.stringify.
 */

/** The cross-instance brand: every TailscaleError carries this as true. */
export const ERROR_BRAND = Symbol.for("cldmv.lib-tailscale.error");

/**
 * Base class for every error this library throws.
 */
export class TailscaleError extends Error {
	/**
	 * @param {string} code stable error code, e.g. "AUTH_TOKEN_EXCHANGE"
	 * @param {string} message human-readable description (credential-free)
	 */
	constructor(code, message) {
		super(message);
		this.name = this.constructor.name;
		this.code = code;
		this[ERROR_BRAND] = true;
	}
}

/** Invalid or incomplete factory configuration. */
export class ConfigError extends TailscaleError {}

/** The OAuth token exchange failed, or a REST call was refused as unauthorized. */
export class AuthError extends TailscaleError {}

/** A REST call reached api.tailscale.com and was answered with an error. */
export class ApiError extends TailscaleError {
	/**
	 * @param {string} code stable error code
	 * @param {string} message credential-free description
	 * @param {number} status HTTP status
	 * @param {object|null} [body] the parsed error body (message/data fields only)
	 */
	constructor(code, message, status, body = null) {
		super(code, message);
		this.status = status;
		this.body = body;
	}
}

/** A policy-file write was refused because the ETag no longer matches (HTTP 412). */
export class PolicyConflictError extends ApiError {}

/** A call needs a scope the configured client(s) did not declare. */
export class ScopeError extends TailscaleError {}

/** The LocalAPI is not configured, or its call failed. */
export class LocalError extends TailscaleError {}

/**
 * True when the error came from this library — the brand check, not
 * instanceof (see the file header: slothlet's per-instance lib modules make
 * instanceof across the api boundary unreliable).
 * @param {unknown} error
 * @returns {boolean}
 */
export function isTailscaleError(error) {
	return typeof error === "object" && error !== null && error[ERROR_BRAND] === true;
}
