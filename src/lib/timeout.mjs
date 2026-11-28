/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: src/lib/timeout.mjs
 *	@Date: 2026-11-28T15:01:00-08:00 (1795906860)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:32-08:00 (1795907492)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Real timeouts for every wire step. `AbortSignal.timeout(ms)`
 * only works when the injected fetch honours the signal — a consumer's fetch
 * (a Unix-socket fetch, a pinned-TLS fetch) may ignore it and hang forever.
 * Every await on the wire (the token exchange, each REST request, each
 * response-body read, each LocalAPI request) is therefore raced against a
 * plain timer, which fires no matter what the fetch does. The loser's
 * rejection is swallowed so a settled race never turns into an
 * unhandled-rejection warning.
 */

/** The error a timed-out step rejects with (mapped to the caller's typed error). */
export class TimeoutError extends Error {
	constructor() {
		super("the request timed out");
		this.name = "TimeoutError";
	}
}

/**
 * Races a promise against the timeout.
 * @template T
 * @param {Promise<T>} promise the wire step
 * @param {number} timeoutMs
 * @returns {Promise<T>} the step's result, or a TimeoutError rejection
 */
export function withTimeout(promise, timeoutMs) {
	let timer;
	const timeout = new Promise((_, reject) => {
		timer = setTimeout(() => reject(new TimeoutError()), timeoutMs);
	});
	// Either side can lose the race after the other settled; swallow its
	// rejection so a settled race never becomes an unhandled-rejection warning.
	timeout.catch(() => {});
	Promise.resolve(promise).catch(() => {});
	return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}
