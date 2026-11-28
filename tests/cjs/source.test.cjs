/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/cjs/source.test.cjs
 *	@Date: 2026-11-28T15:08:02-08:00 (1795907282)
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
 * @fileoverview The source-level CJS test (docs/conventions/package-layout.md):
 * src/index.cjs loaded through createRequire must export the same keys and the
 * same values as src/index.mjs — the shim is a sibling of the ESM entry and
 * `require("./index.mjs")` resolves to it in a checkout. Runs under
 * `node --test tests/cjs/` via the test:cjs script.
 */

const test = require("node:test");
const assert = require("node:assert");
const { createRequire } = require("node:module");
const path = require("node:path");

const root = path.resolve(__dirname, "..", "..");
const requireFromSrc = createRequire(path.join(root, "src", "index.cjs"));

test("src/index.cjs exports the src/index.mjs namespace's keys and values", () => {
	const cjs = requireFromSrc("./index.cjs");
	// require(esm) loads the ESM entry synchronously; the shim returns the
	// factory itself (one distinct value in the namespace).
	assert.strictEqual(typeof cjs, "function");
	const esm = requireFromSrc("./index.mjs");
	// require(esm) decorates the namespace with __esModule — the shim filters
	// it when counting the distinct values, so the key set is the exports.
	assert.deepStrictEqual(
		Object.keys(esm)
			.filter((key) => key !== "__esModule")
			.sort(),
		["createTailscale", "default"]
	);
	assert.strictEqual(cjs, esm.default);
	assert.strictEqual(cjs, esm.createTailscale);
});
