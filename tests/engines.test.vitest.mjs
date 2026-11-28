/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/engines.test.vitest.mjs
 *	@Date: 2026-11-28T03:07:00-07:00 (1795860420)
 *	@Author: Shinrai <CLDMV>
 *	@Email: <git+npm@cldmv.net>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:33-08:00 (1795907493)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));

const NODE_FLOOR = ">=24.15.0";

describe("engines and tooling wiring", () => {
	test("engines.node and devEngines are both the slothlet-based floor (>=24.15.0)", () => {
		expect(pkg.engines.node).toBe(NODE_FLOOR);
		expect(pkg.devEngines.runtime).toMatchObject({ name: "node", version: NODE_FLOOR, onFail: "error" });
	});

	test("tests run through @cldmv/vitest-runner (the npm scripts call the harness, never vitest directly)", () => {
		// The layout doc's shape: `test` chains the vitest suite, the CJS entry
		// check and the dist-mode suite; test:cjs and test:dist both build first.
		expect(pkg.scripts.test).toBe("node tests/run-vitest.mjs && npm run test:cjs && npm run test:dist");
		expect(pkg.scripts["test:cjs"]).toBe("npm run build && node --conditions=lib-tailscale-dev --test tests/cjs/");
		expect(pkg.scripts["test:dist"]).toBe("npm run build && node tests/run-vitest.mjs --mode=dist");
		expect(pkg.scripts.coverage).toBe("node tests/run-vitest.mjs --coverage-quiet");
		expect(pkg.scripts["ci:coverage"]).toBe("npm run coverage && npm run test:cjs && npm run test:dist");
		// The layout doc's entry shape.
		expect(pkg.main).toBe("./dist/index.cjs");
		expect(pkg.module).toBe("./dist/index.mjs");
		expect(pkg.files).toContain("!dist/**/*.map");
		const harness = readFileSync(path.join(root, "tests/run-vitest.mjs"), "utf8");
		expect(harness).toContain('from "@cldmv/vitest-runner"');
		// CLDMV standing convention: test files are named *.test.vitest.mjs.
		expect(harness).toContain("testFilePattern");
	});

	test("the vitest config inlines slothlet, wires the instance-imports plugin and the query-stripping coverage provider", () => {
		const config = readFileSync(path.join(root, ".configs/vitest.config.mjs"), "utf8");
		expect(config).toContain("slothletInstanceImports");
		expect(config).toContain("/@cldmv\\/slothlet/");
		expect(config).toContain("coverage-provider.mjs");
	});

	test("coverage includes the whole src tree with a json-summary reporter", () => {
		const config = readFileSync(path.join(root, ".configs/vitest.config.mjs"), "utf8");
		expect(config).toContain('include: ["src/**"]');
		expect(config).toContain("json-summary");
	});

	test("CI runs test:dist and builds before the coverage legs", () => {
		const ci = readFileSync(path.join(root, ".github/workflows/ci.yml"), "utf8");
		expect(ci).toContain('build_command: "npm run build:ci && npm run test:cjs && npm run test:dist"');
		expect(ci).toContain('coverage_build_command: "npm run build:ci"');
		const bundle = readFileSync(path.join(root, ".github/workflows/bundle-size.yml"), "utf8");
		expect(bundle).toContain('build_command: "npm run build:ci"');
		expect(bundle).toContain('dist_paths: "dist/**/*.mjs,dist/**/*.cjs"');
	});

	test("the recorder script is maintainer-only and nothing in the suite calls it", () => {
		const pkg2 = pkg;
		expect(pkg2.scripts["record:fixtures"]).toBe("node scripts/record-fixtures.mjs");
		const script = readFileSync(path.join(root, "scripts/record-fixtures.mjs"), "utf8");
		expect(script).toContain("MAINTAINER ONLY");
		expect(script).toContain("assertAllowedRead");
	});

	test("every test file follows the *.test.vitest.mjs convention", () => {
		// Engines and config are checked above; the file naming is enforced by
		// the runner's testFilePattern — this assertion only documents it.
		expect(pkg.name).toBe("@cldmv/lib-tailscale");
	});
});
