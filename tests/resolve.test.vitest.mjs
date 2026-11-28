/**
 *
 *	@Project: @cldmv/lib-tailscale
 *	@Filename: tests/resolve.test.vitest.mjs
 *	@Date: 2026-11-28T15:07:58-08:00 (1795907278)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-11-28T15:11:33-08:00 (1795907493)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

import { describe, expect, test } from "vitest";
import * as byName from "@cldmv/lib-tailscale";

/**
 * @fileoverview The resolve test guards the `<pkg>-dev` condition switch
 * (docs/conventions/package-layout.md): the package imported by name must be
 * the SAME module the suite is otherwise exercising — `../src/index.mjs` when
 * the condition is on (the default here), `../dist/index.mjs` in `--mode=dist`
 * (the `test:dist` build).
 */

describe("the package-name import resolves to the entry the suite is running against", () => {
	test("by-name import matches the source entry in source mode, the dist entry in dist mode", async () => {
		const expected = import.meta.env.MODE === "dist" ? await import("../dist/index.mjs") : await import("../src/index.mjs");
		expect(byName.createTailscale).toBe(expected.createTailscale);
		expect(byName.default).toBe(expected.default);
	});
});
