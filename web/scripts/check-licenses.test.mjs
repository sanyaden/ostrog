// @vitest-environment node
// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { problems } from "./check-licenses.mjs";

const notice = "This product bundles:\n  react 19 (MIT)\n  left-pad 1 (WTFPL)\n";

describe("Own code only", () => {
  it("Scenario: Dependency with another licence - the check fails", () => {
    const found = problems(new Map([["left-pad", { version: "1", license: "WTFPL" }]]), notice);
    expect(found).toEqual(['left-pad: licence "WTFPL" is not on the allowed list']);
  });

  it("passes a listed dependency under an allowed licence", () => {
    expect(problems(new Map([["react", { version: "19", license: "MIT" }]]), notice)).toEqual([]);
  });

  it("fails a dependency that NOTICE does not list", () => {
    expect(problems(new Map([["scheduler", { version: "0", license: "MIT" }]]), notice)).toEqual([
      "scheduler: not listed in NOTICE",
    ]);
  });
});
