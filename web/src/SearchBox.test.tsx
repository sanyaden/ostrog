// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { SearchBox } from "./SearchBox";

// Without act() React works as in a browser: what follows a render comes a moment later.
beforeEach(() => vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", false));
afterEach(() => vi.unstubAllGlobals());

function type(input: HTMLInputElement, text: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(input, text);
  input.dispatchEvent(new Event("input", { bubbles: true }));
}
const soon = () => new Promise((r) => setTimeout(r, 30));

it("keeps what is typed the moment the box appears, and follows the address later", async () => {
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  const box = (text: string) => <SearchBox text={text} t={(k) => k} onSearch={() => {}} />;
  const typed = new Promise<void>((done) => {
    const seen = new MutationObserver(() => {
      const input = host.querySelector("input");
      if (!input) return;
      seen.disconnect();
      type(input, "people");
      done();
    });
    seen.observe(host, { childList: true, subtree: true });
  });
  root.render(box(""));
  await typed;
  await soon();
  expect(host.querySelector("input")?.value).toBe("people");
  root.render(box("orders"));
  await soon();
  expect(host.querySelector("input")?.value).toBe("orders");
  root.unmount();
  host.remove();
});
