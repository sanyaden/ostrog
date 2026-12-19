// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, BASE, SECTIONS } from "./App";

function answer(routes: Record<string, { status: number; body: unknown } | "down">) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string) => {
      const r = routes[path];
      if (r === undefined || r === "down") throw new TypeError("network");
      return new Response(JSON.stringify(r.body), { status: r.status });
    }),
  );
}

beforeEach(() => {
  window.localStorage.clear();
  window.history.replaceState(null, "", BASE);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("skeleton", () => {
  it("shows the Ostrog logo with its name and every section of the first version", () => {
    render(<App />);
    const home = screen.getByRole("link", { name: "Ostrog" });
    expect(home.querySelector("svg.logo path")).toBeTruthy();
    expect(screen.getAllByRole("listitem")).toHaveLength(SECTIONS.length);
    expect(screen.getByRole("link", { name: "Пошук" }).getAttribute("aria-current")).toBe("page");
  });

  it("says plainly that a section is not built yet", () => {
    render(<App />);
    fireEvent.click(screen.getByRole("link", { name: "Аудит" }));
    expect(window.location.pathname).toBe(BASE + "audit");
    expect(screen.getByRole("heading", { name: "Аудит" })).toBeTruthy();
    expect(screen.getByText("Розділ ще не зроблено")).toBeTruthy();
  });

  it("switches between Ukrainian and English and remembers the choice", () => {
    const { unmount } = render(<App />);
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "en" } });
    expect(screen.getByRole("link", { name: "Review queue" })).toBeTruthy();
    expect(document.documentElement.lang).toBe("en");
    unmount();
    render(<App />);
    expect(screen.getByRole("link", { name: "Search" })).toBeTruthy();
  });

  it("answers an unknown address with a not-found page", () => {
    window.history.replaceState(null, "", BASE + "nope");
    render(<App />);
    expect(screen.getByRole("heading", { name: "Такої сторінки немає" })).toBeTruthy();
  });
});

describe("Self-contained and closed by default", () => {
  it("Scenario: API unreachable - shows an error, not an empty result", async () => {
    answer({ "/healthz": "down" });
    window.history.replaceState(null, "", BASE + "state");
    render(<App />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Це помилка, а не порожній результат");
    expect(screen.queryByRole("definition")).toBeNull();
  });

  it("shows a refused request as an error with its status", async () => {
    answer({ "/healthz": { status: 200, body: { status: "ok" } }, "/readyz": { status: 500, body: {} } });
    window.history.replaceState(null, "", BASE + "state");
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toContain("500");
  });

  it("shows the service state when it answers", async () => {
    answer({
      "/healthz": { status: 200, body: { status: "ok" } },
      "/readyz": { status: 200, body: { status: "ready", policies: "v7", objects: 12, audit: "postgres" } },
    });
    window.history.replaceState(null, "", BASE + "state");
    render(<App />);
    await waitFor(() => expect(screen.getByText("Готовий до роботи")).toBeTruthy());
    expect(screen.getByText("v7")).toBeTruthy();
    expect(screen.getByText("12")).toBeTruthy();
    expect(screen.getByText("postgres")).toBeTruthy();
  });

  it("shows 'not ready' as an answer, not as an error", async () => {
    answer({ "/healthz": { status: 200, body: { status: "ok" } }, "/readyz": { status: 503, body: { status: "audit log unavailable" } } });
    window.history.replaceState(null, "", BASE + "state");
    render(<App />);
    await waitFor(() => expect(screen.getByText("Не готовий")).toBeTruthy());
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
