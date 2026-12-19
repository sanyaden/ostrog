// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, BASE } from "./App";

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

const up = {
  "/healthz": { status: 200, body: { status: "ok" } },
  "/readyz": { status: 200, body: { status: "ready", policies: "v7", objects: 12, audit: "postgres" } },
};

beforeEach(() => {
  window.localStorage.clear();
  window.history.replaceState(null, "", BASE);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("interface", () => {
  it("shows the Ostrog logo with its name", async () => {
    answer(up);
    render(<App />);
    const home = screen.getByRole("link", { name: "Ostrog" });
    expect(home.querySelector("svg.logo path")).toBeTruthy();
    await screen.findByText("v7");
  });

  it("offers nothing that is not built: no navigation, no placeholder pages", async () => {
    answer(up);
    render(<App />);
    await screen.findByText("v7");
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(screen.getAllByRole("link")).toHaveLength(1);
  });

  it("switches between Ukrainian and English and remembers the choice", async () => {
    answer(up);
    const { unmount } = render(<App />);
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "en" } });
    expect(screen.getByRole("heading", { name: "Service state" })).toBeTruthy();
    expect(document.documentElement.lang).toBe("en");
    unmount();
    render(<App />);
    expect(screen.getByRole("heading", { name: "Service state" })).toBeTruthy();
    await screen.findByText("v7");
  });

  it("answers an unknown address with a not-found page that leads back", async () => {
    answer(up);
    window.history.replaceState(null, "", BASE + "nope");
    render(<App />);
    expect(screen.getByRole("heading", { name: "Такої сторінки немає" })).toBeTruthy();
    fireEvent.click(screen.getByRole("link", { name: "До стану сервісу" }));
    expect(window.location.pathname).toBe(BASE);
    await screen.findByText("v7");
  });
});

describe("Self-contained and closed by default", () => {
  it("Scenario: API unreachable - shows an error, not an empty result", async () => {
    answer({ "/healthz": "down" });
    render(<App />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Це помилка, а не порожній результат");
    expect(screen.queryByRole("definition")).toBeNull();
  });

  it("shows a refused request as an error with its status", async () => {
    answer({ "/healthz": { status: 200, body: { status: "ok" } }, "/readyz": { status: 500, body: {} } });
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toContain("500");
  });

  it("shows the service state when it answers", async () => {
    answer(up);
    render(<App />);
    await waitFor(() => expect(screen.getByText("Готовий до роботи")).toBeTruthy());
    expect(screen.getByText("v7")).toBeTruthy();
    expect(screen.getByText("12")).toBeTruthy();
    expect(screen.getByText("postgres")).toBeTruthy();
  });

  it("shows 'not ready' as an answer, not as an error", async () => {
    answer({ "/healthz": { status: 200, body: { status: "ok" } }, "/readyz": { status: 503, body: { status: "audit log unavailable" } } });
    render(<App />);
    await waitFor(() => expect(screen.getByText("Не готовий")).toBeTruthy());
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
