// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, BASE } from "./App";

let calls: { path: string; method: string; headers: Record<string, string> }[] = [];

function answer(routes: Record<string, { status: number; body: unknown } | "down">) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init?: RequestInit) => {
      calls.push({ path, method: init?.method ?? "GET", headers: (init?.headers ?? {}) as Record<string, string> });
      const r = routes[path];
      if (r === undefined || r === "down") throw new TypeError("network");
      return new Response(r.status === 204 ? null : JSON.stringify(r.body), { status: r.status });
    }),
  );
}

const up = {
  "/healthz": { status: 200, body: { status: "ok" } },
  "/readyz": { status: 200, body: { status: "ready", policies: "v7", objects: 12, audit: "postgres" } },
  "/v1/session": { status: 200, body: { sign_in: false } },
};

beforeEach(() => {
  calls = [];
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

describe("Sign-in goes through the identity provider", () => {
  it("Scenario: No provider configured - offers no sign-in", async () => {
    answer(up);
    render(<App />);
    await screen.findByText("v7");
    expect(screen.queryByText("Увійти")).toBeNull();
    expect(screen.queryByText("Вийти")).toBeNull();
  });

  it("Scenario: Starting sign-in - the link leaves for the service and names the page to come back to", async () => {
    answer({ ...up, "/v1/session": { status: 200, body: { sign_in: true } } });
    render(<App />);
    const link = await screen.findByRole("link", { name: "Увійти" });
    expect(link.getAttribute("href")).toBe("/ui/auth/login?return=%2Fui%2F");
  });

  it("Scenario: Signed in - shows the person, their groups and a way out", async () => {
    answer({ ...up, "/v1/session": { status: 200, body: { sign_in: true, user: "alice", groups: ["staff", "security"], csrf: "c-1" } } });
    render(<App />);
    expect(await screen.findByText("alice")).toBeTruthy();
    expect(screen.getByText("Групи: staff, security")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Вийти" })).toBeTruthy();
    expect(screen.queryByText("Увійти")).toBeNull();
  });

  it("shows a person created at first sign-in as having no groups", async () => {
    answer({ ...up, "/v1/session": { status: 200, body: { sign_in: true, user: "mallory", groups: [], csrf: "c-1" } } });
    render(<App />);
    expect(await screen.findByText("Без груп")).toBeTruthy();
  });

  it("Scenario: Sign-out - asks the service with the session's value, then shows the way in again", async () => {
    const routes: Record<string, { status: number; body: unknown }> = {
      ...up,
      "/v1/session": { status: 200, body: { sign_in: true, user: "alice", groups: [], csrf: "c-1" } },
      "/ui/auth/logout": { status: 204, body: null },
    };
    answer(routes);
    render(<App />);
    const out = await screen.findByRole("button", { name: "Вийти" });
    routes["/v1/session"] = { status: 200, body: { sign_in: true } };
    fireEvent.click(out);
    await screen.findByRole("link", { name: "Увійти" });
    const call = calls.find((c) => c.path === "/ui/auth/logout");
    expect(call?.method).toBe("POST");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-1");
  });

  it("says so when sign-out fails, and keeps showing the person", async () => {
    answer({ ...up, "/v1/session": { status: 200, body: { sign_in: true, user: "alice", groups: [], csrf: "c-1" } }, "/ui/auth/logout": { status: 403, body: {} } });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Вийти" }));
    expect((await screen.findByText("Не вдалося вийти. Сесія ще діє.")).getAttribute("role")).toBe("alert");
    expect(screen.getByText("alice")).toBeTruthy();
  });

  it("says so when it cannot find out whether the person is signed in", async () => {
    answer({ "/healthz": up["/healthz"], "/readyz": up["/readyz"] });
    render(<App />);
    expect(await screen.findByText("Не вдалося дізнатися, чи ви увійшли.")).toBeTruthy();
  });

  it("keeps no token and no session value in the browser's storage", async () => {
    answer({ ...up, "/v1/session": { status: 200, body: { sign_in: true, user: "alice", groups: [], csrf: "c-1" } } });
    render(<App />);
    await screen.findByText("alice");
    expect(JSON.stringify({ ...window.localStorage })).not.toContain("c-1");
    expect(window.sessionStorage.length).toBe(0);
    expect(document.cookie).toBe("");
  });

  it.each([
    ["state", "Цей вхід почали не в цьому браузері"],
    ["provider", "Провайдер входу відмовив"],
    ["token", "не пройшла перевірку"],
    ["person", "не має вас серед активних користувачів"],
    ["<script>", "відмову там зафіксовано"],
  ])("Scenario: a refused sign-in says why (%s)", async (reason, text) => {
    answer({ ...up, "/v1/session": { status: 200, body: { sign_in: true } } });
    window.history.replaceState(null, "", BASE + "sign-in-refused?reason=" + encodeURIComponent(reason));
    render(<App />);
    expect(screen.getByRole("heading", { name: "Увійти не вдалося" })).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain(text);
    expect(screen.getByRole("link", { name: "Спробувати ще раз" }).getAttribute("href")).toBe("/ui/auth/login?return=%2Fui%2F");
  });
});
