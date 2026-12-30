// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, BASE, initial } from "./App";

let calls: { path: string; method: string; headers: Record<string, string>; body: string }[] = [];

function answer(routes: Record<string, { status: number; body: unknown } | "down">) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init?: RequestInit) => {
      calls.push({ path, method: init?.method ?? "GET", headers: (init?.headers ?? {}) as Record<string, string>, body: typeof init?.body === "string" ? init.body : "" });
      const r = routes[path] ?? routes[path.split("?")[0]];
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

describe("Layout", () => {
  const everyone = { status: 200, body: { sign_in: true, user: "user:alice", groups: ["analysts", "security", "operators"], csrf: "c-1", security: true, operator: true } };

  it("keeps the navigation beside the page, in named groups, and marks the open section", async () => {
    answer({ ...up, "/v1/session": everyone, "/v1/uploads/config": { status: 200, body: { enabled: false } } });
    render(<App />);
    const nav = await screen.findByRole("navigation", { name: "Розділи" });
    expect(nav.closest("aside")).toBeTruthy();
    expect(within(nav).getByText("Дані")).toBeTruthy();
    expect(within(nav).getByText("Керування доступом")).toBeTruthy();
    expect(within(nav).getByText("Система")).toBeTruthy();
    expect(within(nav).getAllByRole("link").map((a) => a.textContent)).toEqual(["Головна", "Каталог", "Схеми", "Описи", "Права доступу", "Пояснення доступу", "Нерозібране", "Перевірка", "Аудит", "Операції", "Стан сервісу"]);
    for (const a of within(nav).getAllByRole("link")) expect(a.querySelector("svg.icon")).toBeTruthy();
    expect(within(nav).getByRole("link", { name: "Головна" }).getAttribute("aria-current")).toBe("page");
    expect(within(nav).getByRole("link", { name: "Каталог" }).getAttribute("aria-current")).toBeNull();
  });

  it("names the groups of the navigation in English too", async () => {
    answer({ ...up, "/v1/session": everyone, "/v1/uploads/config": { status: 200, body: { enabled: false } } });
    window.localStorage.setItem("ostrog.lang", "en");
    render(<App />);
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "en" } });
    const nav = await screen.findByRole("navigation", { name: "Sections" });
    expect(within(nav).getByText("Data")).toBeTruthy();
    expect(within(nav).getByText("Governance")).toBeTruthy();
    expect(within(nav).getByText("System")).toBeTruthy();
  });

  it("shows who is signed in in the top bar, with a mark made from the name", async () => {
    answer({ ...up, "/v1/session": everyone, "/v1/uploads/config": { status: 200, body: { enabled: false } } });
    render(<App />);
    const who = await screen.findByText("user:alice");
    expect(who.closest("header")).toBeTruthy();
    expect(who.closest(".account")?.querySelector(".avatar")?.textContent).toBe("A");
    expect(initial("sp:svc-etl")).toBe("S");
    expect(initial("олена")).toBe("О");
    expect(initial("")).toBe("?");
  });

  it("shows the state of the service as tiles, with the readiness as a badge", async () => {
    answer(up);
    render(<App />);
    const ready = await screen.findByText("Готовий до роботи");
    expect(ready.className).toBe("badge ok");
    expect(screen.getByText("v7").closest(".stat")).toBeTruthy();
  });
});

describe("Tabs on an object's page", () => {
  it("opens on the overview and offers only the tabs the person may use", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned } });
    const tabs = within(await screen.findByRole("tablist", { name: "Розділи об'єкта" })).getAllByRole("tab");
    expect(tabs.map((b) => b.textContent)).toEqual(["Огляд", "Доступ", "Запити на зміни", "Історія версій"]);
    expect(tabs.map((b) => b.getAttribute("aria-selected"))).toEqual(["true", "false", "false", "false"]);
    expect(screen.getByRole("tabpanel", { name: "Огляд" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Колонки" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Зберегти" })).toBeNull();
  });

  it("leaves out the editing and history tabs when the service offers neither", async () => {
    openOrders({ [ORDERS]: { status: 200, body: { ...reader, actions: [] } } });
    const tabs = within(await screen.findByRole("tablist")).getAllByRole("tab");
    expect(tabs.map((b) => b.textContent)).toEqual(["Огляд", "Доступ", "Запити на зміни"]);
  });

  it("moves between the tabs with the arrow keys and shows one panel at a time", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned } });
    const list = await screen.findByRole("tablist");
    fireEvent.keyDown(list, { key: "ArrowRight" });
    expect(screen.getByRole("tab", { name: "Доступ" }).getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(screen.getByRole("tab", { name: "Доступ" }));
    expect(screen.queryByRole("heading", { name: "Колонки" })).toBeNull();
    fireEvent.keyDown(list, { key: "ArrowLeft" });
    fireEvent.keyDown(list, { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: "Історія версій" }).getAttribute("aria-selected")).toBe("true");
    fireEvent.keyDown(list, { key: "a" });
    expect(screen.getByRole("tab", { name: "Історія версій" }).getAttribute("aria-selected")).toBe("true");
  });

  it("shows the class, the tags and the reading right as badges", async () => {
    openOrders({ [ORDERS]: { status: 200, body: orders } });
    expect((await screen.findByText("domain=sales")).className).toBe("badge tag");
    expect(screen.getByText("дозволено, частину рядків приховано політикою").className).toContain("badge ok");
    expect(screen.getByText("значення замасковано").className).toBe("badge warn");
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

const alice = { status: 200, body: { sign_in: true, user: "alice", groups: ["staff"], csrf: "c-1" } };
const found = {
  total: 2,
  offset: 0,
  items: [
    { name: "tpch.tiny.customer", type: "table", data_class: "internal", owner: "user:alice", comment: "Customers", tags: { domain: "sales" }, readable: true },
    { name: "tpch.tiny.orders", data_class: "internal", readable: false },
  ],
  types: [{ value: "table", count: 1 }, { value: "", count: 1 }],
  classes: [{ value: "internal", count: 2 }, { value: "public", count: 3 }],
  tags: [{ value: "domain=sales", count: 1 }],
  owners: [{ value: "user:alice", count: 2 }],
};

function catalogCalls(): string[] {
  return calls.filter((c) => c.path.startsWith("/v1/catalog/search")).map((c) => c.path);
}

describe("Catalog", () => {
  it("offers the catalog only to a signed-in person", async () => {
    answer({ ...up, "/v1/session": alice, "/v1/catalog/search": { status: 200, body: found } });
    render(<App />);
    const nav = await screen.findByRole("navigation");
    expect(nav.textContent).toContain("Каталог");
    fireEvent.click(screen.getByRole("link", { name: "Каталог" }));
    expect(window.location.pathname).toBe(BASE + "catalog");
    expect(await screen.findByRole("link", { name: "tpch.tiny.customer" })).toBeTruthy();
  });

  it("asks a person who is not signed in to sign in, and asks the service for nothing", async () => {
    answer({ ...up, "/v1/session": { status: 200, body: { sign_in: true } } });
    window.history.replaceState(null, "", BASE + "catalog");
    render(<App />);
    expect(await screen.findByText(/спершу увійдіть/)).toBeTruthy();
    expect(screen.getAllByRole("link", { name: "Увійти" }).some((a) => a.getAttribute("href") === "/ui/auth/login?return=%2Fui%2Fcatalog")).toBe(true);
    expect(catalogCalls()).toHaveLength(0);
  });

  it("has no catalog page when sign-in is not configured", async () => {
    answer(up);
    window.history.replaceState(null, "", BASE + "catalog");
    render(<App />);
    await waitFor(() => expect(calls.some((c) => c.path === "/v1/session")).toBe(true));
    expect(screen.getByRole("heading", { name: "Такої сторінки немає" })).toBeTruthy();
    expect(catalogCalls()).toHaveLength(0);
  });

  it("Requirement: Search filters carry counts - shows each value with its count", async () => {
    answer({ ...up, "/v1/session": alice, "/v1/catalog/search": { status: 200, body: found } });
    window.history.replaceState(null, "", BASE + "catalog");
    render(<App />);
    expect(await screen.findByText("Знайдено об'єктів: 2")).toBeTruthy();
    const publicBox = screen.getByRole("checkbox", { name: /public/ });
    expect(publicBox.closest("label")?.textContent).toBe("public3");
    expect(screen.getByRole("checkbox", { name: /domain=sales/ }).closest("label")?.textContent).toBe("domain=sales1");
    expect(screen.getByRole("checkbox", { name: /не вказано/ })).toBeTruthy();
    const row = screen.getByRole("article", { name: "tpch.tiny.orders" });
    expect(row.textContent).toContain("немає доступу");
    expect(screen.getByRole("article", { name: "tpch.tiny.customer" }).textContent).toContain("дозволено");
  });

  it("Scenario: Filters combine - a picked value goes to the service and into the address", async () => {
    answer({ ...up, "/v1/session": alice, "/v1/catalog/search": { status: 200, body: found } });
    window.history.replaceState(null, "", BASE + "catalog");
    render(<App />);
    fireEvent.click(await screen.findByRole("checkbox", { name: /public/ }));
    await waitFor(() => expect(catalogCalls().at(-1)).toBe("/v1/catalog/search?class=public&limit=50"));
    expect(window.location.search).toBe("?class=public");
    fireEvent.click(await screen.findByRole("checkbox", { name: /user:alice/ }));
    await waitFor(() => expect(catalogCalls().at(-1)).toBe("/v1/catalog/search?class=public&owner=user%3Aalice&limit=50"));
    fireEvent.click(await screen.findByRole("button", { name: "Скинути фільтри" }));
    await waitFor(() => expect(catalogCalls().at(-1)).toBe("/v1/catalog/search?limit=50"));
    expect(window.location.search).toBe("");
  });

  it("searches by text and keeps the search in the address", async () => {
    answer({ ...up, "/v1/session": alice, "/v1/catalog/search": { status: 200, body: found } });
    window.history.replaceState(null, "", BASE + "catalog?tag=domain%3Dsales&offset=50");
    render(<App />);
    await waitFor(() => expect(catalogCalls()[0]).toBe("/v1/catalog/search?tag=domain%3Dsales&offset=50&limit=50"));
    fireEvent.change(await screen.findByRole("searchbox"), { target: { value: " customers " } });
    fireEvent.click(screen.getByRole("button", { name: "Знайти" }));
    await waitFor(() => expect(catalogCalls().at(-1)).toBe("/v1/catalog/search?q=customers&tag=domain%3Dsales&limit=50"));
    expect(window.location.search).toBe("?q=customers&tag=domain%3Dsales");
  });

  it("pages through a long result", async () => {
    const items = Array.from({ length: 50 }, (_, i) => ({ name: `main.web.t${i}`, data_class: "public", readable: true }));
    answer({ ...up, "/v1/session": alice, "/v1/catalog/search": { status: 200, body: { ...found, total: 120, items } } });
    window.history.replaceState(null, "", BASE + "catalog");
    render(<App />);
    expect(await screen.findByText("Показано 1–50 з 120")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Попередні" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Наступні" }));
    await waitFor(() => expect(catalogCalls().at(-1)).toBe("/v1/catalog/search?offset=50&limit=50"));
  });

  it("says so when nothing the person may see matches", async () => {
    answer({ ...up, "/v1/session": alice, "/v1/catalog/search": { status: 200, body: { total: 0, offset: 0, items: [], types: [], classes: [], tags: [], owners: [] } } });
    window.history.replaceState(null, "", BASE + "catalog");
    render(<App />);
    expect(await screen.findByText(/Немає об'єктів, які ви маєте право бачити/)).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("Scenario: API unreachable - a failed search is an error, not an empty catalog", async () => {
    answer({ ...up, "/v1/session": alice, "/v1/catalog/search": { status: 503, body: { error: "audit" } } });
    window.history.replaceState(null, "", BASE + "catalog");
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toContain("503");
    expect(screen.queryByText(/Знайдено об'єктів/)).toBeNull();
    expect(screen.queryByText(/Немає об'єктів/)).toBeNull();
  });

  it("treats an answer of the wrong shape as an error", async () => {
    answer({ ...up, "/v1/session": alice, "/v1/catalog/search": { status: 200, body: { total: 3 } } });
    window.history.replaceState(null, "", BASE + "catalog");
    render(<App />);
    expect(await screen.findByRole("alert")).toBeTruthy();
  });
});

const orders = {
  name: "tpch.tiny.orders",
  type: "table",
  data_class: "internal",
  owner: "user:alice",
  comment: "Customer orders",
  tags: { domain: "sales" },
  readable: true,
  row_filtered: true,
  columns: [
    { name: "orderkey", type: "bigint" },
    { name: "clerk", masked: true },
    { name: "comment", type: "varchar", tags: { pii: "name" } },
  ],
  classes: ["public", "internal", "personal", "confidential"],
  max_class: "personal",
  actions: [{ action: "change_class", allowed: true }],
};
const reader = {
  ...orders,
  row_filtered: false,
  actions: [
    { action: "edit_description", allowed: false, reason: "needs_modify" },
    { action: "change_tags", allowed: false, reason: "needs_modify" },
    { action: "change_class", allowed: false, reason: "needs_modify" },
    { action: "see_history", allowed: true },
  ],
};
const owned = {
  ...orders,
  tag_dictionary: { domain: ["reference", "sales"], tier: ["gold"] },
  actions: [
    { action: "edit_description", allowed: true },
    { action: "change_tags", allowed: true },
    { action: "change_class", allowed: true },
    { action: "see_history", allowed: true },
  ],
};
const history = {
  versions: [
    { number: "1.1", time: "2026-12-01T10:01:00Z", actor: "user:alice", changes: [{ field: "description", old: "Orders", new: "Customer orders" }, { field: "tag:domain", new: "sales" }] },
    { number: "2.0", time: "2026-12-02T09:00:00Z", actor: "user:dave", changes: [{ field: "data_class", old: "public", new: "internal" }] },
  ],
};
const ORDERS = "/v1/catalog/objects/tpch.tiny.orders";

/** Opens the object page. The routes returned are the live ones: a test may change them. */
function openOrders(routes: Record<string, { status: number; body: unknown }>) {
  const live: Record<string, { status: number; body: unknown }> = { ...up, "/v1/session": alice, [ORDERS + "/versions"]: { status: 200, body: { versions: [] } }, [ORDERS + "/requests"]: { status: 200, body: { requests: [] } }, ...routes };
  answer(live);
  window.history.replaceState(null, "", BASE + "catalog/tpch.tiny.orders");
  render(<App />);
  return live;
}

/** Opens one of the tabs on an object's page, once the object has arrived. */
async function tab(name: string) {
  // Editing is not a tab: a button in the head opens the forms in place.
  if (name === "Редагування") {
    fireEvent.click(await screen.findByRole("button", { name: "Редагувати" }));
    return;
  }
  fireEvent.click(await screen.findByRole("tab", { name }));
}

describe("Allowed actions per object", () => {
  it("opens an object from the catalog and leads back", async () => {
    answer({ ...up, "/v1/session": alice, "/v1/catalog/search": { status: 200, body: found }, [ORDERS]: { status: 200, body: orders } });
    window.history.replaceState(null, "", BASE + "catalog");
    render(<App />);
    fireEvent.click(await screen.findByRole("link", { name: "tpch.tiny.orders" }));
    expect(window.location.pathname).toBe(BASE + "catalog/tpch.tiny.orders");
    expect(await screen.findByText("Customer orders")).toBeTruthy();
    fireEvent.click(screen.getByRole("link", { name: "До каталогу" }));
    expect(window.location.pathname).toBe(BASE + "catalog");
  });

  it("shows what the object is, and masked columns by name only", async () => {
    openOrders({ [ORDERS]: { status: 200, body: orders } });
    // The heading shows before the object's answer arrives, so wait for the facts themselves.
    expect(await screen.findByText("user:alice")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "tpch.tiny.orders" })).toBeTruthy();
    expect(screen.getByText("domain=sales")).toBeTruthy();
    expect(screen.getByText("дозволено, частину рядків приховано політикою")).toBeTruthy();
    expect(screen.getByRole("row", { name: /clerk/ }).textContent).toBe("clerkзначення замасковано");
    expect(screen.getByRole("row", { name: /comment/ }).textContent).toContain("pii=name");
  });

  it("Scenario: Reader opens an object page - offers no change and says why", async () => {
    openOrders({ [ORDERS]: { status: 200, body: reader } });
    expect(await screen.findByText(/потрібне право MODIFY на цей об'єкт/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Редагувати" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Змінити клас" })).toBeNull();
    expect(screen.queryByRole("combobox", { name: "Новий клас даних" })).toBeNull();
  });

  it("Scenario: Owner opens their object - changes the class and sees the new one", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: orders }, "/v1/objects/class": { status: 200, body: { applied: true } } });
    await tab("Редагування");
    const pick = await screen.findByRole("combobox", { name: "Новий клас даних" });
    const save = screen.getByRole("button", { name: "Змінити клас" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    expect(screen.getByText("Найвищий клас для цієї схеми: personal.")).toBeTruthy();
    routes[ORDERS] = { status: 200, body: { ...orders, data_class: "personal" } };
    fireEvent.change(pick, { target: { value: "personal" } });
    fireEvent.click(save);
    expect(await screen.findByText("Клас змінено.")).toBeTruthy();
    const call = calls.find((c) => c.path === "/v1/objects/class");
    expect(call?.method).toBe("POST");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-1");
    expect(JSON.parse(call?.body ?? "{}")).toEqual({ object: "tpch.tiny.orders", class: "personal" });
    await waitFor(() => expect((screen.getByRole("combobox", { name: "Новий клас даних" }) as HTMLSelectElement).value).toBe("personal"));
  });

  it("says that lowering a class waits for security", async () => {
    openOrders({ [ORDERS]: { status: 200, body: orders }, "/v1/objects/class": { status: 202, body: { applied: false, waiting: [{ id: 1, status: "open", field: "data_class", approver: "security" }] } } });
    await tab("Редагування");
    fireEvent.change(await screen.findByRole("combobox", { name: "Новий клас даних" }), { target: { value: "public" } });
    fireEvent.click(screen.getByRole("button", { name: "Змінити клас" }));
    expect(await screen.findByText(/чекає на схвалення служби безпеки/)).toBeTruthy();
  });

  it("Scenario: Stale answer - a refused save says so and reloads the allowed actions", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: orders }, "/v1/objects/class": { status: 403, body: {} } });
    await tab("Редагування");
    fireEvent.change(await screen.findByRole("combobox", { name: "Новий клас даних" }), { target: { value: "personal" } });
    routes[ORDERS] = { status: 200, body: reader };
    fireEvent.click(screen.getByRole("button", { name: "Змінити клас" }));
    expect((await screen.findByText(/Змінити клас уже не можна/)).getAttribute("role")).toBe("alert");
    await waitFor(() => expect(screen.queryByRole("button", { name: "Змінити клас" })).toBeNull());
    expect(calls.filter((c) => c.path === ORDERS)).toHaveLength(2);
  });

  it("says so when the service does not accept the class", async () => {
    openOrders({ [ORDERS]: { status: 200, body: orders }, "/v1/objects/class": { status: 400, body: {} } });
    await tab("Редагування");
    fireEvent.change(await screen.findByRole("combobox", { name: "Новий клас даних" }), { target: { value: "confidential" } });
    fireEvent.click(screen.getByRole("button", { name: "Змінити клас" }));
    expect(await screen.findByText("Сервіс не прийняв цей клас для цього об'єкта.")).toBeTruthy();
  });

  it("shows a failed save as an error", async () => {
    openOrders({ [ORDERS]: { status: 200, body: orders }, "/v1/objects/class": { status: 503, body: {} } });
    await tab("Редагування");
    fireEvent.change(await screen.findByRole("combobox", { name: "Новий клас даних" }), { target: { value: "personal" } });
    fireEvent.click(screen.getByRole("button", { name: "Змінити клас" }));
    expect((await screen.findByRole("alert")).textContent).toContain("503");
  });

  it("Scenario: Object without BROWSE - the same page as for an object that does not exist", async () => {
    openOrders({ [ORDERS]: { status: 404, body: {} } });
    expect((await screen.findByRole("alert")).textContent).toBe("Такого об'єкта немає або ви не маєте права його бачити.");
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("shows another failure as an error, and an answer of the wrong shape too", async () => {
    openOrders({ [ORDERS]: { status: 200, body: { name: "tpch.tiny.orders" } } });
    expect(await screen.findByRole("alert")).toBeTruthy();
  });

  it("asks a person who is not signed in to sign in and come back to the object", async () => {
    answer({ ...up, "/v1/session": { status: 200, body: { sign_in: true } } });
    window.history.replaceState(null, "", BASE + "catalog/tpch.tiny.orders");
    render(<App />);
    await screen.findByText(/спершу увійдіть/);
    expect(screen.getAllByRole("link", { name: "Увійти" }).some((a) => a.getAttribute("href") === "/ui/auth/login?return=%2Fui%2Fcatalog%2Ftpch.tiny.orders")).toBe(true);
    expect(calls.some((c) => c.path.startsWith("/v1/catalog"))).toBe(false);
  });
});

describe("Editing a description and tags", () => {
  it("offers the form to a person who may edit, with tags from the dictionary only", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned } });
    await tab("Редагування");
    const text = (await screen.findByRole("textbox", { name: "Опис" })) as HTMLTextAreaElement;
    expect(text.value).toBe("Customer orders");
    const domain = screen.getByRole("combobox", { name: "тег domain" }) as HTMLSelectElement;
    expect(domain.value).toBe("sales");
    expect(Array.from(domain.options).map((o) => o.value)).toEqual(["", "reference", "sales"]);
    expect((screen.getByRole("combobox", { name: "тег tier" }) as HTMLSelectElement).value).toBe("");
  });

  it("saves the description and tags and says that a version was added", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: owned }, "/v1/objects/edit": { status: 200, body: { changed: true } } });
    await tab("Редагування");
    fireEvent.change(await screen.findByRole("textbox", { name: "Опис" }), { target: { value: "Orders of customers" } });
    fireEvent.change(screen.getByRole("combobox", { name: "тег domain" }), { target: { value: "" } });
    fireEvent.change(screen.getByRole("combobox", { name: "тег tier" }), { target: { value: "gold" } });
    routes[ORDERS] = { status: 200, body: { ...owned, comment: "Orders of customers", tags: { tier: "gold" } } };
    fireEvent.click(screen.getByRole("button", { name: "Зберегти" }));
    await waitFor(() => expect(calls.some((c) => c.path === "/v1/objects/edit")).toBe(true));
    const call = calls.find((c) => c.path === "/v1/objects/edit");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-1");
    expect(JSON.parse(call?.body ?? "{}")).toEqual({ object: "tpch.tiny.orders", description: "Orders of customers", tags: { tier: "gold" } });
    await waitFor(() => expect((screen.getByRole("textbox", { name: "Опис" }) as HTMLTextAreaElement).value).toBe("Orders of customers"));
    // The history is read when its tab opens, so it shows the version this save added.
    await tab("Історія версій");
    await waitFor(() => expect(calls.filter((c) => c.path === ORDERS + "/versions").length).toBeGreaterThan(0));
  });

  it("Scenario: Nothing changed - says that there is no new version", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned }, "/v1/objects/edit": { status: 200, body: { changed: false } } });
    await tab("Редагування");
    fireEvent.click(await screen.findByRole("button", { name: "Зберегти" }));
    expect(await screen.findByText("Нічого не змінилося, тож нової версії немає.")).toBeTruthy();
  });

  it("Scenario: No MODIFY - a reader gets no form, and a stale page is told so", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: owned }, "/v1/objects/edit": { status: 403, body: {} } });
    await tab("Редагування");
    const save = await screen.findByRole("button", { name: "Зберегти" });
    routes[ORDERS] = { status: 200, body: reader };
    fireEvent.click(save);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Зберегти" })).toBeNull());
    expect(screen.getByText("Щоб змінити опис і теги, потрібне право MODIFY на цей об'єкт.")).toBeTruthy();
  });

  it("Scenario: Tag outside the dictionary - a save the service does not accept says so", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned }, "/v1/objects/edit": { status: 400, body: {} } });
    await tab("Редагування");
    fireEvent.click(await screen.findByRole("button", { name: "Зберегти" }));
    expect((await screen.findByText("Сервіс не прийняв ці зміни.")).getAttribute("role")).toBe("alert");
  });

  it("shows a save that failed as an error", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned }, "/v1/objects/edit": { status: 503, body: {} } });
    await tab("Редагування");
    fireEvent.click(await screen.findByRole("button", { name: "Зберегти" }));
    expect((await screen.findByRole("alert")).textContent).toContain("503");
  });
});

describe("Version history of an object", () => {
  it("says so when nothing was changed yet", async () => {
    openOrders({ [ORDERS]: { status: 200, body: reader } });
    await tab("Історія версій");
    expect(await screen.findByText("Змін ще не було: діє початковий стан, версія 1.0.")).toBeTruthy();
  });

  it("lists the versions, newest first, with who changed what", async () => {
    openOrders({ [ORDERS]: { status: 200, body: reader }, [ORDERS + "/versions"]: { status: 200, body: history } });
    await tab("Історія версій");
    const first = await screen.findByRole("row", { name: /^2\.0/ });
    expect(first.textContent).toContain("user:dave");
    expect(first.textContent).toContain("клас даних: «public» → «internal»");
    const second = screen.getByRole("row", { name: /^1\.1/ });
    expect(second.textContent).toContain("опис: «Orders» → «Customer orders»");
    expect(second.textContent).toContain("тег domain: додано «sales»");
    const rows = screen.getAllByRole("row").map((r) => r.textContent ?? "");
    expect(rows.findIndex((r) => r.startsWith("2.0"))).toBeLessThan(rows.findIndex((r) => r.startsWith("1.1")));
  });

  it("Scenario: Compare - asks the service for two versions and lists each differing field once", async () => {
    openOrders({
      [ORDERS]: { status: 200, body: reader },
      [ORDERS + "/versions"]: { status: 200, body: history },
      [ORDERS + "/versions/compare"]: { status: 200, body: { changes: [{ field: "tag:domain", old: "sales" }, { field: "data_class", old: "public", new: "internal" }] } },
    });
    await tab("Історія версій");
    const from = (await screen.findByRole("combobox", { name: "Від версії" })) as HTMLSelectElement;
    expect(from.value).toBe("1.0");
    expect((screen.getByRole("combobox", { name: "До версії" }) as HTMLSelectElement).value).toBe("2.0");
    fireEvent.change(from, { target: { value: "1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Показати відмінності" }));
    expect(await screen.findByText("тег domain: прибрано «sales»")).toBeTruthy();
    expect(calls.some((c) => c.path === ORDERS + "/versions/compare?from=1.1&to=2.0")).toBe(true);
  });

  it("says so when two versions do not differ", async () => {
    openOrders({ [ORDERS]: { status: 200, body: reader }, [ORDERS + "/versions"]: { status: 200, body: history }, [ORDERS + "/versions/compare"]: { status: 200, body: { changes: [] } } });
    await tab("Історія версій");
    fireEvent.click(await screen.findByRole("button", { name: "Показати відмінності" }));
    expect(await screen.findByText("Ці версії не відрізняються.")).toBeTruthy();
  });

  it("shows a history that cannot be read as an error, not as an empty history", async () => {
    openOrders({ [ORDERS]: { status: 200, body: reader }, [ORDERS + "/versions"]: { status: 503, body: {} } });
    await tab("Історія версій");
    expect((await screen.findByRole("alert")).textContent).toContain("503");
    expect(screen.queryByText(/Змін ще не було/)).toBeNull();
  });

  it("has no way to change or remove a version", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned }, [ORDERS + "/versions"]: { status: 200, body: history } });
    await tab("Історія версій");
    const section = (await screen.findByRole("heading", { name: "Історія версій" })).closest("section") as HTMLElement;
    await screen.findByRole("row", { name: /^2\.0/ });
    expect(Array.from(section.querySelectorAll("button")).map((b) => b.textContent)).toEqual(["Показати відмінності"]);
  });
});

const asker = { ...reader, tag_dictionary: { domain: ["reference", "sales"] }, actions: [...reader.actions, { action: "request_change", allowed: true }] };
const pending = { id: 7, object: "tpch.tiny.orders", field: "description", value: "Orders of customers", base: "Customer orders", current: "Customer orders", reason: "Clearer", requester: "user:bob", assignee: "user:alice", approver: "owner", may_decide: true, status: "open", created: "2026-12-03T09:00:00Z" };
const mine = { ...pending, requester: "user:alice", may_decide: false, may_withdraw: true };
const REQUESTS = ORDERS + "/requests";

describe("Change requests", () => {
  it("Scenario: Reader requests a change - sends the field, the value and the reason", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: asker }, "/v1/requests": { status: 201, body: mine } });
    await tab("Запити на зміни");
    const form = await screen.findByRole("form", { name: "Новий запит на зміну" });
    expect(await screen.findByText("Запитів на зміни цього об'єкта ще не було.")).toBeTruthy();
    fireEvent.change(within(form).getByRole("textbox", { name: "Нове значення" }), { target: { value: "Orders of customers" } });
    fireEvent.change(within(form).getByRole("textbox", { name: "Навіщо" }), { target: { value: "Clearer" } });
    routes[REQUESTS] = { status: 200, body: { requests: [mine] } };
    fireEvent.click(within(form).getByRole("button", { name: "Надіслати запит" }));
    expect(await screen.findByText(/Запит надіслано/)).toBeTruthy();
    const call = calls.find((c) => c.path === "/v1/requests");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-1");
    expect(JSON.parse(call?.body ?? "{}")).toEqual({ object: "tpch.tiny.orders", field: "description", value: "Orders of customers", reason: "Clearer" });
    // Their own request: they may withdraw it, and nothing offers to approve it.
    const row = await screen.findByRole("row", { name: /^7/ });
    expect(row.textContent).toContain("опис: «Customer orders» → «Orders of customers»");
    expect(row.textContent).toContain("Має схвалити: власник об'єкта (user:alice)");
    expect(within(row).getByRole("button", { name: "Відкликати" })).toBeTruthy();
    expect(within(row).queryByRole("button", { name: "Схвалити" })).toBeNull();
  });

  it("proposes a tag from the dictionary, or its removal", async () => {
    openOrders({ [ORDERS]: { status: 200, body: asker }, "/v1/requests": { status: 201, body: pending } });
    await tab("Запити на зміни");
    const form = await screen.findByRole("form", { name: "Новий запит на зміну" });
    fireEvent.change(within(form).getByRole("combobox", { name: "Що змінити" }), { target: { value: "tag:domain" } });
    const value = within(form).getByRole("combobox", { name: "Нове значення" });
    expect(Array.from(value.querySelectorAll("option")).map((o) => o.textContent)).toEqual(["без тегу", "reference", "sales"]);
    fireEvent.change(value, { target: { value: "reference" } });
    fireEvent.change(within(form).getByRole("textbox", { name: "Навіщо" }), { target: { value: "It is reference data" } });
    fireEvent.click(within(form).getByRole("button", { name: "Надіслати запит" }));
    await screen.findByText(/Запит надіслано/);
    expect(JSON.parse(calls.find((c) => c.path === "/v1/requests")?.body ?? "{}")).toEqual({ object: "tpch.tiny.orders", field: "tag:domain", value: "reference", reason: "It is reference data" });
  });

  it("offers no request form to someone who may edit directly", async () => {
    openOrders({ [ORDERS]: { status: 200, body: { ...owned, actions: [...owned.actions, { action: "request_change", allowed: false, reason: "edit_directly" }] } } });
    await tab("Запити на зміни");
    expect(await screen.findByText("Запитів на зміни цього об'єкта ще не було.")).toBeTruthy();
    expect(screen.queryByRole("form", { name: "Новий запит на зміну" })).toBeNull();
  });

  it("says so when the service does not accept a request", async () => {
    openOrders({ [ORDERS]: { status: 200, body: asker }, "/v1/requests": { status: 400, body: {} } });
    await tab("Запити на зміни");
    const form = await screen.findByRole("form", { name: "Новий запит на зміну" });
    fireEvent.change(within(form).getByRole("textbox", { name: "Навіщо" }), { target: { value: "x" } });
    fireEvent.click(within(form).getByRole("button", { name: "Надіслати запит" }));
    expect((await screen.findByText(/Сервіс не прийняв цей запит/)).getAttribute("role")).toBe("alert");
  });

  it("Scenario: Owner approves - applies the change and reloads the object", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: owned }, [REQUESTS]: { status: 200, body: { requests: [pending] } }, "/v1/requests/7/approve": { status: 200, body: { ...pending, status: "approved" } } });
    await tab("Запити на зміни");
    const row = await screen.findByRole("row", { name: /^7/ });
    expect(within(row).queryByRole("button", { name: "Відкликати" })).toBeNull();
    routes[ORDERS] = { status: 200, body: { ...owned, comment: "Orders of customers" } };
    routes[REQUESTS] = { status: 200, body: { requests: [{ ...pending, may_decide: false, status: "approved", decided_by: "user:alice", current: "Orders of customers" }] } };
    fireEvent.click(within(row).getByRole("button", { name: "Схвалити" }));
    expect(await screen.findByText(/Запит схвалено, зміну застосовано/)).toBeTruthy();
    expect(calls.find((c) => c.path === "/v1/requests/7/approve")?.headers["X-Ostrog-CSRF"]).toBe("c-1");
    await waitFor(() => expect(screen.getByRole("row", { name: /^7/ }).textContent).toContain("Схвалено"));
    expect(within(screen.getByRole("row", { name: /^7/ })).queryByRole("button")).toBeNull();
    await tab("Огляд");
    expect(await screen.findByText("Orders of customers")).toBeTruthy();
  });

  it("Scenario: Owner rejects - needs a reason and sends it", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: owned }, [REQUESTS]: { status: 200, body: { requests: [pending] } }, "/v1/requests/7/reject": { status: 200, body: { ...pending, status: "rejected" } } });
    await tab("Запити на зміни");
    const row = await screen.findByRole("row", { name: /^7/ });
    fireEvent.click(within(row).getByRole("button", { name: "Відхилити" }));
    expect((await screen.findByText("Щоб відхилити запит, вкажіть причину.")).getAttribute("role")).toBe("alert");
    expect(calls.some((c) => c.path === "/v1/requests/7/reject")).toBe(false);
    fireEvent.change(within(row).getByRole("textbox", { name: "Причина відхилення запиту 7" }), { target: { value: "Not accurate" } });
    routes[REQUESTS] = { status: 200, body: { requests: [{ ...pending, status: "rejected", decided_by: "user:alice", decision_reason: "Not accurate" }] } };
    fireEvent.click(within(row).getByRole("button", { name: "Відхилити" }));
    expect(await screen.findByText("Запит відхилено.")).toBeTruthy();
    expect(JSON.parse(calls.find((c) => c.path === "/v1/requests/7/reject")?.body ?? "{}")).toEqual({ reason: "Not accurate" });
    await waitFor(() => expect(screen.getByRole("row", { name: /^7/ }).textContent).toContain("Not accurate"));
  });

  it("Scenario: Requester withdraws their own request", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: asker }, [REQUESTS]: { status: 200, body: { requests: [mine] } }, "/v1/requests/7/withdraw": { status: 200, body: { ...mine, status: "withdrawn" } } });
    await tab("Запити на зміни");
    const row = await screen.findByRole("row", { name: /^7/ });
    routes[REQUESTS] = { status: 200, body: { requests: [{ ...mine, status: "withdrawn" }] } };
    fireEvent.click(within(row).getByRole("button", { name: "Відкликати" }));
    expect(await screen.findByText("Запит відкликано.")).toBeTruthy();
    await waitFor(() => expect(screen.getByRole("row", { name: /^7/ }).textContent).toContain("Відкликано"));
  });

  it("Scenario: Object changed since the request - shows the current value and does not offer to approve", async () => {
    openOrders({ [ORDERS]: { status: 200, body: { ...owned, comment: "Moved on" } }, [REQUESTS]: { status: 200, body: { requests: [{ ...pending, current: "Moved on" }] } } });
    await tab("Запити на зміни");
    const row = await screen.findByRole("row", { name: /^7/ });
    expect(row.textContent).toContain("Тепер тут «Moved on»");
    expect((within(row).getByRole("button", { name: "Схвалити" }) as HTMLButtonElement).disabled).toBe(true);
    expect((within(row).getByRole("button", { name: "Відхилити" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("says that nothing was applied when the service finds the request stale", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned }, [REQUESTS]: { status: 200, body: { requests: [pending] } }, "/v1/requests/7/approve": { status: 409, body: { error: "stale", request: pending } } });
    await tab("Запити на зміни");
    fireEvent.click(within(await screen.findByRole("row", { name: /^7/ })).getByRole("button", { name: "Схвалити" }));
    expect((await screen.findByText(/Нічого не застосовано/)).getAttribute("role")).toBe("alert");
    expect(calls.filter((c) => c.path === REQUESTS).length).toBeGreaterThan(1);
  });

  it("Scenario: Stale answer - a refused decision says so and reloads the allowed actions", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: owned }, [REQUESTS]: { status: 200, body: { requests: [pending] } }, "/v1/requests/7/approve": { status: 403, body: {} } });
    await tab("Запити на зміни");
    const row = await screen.findByRole("row", { name: /^7/ });
    routes[ORDERS] = { status: 200, body: reader };
    routes[REQUESTS] = { status: 200, body: { requests: [{ ...pending, may_decide: false }] } };
    fireEvent.click(within(row).getByRole("button", { name: "Схвалити" }));
    expect((await screen.findByText(/Цю дію вам не дозволено/)).getAttribute("role")).toBe("alert");
    await waitFor(() => expect(within(screen.getByRole("row", { name: /^7/ })).queryByRole("button", { name: "Схвалити" })).toBeNull());
  });

  it("shows requests that cannot be read as an error, not as an empty list", async () => {
    openOrders({ [ORDERS]: { status: 200, body: reader }, [REQUESTS]: { status: 503, body: {} } });
    await tab("Запити на зміни");
    expect((await screen.findByRole("alert")).textContent).toContain("503");
    expect(screen.queryByText(/Запитів на зміни цього об'єкта ще не було/)).toBeNull();
  });
});

const waits = (who: string) => ({
  ...owned,
  actions: [
    { action: "edit_description", allowed: true, outcome: "wait", approver: who },
    { action: "change_tags", allowed: true, outcome: "apply" },
    { action: "change_class", allowed: true, outcome: "wait", approver: "owner" },
    { action: "see_history", allowed: true },
  ],
});

describe("One answer on every path", () => {
  it("says before a save which changes will wait, and for whom", async () => {
    openOrders({ [ORDERS]: { status: 200, body: waits("security") } });
    await tab("Редагування");
    expect(await screen.findByText("Новий опис не застосується одразу: його має схвалити служба безпеки.")).toBeTruthy();
    expect(screen.getByText("Підвищення класу не застосується одразу: його має схвалити власник об'єкта.")).toBeTruthy();
    expect(screen.queryByText(/Зміна тегів не застосується одразу/)).toBeNull();
  });

  it("says nothing about rules when every change applies at once", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned } });
    await tab("Редагування");
    await screen.findByRole("button", { name: "Зберегти" });
    expect(screen.queryByText(/не застосується одразу/)).toBeNull();
    expect(screen.queryByText(/Правила змін/)).toBeNull();
  });

  it("says when the rules do not allow a change at all", async () => {
    const frozen = { ...owned, actions: owned.actions.map((a) => (a.action === "change_tags" ? { ...a, outcome: "refuse" } : a)) };
    openOrders({ [ORDERS]: { status: 200, body: frozen } });
    await tab("Редагування");
    expect(await screen.findByText("Правила змін не дозволяють змінювати теги цього об'єкта.")).toBeTruthy();
  });

  it("Scenario: Sensitive change - a save that waits says so and shows the request", async () => {
    const mineWaiting = { ...mine, approver: "security", assignee: "group:security", rule: "sensitive-objects" };
    const routes = openOrders({ [ORDERS]: { status: 200, body: waits("security") }, "/v1/objects/edit": { status: 202, body: { changed: false, waiting: [mineWaiting] } } });
    await tab("Редагування");
    const text = await screen.findByRole("textbox", { name: "Опис" });
    fireEvent.change(text, { target: { value: "Orders of customers" } });
    routes[REQUESTS] = { status: 200, body: { requests: [mineWaiting] } };
    fireEvent.click(screen.getByRole("button", { name: "Зберегти" }));
    expect(await screen.findByText(/Зміну надіслано на схвалення/)).toBeTruthy();
    await tab("Запити на зміни");
    const row = await screen.findByRole("row", { name: /^7/ });
    expect(row.textContent).toContain("Має схвалити: служба безпеки (group:security)");
    expect(within(row).getByRole("button", { name: "Відкликати" })).toBeTruthy();
  });

  it("says when part of a save applied and the rest waits", async () => {
    openOrders({ [ORDERS]: { status: 200, body: waits("owner") }, "/v1/objects/edit": { status: 200, body: { changed: true, waiting: [mine] } } });
    await tab("Редагування");
    fireEvent.change(await screen.findByRole("textbox", { name: "Опис" }), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Зберегти" }));
    expect(await screen.findByText(/Частину змін збережено/)).toBeTruthy();
  });

  it("says when a rule refused a save, and does not call it a missing right", async () => {
    openOrders({ [ORDERS]: { status: 200, body: owned }, "/v1/objects/edit": { status: 403, body: { error: "refused", refused_by_rule: true } } });
    await tab("Редагування");
    fireEvent.change(await screen.findByRole("textbox", { name: "Опис" }), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Зберегти" }));
    expect((await screen.findByText("Правила змін не дозволяють цю зміну. Нічого не змінено.")).getAttribute("role")).toBe("alert");
    expect(screen.queryByText(/ви вже не маєте права MODIFY/)).toBeNull();
  });

  it("says when raising a class waits for approval or is refused by a rule", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: waits("owner") }, "/v1/objects/class": { status: 202, body: { applied: false, waiting: [{ ...mine, field: "data_class" }] } } });
    await tab("Редагування");
    const pick = await screen.findByRole("combobox", { name: "Новий клас даних" });
    fireEvent.change(pick, { target: { value: "personal" } });
    routes[REQUESTS] = { status: 200, body: { requests: [{ ...mine, field: "data_class", base: "internal", current: "internal", value: "personal" }] } };
    fireEvent.click(screen.getByRole("button", { name: "Змінити клас" }));
    expect(await screen.findByText(/Зміну надіслано на схвалення/)).toBeTruthy();
    await tab("Запити на зміни");
    expect((await screen.findByRole("row", { name: /^7/ })).textContent).toContain("клас даних: «internal» → «personal»");
    await tab("Редагування");
    fireEvent.change(await screen.findByRole("combobox", { name: "Новий клас даних" }), { target: { value: "personal" } });
    routes["/v1/objects/class"] = { status: 403, body: { refused_by_rule: true } };
    fireEvent.click(screen.getByRole("button", { name: "Змінити клас" }));
    expect(await screen.findByText("Правила змін не дозволяють цю зміну. Нічого не змінено.")).toBeTruthy();
  });

  it("says when an approval is passed on to security or refused by a rule", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: owned }, [REQUESTS]: { status: 200, body: { requests: [pending] } }, "/v1/requests/7/approve": { status: 202, body: { ...pending, approver: "security" } } });
    await tab("Запити на зміни");
    fireEvent.click(within(await screen.findByRole("row", { name: /^7/ })).getByRole("button", { name: "Схвалити" }));
    expect(await screen.findByText(/його ще має схвалити служба безпеки/)).toBeTruthy();
    routes["/v1/requests/7/approve"] = { status: 403, body: { refused_by_rule: true } };
    fireEvent.click(within(screen.getByRole("row", { name: /^7/ })).getByRole("button", { name: "Схвалити" }));
    expect((await screen.findByText(/Запит лишився відкритим/)).getAttribute("role")).toBe("alert");
  });
});

function openDescriptions(routes: Record<string, { status: number; body: unknown }>) {
  const live: Record<string, { status: number; body: unknown }> = { ...up, "/v1/session": alice, ...routes };
  answer(live);
  window.history.replaceState(null, "", BASE + "descriptions");
  render(<App />);
  return live;
}

const csvFile = () => new File(["object,description\ntpch.tiny.orders,Orders\n"], "descriptions.csv", { type: "text/csv" });
const trialAnswer = {
  trial: true,
  ignored_columns: ["data_class"],
  counts: { would_change: 1, would_wait: 1, refused: 1 },
  rows: [
    { line: 2, object: "tpch.tiny.orders", outcome: "would_change" },
    { line: 3, object: "tpch.tiny.orders", column: "clerk", outcome: "would_wait", approver: "security" },
    { line: 4, object: "tpch.tiny.nope", outcome: "refused", reason: "not_found" },
  ],
};

describe("Description export and import with a trial run", () => {
  it("is in the navigation and asks to sign in first", async () => {
    answer({ ...up, "/v1/session": { status: 200, body: { sign_in: true, groups: [] } } });
    window.history.replaceState(null, "", BASE + "descriptions");
    render(<App />);
    expect(await screen.findByText(/Описи показують лише те, що ви маєте право бачити/)).toBeTruthy();
    cleanup();
    openDescriptions({});
    expect((await screen.findByRole("link", { name: "Описи" })).getAttribute("aria-current")).toBe("page");
  });

  it("offers the download only for a schema name", async () => {
    openDescriptions({});
    const schema = await screen.findByRole("textbox", { name: "Схема" });
    expect(screen.queryByRole("link", { name: "Завантажити CSV" })).toBeNull();
    fireEvent.change(schema, { target: { value: "tpch.tiny" } });
    expect(screen.getByRole("link", { name: "Завантажити CSV" }).getAttribute("href")).toBe("/v1/catalog/schemas/tpch.tiny/descriptions");
    fireEvent.change(schema, { target: { value: "tpch" } });
    expect(screen.queryByRole("link", { name: "Завантажити CSV" })).toBeNull();
  });

  it("Scenario: Trial run - shows the outcome of each row and only then offers to apply", async () => {
    const routes = openDescriptions({ "/v1/descriptions/import": { status: 200, body: trialAnswer } });
    const pick = (await screen.findByLabelText("Файл CSV")) as HTMLInputElement;
    const apply = screen.getByRole("button", { name: "Застосувати" }) as HTMLButtonElement;
    expect(apply.disabled).toBe(true);
    fireEvent.change(pick, { target: { files: [csvFile()] } });
    expect(apply.disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Пробний запуск" }));
    expect(await screen.findByText(/Пробний запуск, нічого не записано. Рядків: 3. Змінилося б: 1, чекало б на схвалення: 1, без змін: 0, відмов: 1./)).toBeTruthy();
    const call = calls.find((c) => c.path === "/v1/descriptions/import");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-1");
    expect(call?.body).toContain("tpch.tiny.orders,Orders");
    expect(screen.getByRole("row", { name: /^2/ }).textContent).toContain("опис зміниться");
    expect(screen.getByRole("row", { name: /^3/ }).textContent).toContain("зміна чекатиме на схвалення: служба безпеки");
    expect(screen.getByRole("row", { name: /^4/ }).textContent).toContain("відмова: такого об'єкта немає або ви не маєте права його бачити");
    // Scenario: Class column in the file - the answer says the column was ignored.
    expect(screen.getByText(/Ці колонки файлу не читаються.*data_class/)).toBeTruthy();
    expect(apply.disabled).toBe(false);
    routes["/v1/descriptions/import?apply=true"] = { status: 200, body: { ...trialAnswer, trial: false, counts: { changed: 1, waiting: 1, refused: 1 }, rows: [{ line: 2, object: "tpch.tiny.orders", outcome: "changed" }] } };
    fireEvent.click(apply);
    expect(await screen.findByText(/Імпорт виконано. Рядків: 1. Змінено: 1, надіслано на схвалення: 1/)).toBeTruthy();
    expect(calls.some((c) => c.path === "/v1/descriptions/import?apply=true")).toBe(true);
    // The same file is not applied twice without a new trial run.
    expect(apply.disabled).toBe(true);
  });

  it("asks for a new trial run when another file is chosen", async () => {
    openDescriptions({ "/v1/descriptions/import": { status: 200, body: trialAnswer } });
    const pick = (await screen.findByLabelText("Файл CSV")) as HTMLInputElement;
    fireEvent.change(pick, { target: { files: [csvFile()] } });
    fireEvent.click(screen.getByRole("button", { name: "Пробний запуск" }));
    await screen.findByRole("row", { name: /^2/ });
    fireEvent.change(pick, { target: { files: [csvFile()] } });
    expect((screen.getByRole("button", { name: "Застосувати" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByRole("row", { name: /^2/ })).toBeNull();
  });

  it("Scenario: File over the limit - says that nothing was done", async () => {
    const routes = openDescriptions({ "/v1/descriptions/import": { status: 413, body: {} } });
    fireEvent.change(await screen.findByLabelText("Файл CSV"), { target: { files: [csvFile()] } });
    fireEvent.click(screen.getByRole("button", { name: "Пробний запуск" }));
    expect((await screen.findByText(/Файл завеликий або має забагато рядків/)).getAttribute("role")).toBe("alert");
    routes["/v1/descriptions/import"] = { status: 400, body: {} };
    fireEvent.click(screen.getByRole("button", { name: "Пробний запуск" }));
    expect(await screen.findByText(/Це не файл описів/)).toBeTruthy();
    routes["/v1/descriptions/import"] = { status: 500, body: {} };
    fireEvent.click(screen.getByRole("button", { name: "Пробний запуск" }));
    expect((await screen.findByRole("alert")).textContent).toContain("500");
  });

  it("Scenario: Audit storage is down - says the import stopped and shows what was done", async () => {
    openDescriptions({
      "/v1/descriptions/import": { status: 200, body: trialAnswer },
      "/v1/descriptions/import?apply=true": { status: 503, body: { error: "stopped", result: { trial: false, rows: [], ignored_columns: [], counts: {} } } },
    });
    fireEvent.change(await screen.findByLabelText("Файл CSV"), { target: { files: [csvFile()] } });
    fireEvent.click(screen.getByRole("button", { name: "Пробний запуск" }));
    await screen.findByRole("row", { name: /^2/ });
    fireEvent.click(screen.getByRole("button", { name: "Застосувати" }));
    expect((await screen.findByText(/Імпорт зупинився/)).getAttribute("role")).toBe("alert");
    expect(screen.getByText(/Імпорт виконано. Рядків: 0/)).toBeTruthy();
  });
});

describe("Column descriptions", () => {
  const described = { ...asker, columns: [{ name: "orderkey", type: "bigint", comment: "The key of the order" }, { name: "clerk", masked: true }] };

  it("shows a column's description and lets a reader request a change to it", async () => {
    openOrders({ [ORDERS]: { status: 200, body: described }, "/v1/requests": { status: 201, body: mine } });
    expect(await screen.findByText("The key of the order")).toBeTruthy();
    await tab("Запити на зміни");
    const form = await screen.findByRole("form", { name: "Новий запит на зміну" });
    fireEvent.change(within(form).getByRole("combobox", { name: "Що змінити" }), { target: { value: "column:orderkey" } });
    fireEvent.change(within(form).getByRole("textbox", { name: "Нове значення" }), { target: { value: "Order number" } });
    fireEvent.change(within(form).getByRole("textbox", { name: "Навіщо" }), { target: { value: "Shorter" } });
    fireEvent.click(within(form).getByRole("button", { name: "Надіслати запит" }));
    await screen.findByText(/Запит надіслано/);
    expect(JSON.parse(calls.find((c) => c.path === "/v1/requests")?.body ?? "{}")).toEqual({ object: "tpch.tiny.orders", field: "column:orderkey", value: "Order number", reason: "Shorter" });
  });

  it("names the column in a request and in the history", async () => {
    openOrders({
      [ORDERS]: { status: 200, body: described },
      [REQUESTS]: { status: 200, body: { requests: [{ ...pending, field: "column:orderkey", base: null, value: "Order number" }] } },
      [ORDERS + "/versions"]: { status: 200, body: { versions: [{ number: "1.1", time: "2026-12-01T10:01:00Z", actor: "user:alice", changes: [{ field: "column:orderkey", new: "The key of the order" }] }] } },
    });
    await tab("Запити на зміни");
    expect((await screen.findByRole("row", { name: /^7/ })).textContent).toContain("опис колонки orderkey: порожньо → «Order number»");
    await tab("Історія версій");
    expect((await screen.findByRole("row", { name: /^1\.1/ })).textContent).toContain("опис колонки orderkey: додано «The key of the order»");
  });
});

const uploadsOn = { status: 200, body: { enabled: true, max_bytes: 5 * 1024 * 1024, extensions: ["csv", "txt"], classes: ["public", "internal", "personal"], schemas: ["main.web"] } };
function openUpload(routes: Record<string, { status: number; body: unknown }>) {
  const live: Record<string, { status: number; body: unknown }> = { ...up, "/v1/session": alice, "/v1/uploads/config": uploadsOn, ...routes };
  answer(live);
  window.history.replaceState(null, "", BASE + "upload");
  render(<App />);
  return live;
}
const stored = { object: "main.web.prices", file_name: "prices.csv", size: 8, sha256: "ab12", owner: "user:alice", created: "2026-12-03T09:00:00Z" };

describe("Adding data", () => {
  const listed = { ...stored, data_class: "public", owned_by: "user:alice", readable: true, may_delete: true };

  it("offers the files in the navigation only where the server takes uploads", async () => {
    answer({ ...up, "/v1/session": alice, "/v1/uploads/config": { status: 200, body: { enabled: false } } });
    window.history.replaceState(null, "", BASE + "files");
    render(<App />);
    expect(await screen.findByText("На цьому сервері додавання файлів не налаштовано.")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Файли" })).toBeNull();
    expect(calls.some((c) => c.path === "/v1/files")).toBe(false);
    cleanup();
    openUpload({});
    expect(await screen.findByRole("link", { name: "Файли" })).toBeTruthy();
    expect(await screen.findByText(/Приймаються: csv, txt; не більше 5 МБ/)).toBeTruthy();
  });

  it("Scenario: Several files, one refused - keeps the others, says why, and leads to the new object", async () => {
    const routes = openUpload({ "/v1/uploads": { status: 201, body: stored }, "/v1/files": { status: 200, body: { files: [listed] } }, "/v1/catalog/objects/main.web.prices": { status: 200, body: { ...orders, name: "main.web.prices" } } });
    const send = (await screen.findByRole("button", { name: "Додати" })) as HTMLButtonElement;
    expect(send.disabled).toBe(true);
    routes["/v1/uploads?schema=main.web&file=a.csv&class=internal&description=Price+list"] = { status: 409, body: {} };
    fireEvent.change(screen.getByLabelText(/^Файли/, { selector: "input" }), { target: { files: [new File(["a,b\n1,2\n"], "prices.csv"), new File(["x"], "a.csv")] } });
    fireEvent.change(screen.getByRole("combobox", { name: "Клас даних" }), { target: { value: "internal" } });
    fireEvent.change(screen.getByRole("textbox", { name: "Опис" }), { target: { value: "Price list" } });
    fireEvent.click(screen.getByRole("button", { name: "Додати файли (2)" }));
    expect((await screen.findByText(/вже є об'єкт з такою назвою/)).getAttribute("role")).toBe("alert");
    const sent = calls.filter((c) => c.path.startsWith("/v1/uploads?"));
    expect(sent.map((c) => c.path)).toEqual(["prices", "a"].map((n) => `/v1/uploads?schema=main.web&file=${n}.csv&class=internal&description=Price+list`));
    expect(sent[0].headers["X-Ostrog-CSRF"]).toBe("c-1");
    // Only the refused one is sent again.
    expect(screen.getByRole("button", { name: "Додати" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "main.web.prices" }));
    expect(window.location.pathname).toBe(BASE + "catalog/main.web.prices");
  });

  it("Scenario: No privilege in the space - says why nothing was stored", async () => {
    const routes = openUpload({ "/v1/uploads": { status: 403, body: {} } });
    await screen.findByRole("button", { name: "Додати" });
    fireEvent.change(screen.getByLabelText(/^Файли/, { selector: "input" }), { target: { files: [new File(["x"], "a.csv")] } });
    for (const [status, text] of [[403, /Потрібне право CREATE_VOLUME/], [413, /Файл завеликий/], [400, /Клас не може бути вищим/], [503, /503/]] as const) {
      routes["/v1/uploads"] = { status, body: {} };
      fireEvent.click(screen.getByRole("button", { name: "Додати" }));
      expect((await screen.findByText(text)).getAttribute("role")).toBe("alert");
    }
    cleanup();
    openUpload({ "/v1/uploads/config": { status: 200, body: { enabled: true, max_bytes: 1, extensions: ["csv"], classes: [], schemas: [] } } });
    expect(await screen.findByText(/Немає схеми, до якої ви можете додавати файли/)).toBeTruthy();
  });

  it("shows an uploaded file's facts and a download link only to who may read it", async () => {
    const page = { ...owned, type: "file", columns: [], file: stored, actions: [...owned.actions, { action: "download", allowed: true }] };
    const routes = openOrders({ [ORDERS]: { status: 200, body: page } });
    expect(await screen.findByText("prices.csv")).toBeTruthy();
    expect(screen.getByText("8 байт")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Завантажити файл" }).getAttribute("href")).toBe("/v1/files/tpch.tiny.orders");
    cleanup();
    routes[ORDERS] = { status: 200, body: { ...page, actions: [...owned.actions, { action: "download", allowed: false, reason: "not_readable" }] } };
    openOrders(routes);
    expect(await screen.findByText(/не маєте права читати його вміст/)).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Завантажити файл" })).toBeNull();
  });
});

const gone = { ...stored, deleted: "2026-12-04T09:00:00Z", deleted_by: "user:alice", purge_after: "2026-12-11T09:00:00Z" };

describe("Deleting data", () => {
  const filePage = { ...owned, type: "file", columns: [], file: stored, actions: [...owned.actions, { action: "download", allowed: true }, { action: "delete", allowed: true }] };

  it("Scenario: Owner deletes - asks first, then says until when the file can be restored", async () => {
    openOrders({ [ORDERS]: { status: 200, body: filePage }, "/v1/files/tpch.tiny.orders": { status: 200, body: { deleted: true, purge_after: "not-a-date" } } });
    fireEvent.click(await screen.findByRole("button", { name: "Видалити файл" }));
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
    expect(screen.getByText(/Файл одразу зникне з каталогу/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Скасувати" }));
    expect(screen.queryByRole("button", { name: "Так, видалити" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Видалити файл" }));
    fireEvent.click(screen.getByRole("button", { name: "Так, видалити" }));
    expect(await screen.findByText("Файл видалено. Його можна відновити до not-a-date на екрані «Видалені файли».")).toBeTruthy();
    const call = calls.find((c) => c.method === "DELETE");
    expect(call?.path).toBe("/v1/files/tpch.tiny.orders");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-1");
    // Nothing of the deleted object is offered any more.
    expect(screen.queryByRole("link", { name: "Завантажити файл" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Зберегти" })).toBeNull();
  });

  it("Scenario: the owner deletes a restricted file - says that security decides, and the file stays", async () => {
    const waits = { ...filePage, actions: [...owned.actions, { action: "download", allowed: true }, { action: "delete", allowed: true, outcome: "wait", approver: "security" }] };
    openOrders({ [ORDERS]: { status: 200, body: waits }, "/v1/files/tpch.tiny.orders": { status: 202, body: { deleted: false, waiting: { id: 7, field: "file_delete" } } } });
    fireEvent.click(await screen.findByRole("button", { name: "Видалити файл" }));
    expect(screen.getByText(/видаляється лише після погодження безпекою/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Так, видалити" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Надіслати на погодження" }));
    expect((await screen.findByText("Запит на видалення чекає на погодження безпекою. Файл лишається на місці.")).getAttribute("role")).toBe("status");
    expect(calls.find((c) => c.method === "DELETE")?.path).toBe("/v1/files/tpch.tiny.orders");
    // The file's page stays as it was.
    expect(screen.getByText("prices.csv")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Завантажити файл" })).toBeTruthy();
  });

  it("Scenario: Not the owner - offers no deletion, and a refused one says so", async () => {
    const routes = openOrders({ [ORDERS]: { status: 200, body: { ...filePage, actions: [...owned.actions, { action: "delete", allowed: false, reason: "not_owner" }] } } });
    await screen.findByText("prices.csv");
    expect(screen.queryByRole("button", { name: "Видалити файл" })).toBeNull();
    cleanup();
    routes[ORDERS] = { status: 200, body: filePage };
    routes["/v1/files/tpch.tiny.orders"] = { status: 403, body: {} };
    openOrders(routes);
    fireEvent.click(await screen.findByRole("button", { name: "Видалити файл" }));
    fireEvent.click(screen.getByRole("button", { name: "Так, видалити" }));
    expect((await screen.findByText("Видалити цей файл ви не можете. Дії оновлено.")).getAttribute("role")).toBe("alert");
  });

  it("Scenario: Audit storage is down - shows the error and keeps the file's page", async () => {
    openOrders({ [ORDERS]: { status: 200, body: filePage }, "/v1/files/tpch.tiny.orders": { status: 503, body: {} } });
    fireEvent.click(await screen.findByRole("button", { name: "Видалити файл" }));
    fireEvent.click(screen.getByRole("button", { name: "Так, видалити" }));
    expect(await screen.findByText(/503/)).toBeTruthy();
    expect(screen.getByText("prices.csv")).toBeTruthy();
  });

  function openDeleted(routes: Record<string, { status: number; body: unknown }>) {
    const live: Record<string, { status: number; body: unknown }> = { ...up, "/v1/session": alice, "/v1/uploads/config": uploadsOn, ...routes };
    answer(live);
    window.history.replaceState(null, "", BASE + "deleted");
    render(<App />);
    return live;
  }

  it("Scenario: Restore within the grace period - restores and leads to the object", async () => {
    const routes = openDeleted({ "/v1/files/deleted": { status: 200, body: { files: [gone] } }, "/v1/files/main.web.prices/restore": { status: 200, body: stored } });
    expect((await screen.findByRole("link", { name: "Видалені файли" })).getAttribute("aria-current")).toBe("page");
    const row = await screen.findByRole("row", { name: /^main\.web\.prices/ });
    expect(row.textContent).toContain("prices.csv");
    expect(row.textContent).toContain("user:alice");
    routes["/v1/files/deleted"] = { status: 200, body: { files: [] } };
    fireEvent.click(within(row).getByRole("button", { name: "Відновити" }));
    const link = await screen.findByRole("link", { name: "main.web.prices" });
    expect(calls.find((c) => c.path === "/v1/files/main.web.prices/restore")?.headers["X-Ostrog-CSRF"]).toBe("c-1");
    expect(await screen.findByText("Видалених файлів, які ви можете відновити, немає.")).toBeTruthy();
    fireEvent.click(link);
    expect(window.location.pathname).toBe(BASE + "catalog/main.web.prices");
  });

  it("Scenario: Grace period ends - says the file can no longer be restored", async () => {
    const routes = openDeleted({ "/v1/files/deleted": { status: 200, body: { files: [gone] } }, "/v1/files/main.web.prices/restore": { status: 410, body: {} } });
    fireEvent.click(within(await screen.findByRole("row", { name: /^main\.web\.prices/ })).getByRole("button", { name: "Відновити" }));
    expect((await screen.findByText(/Строк відновлення минув/)).getAttribute("role")).toBe("alert");
    routes["/v1/files/main.web.prices/restore"] = { status: 404, body: {} };
    fireEvent.click(within(await screen.findByRole("row", { name: /^main\.web\.prices/ })).getByRole("button", { name: "Відновити" }));
    expect(await screen.findByText(/Цей файл ви відновити не можете/)).toBeTruthy();
    routes["/v1/files/main.web.prices/restore"] = { status: 503, body: {} };
    fireEvent.click(within(await screen.findByRole("row", { name: /^main\.web\.prices/ })).getByRole("button", { name: "Відновити" }));
    expect(await screen.findByText(/503/)).toBeTruthy();
  });

  it("shows a list that cannot be read as an error, not as an empty list", async () => {
    openDeleted({ "/v1/files/deleted": { status: 503, body: {} } });
    expect((await screen.findByRole("alert")).textContent).toContain("503");
    expect(screen.queryByText(/Видалених файлів, які ви можете відновити, немає/)).toBeNull();
  });
});

describe("review queue", () => {
  const guard = { status: 200, body: { sign_in: true, user: "alice", groups: ["security"], csrf: "c-1", security: true } };
  const lowering = { id: 7, object: "main.web.pages", field: "data_class", value: "public", base: "internal", current: "internal", reason: "", requester: "user:eve", assignee: "group:security", approver: "security", status: "open", created: "2026-12-19T10:00:00Z", may_decide: true };

  function openQueue(routes: Record<string, { status: number; body: unknown }>, ses = guard) {
    const live: Record<string, { status: number; body: unknown }> = { ...up, "/v1/session": ses, "/v1/uploads/config": { status: 200, body: { enabled: false } }, ...routes };
    answer(live);
    window.history.replaceState(null, "", BASE + "reviews");
    render(<App />);
    return live;
  }

  it("Scenario: Approve - lists what waits for security and applies an approval", async () => {
    const routes = openQueue({ "/v1/reviews": { status: 200, body: { reviews: [lowering] } }, "/v1/requests/7/approve": { status: 200, body: { ...lowering, status: "approved" } } });
    expect((await screen.findByRole("link", { name: "Перевірка" })).getAttribute("aria-current")).toBe("page");
    const row = await screen.findByRole("row", { name: /^7/ });
    expect(row.textContent).toContain("main.web.pages");
    expect(row.textContent).toContain("«internal» → «public»");
    expect(row.textContent).toContain("user:eve");
    routes["/v1/reviews"] = { status: 200, body: { reviews: [] } };
    fireEvent.click(within(row).getByRole("button", { name: "Схвалити" }));
    expect(await screen.findByText(/Схвалено, зміну застосовано/)).toBeTruthy();
    const call = calls.find((c) => c.path === "/v1/requests/7/approve");
    expect(call?.method).toBe("POST");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-1");
    expect(await screen.findByText(/Черга порожня/)).toBeTruthy();
  });

  it("Scenario: security approves - a deletion of a file is named as one, without values", async () => {
    const deletion = { ...lowering, id: 9, object: "main.hr.pages", field: "file_delete", value: null, base: null, current: null, rule: "(deleting a file of the two highest classes waits for security)" };
    openQueue({ "/v1/reviews": { status: 200, body: { reviews: [deletion] } }, "/v1/requests/9/approve": { status: 200, body: { ...deletion, status: "approved" } } });
    const row = await screen.findByRole("row", { name: /^9/ });
    expect(row.textContent).toContain("main.hr.pages");
    expect(row.textContent).toContain("Видалення файлу");
    expect(row.textContent).not.toContain("→");
    fireEvent.click(within(row).getByRole("button", { name: "Схвалити" }));
    expect(await screen.findByText(/Схвалено, зміну застосовано/)).toBeTruthy();
  });

  it("Scenario: Reject - asks for a reason and sends it", async () => {
    openQueue({ "/v1/reviews": { status: 200, body: { reviews: [lowering] } }, "/v1/requests/7/reject": { status: 200, body: { ...lowering, status: "rejected" } } });
    const row = await screen.findByRole("row", { name: /^7/ });
    fireEvent.click(within(row).getByRole("button", { name: "Відхилити" }));
    expect((await screen.findByText("Щоб відхилити, вкажіть причину.")).getAttribute("role")).toBe("alert");
    expect(calls.some((c) => c.path === "/v1/requests/7/reject")).toBe(false);
    fireEvent.change(within(row).getByRole("textbox", { name: "Причина відхилення запиту 7" }), { target: { value: "це внутрішні дані" } });
    fireEvent.click(within(row).getByRole("button", { name: "Відхилити" }));
    expect(await screen.findByText(/заявник побачить причину/)).toBeTruthy();
    expect(JSON.parse(calls.find((c) => c.path === "/v1/requests/7/reject")?.body ?? "{}")).toEqual({ reason: "це внутрішні дані" });
  });

  it("does not offer an approval when the object changed, and says when nothing was applied", async () => {
    const moved = { ...lowering, current: "personal" };
    const routes = openQueue({ "/v1/reviews": { status: 200, body: { reviews: [moved, { ...lowering, id: 8, may_decide: false }] } }, "/v1/requests/8/approve": { status: 409, body: {} } });
    const row = await screen.findByRole("row", { name: /^7/ });
    expect((within(row).getByRole("button", { name: "Схвалити" }) as HTMLButtonElement).disabled).toBe(true);
    const own = screen.getByRole("row", { name: /^8/ });
    expect(own.textContent).toContain("Це ваш запит");
    expect(within(own).queryByRole("button")).toBeNull();
    routes["/v1/reviews"] = { status: 200, body: { reviews: [{ ...lowering, id: 8 }] } };
    routes["/v1/requests/8/approve"] = { status: 409, body: {} };
    cleanup();
    render(<App />);
    fireEvent.click(within(await screen.findByRole("row", { name: /^8/ })).getByRole("button", { name: "Схвалити" }));
    expect((await screen.findByText(/Нічого не застосовано/)).getAttribute("role")).toBe("alert");
    routes["/v1/requests/8/approve"] = { status: 403, body: {} };
    fireEvent.click(within(await screen.findByRole("row", { name: /^8/ })).getByRole("button", { name: "Схвалити" }));
    expect(await screen.findByText(/Це рішення вам не дозволено/)).toBeTruthy();
    routes["/v1/requests/8/approve"] = { status: 403, body: { refused_by_rule: true } };
    fireEvent.click(within(await screen.findByRole("row", { name: /^8/ })).getByRole("button", { name: "Схвалити" }));
    expect(await screen.findByText(/Правила змін не дозволяють/)).toBeTruthy();
    routes["/v1/requests/8/approve"] = { status: 503, body: {} };
    fireEvent.click(within(await screen.findByRole("row", { name: /^8/ })).getByRole("button", { name: "Схвалити" }));
    expect(await screen.findByText(/503/)).toBeTruthy();
  });

  it("Scenario: Hidden route called directly - nobody outside security gets the link or the queue", async () => {
    openQueue({ "/v1/reviews": { status: 403, body: {} } }, { status: 200, body: { sign_in: true, user: "bob", groups: ["staff"], csrf: "c-2", security: false } });
    expect((await screen.findByText("Чергу бачить лише служба безпеки.")).getAttribute("role")).toBe("alert");
    expect(screen.queryByRole("link", { name: "Перевірка" })).toBeNull();
    expect(screen.queryByText(/Черга порожня/)).toBeNull();
  });

  it("shows a queue that cannot be read as an error, not as an empty queue", async () => {
    openQueue({ "/v1/reviews": { status: 503, body: {} } });
    expect((await screen.findByRole("alert")).textContent).toContain("503");
    expect(screen.queryByText(/Черга порожня/)).toBeNull();
  });
});

describe("access explainer", () => {
  const signed = { status: 200, body: { sign_in: true, user: "alice", groups: ["security"], csrf: "c-1", security: true } };
  const allowed = { principal: "sp:research-agent", on_behalf_of: "user:bob", object: "tpch.tiny.customer", decision: { allow: true, row_filters: ["mktsegment = 'BUILDING'"], masks: { address: "'(hidden)'" }, policies: ["sales-segment", "mask-pii"], matched: ["mask-pii: column tag pii"] } };

  function openExplain(routes: Record<string, { status: number; body: unknown }>) {
    const live: Record<string, { status: number; body: unknown }> = { ...up, "/v1/session": signed, "/v1/uploads/config": { status: 200, body: { enabled: false } }, ...routes };
    answer(live);
    window.history.replaceState(null, "", BASE + "access");
    render(<App />);
    return live;
  }

  it("Scenario: Agent acting for a user - shows the decision for that pair with filters, masks and policies", async () => {
    openExplain({ "/v1/explain": { status: 200, body: allowed } });
    expect((await screen.findByRole("link", { name: "Пояснення доступу" })).getAttribute("aria-current")).toBe("page");
    // Nothing is asked until the person asks.
    expect(calls.some((c) => c.path === "/v1/explain")).toBe(false);
    fireEvent.change(screen.getByRole("textbox", { name: "Об'єкт" }), { target: { value: " tpch.tiny.customer " } });
    fireEvent.change(screen.getByRole("textbox", { name: /^Про кого/ }), { target: { value: "sp:research-agent" } });
    fireEvent.change(screen.getByRole("textbox", { name: /^Від імені кого/ }), { target: { value: "user:bob" } });
    fireEvent.change(screen.getByRole("textbox", { name: /^Колонки/ }), { target: { value: "address, name,," } });
    fireEvent.click(screen.getByRole("button", { name: "Пояснити" }));
    const region = await screen.findByRole("region", { name: "Відповідь" });
    const call = calls.find((c) => c.path === "/v1/explain");
    expect(call?.method).toBe("POST");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-1");
    expect(JSON.parse(call?.body ?? "{}")).toEqual({ object: "tpch.tiny.customer", principal: "sp:research-agent", on_behalf_of: "user:bob", columns: ["address", "name"] });
    expect(region.textContent).toContain("sp:research-agent від імені user:bob");
    expect(region.textContent).toContain("Дозволено");
    expect(region.textContent).toContain("mktsegment = 'BUILDING'");
    expect(within(region).getByRole("row", { name: /^address/ }).textContent).toContain("'(hidden)'");
    expect(region.textContent).toContain("sales-segment, mask-pii");
    expect(region.textContent).toContain("mask-pii: column tag pii");
  });

  it("shows a denial with its reason, and an unrestricted answer as such", async () => {
    const routes = openExplain({ "/v1/explain": { status: 200, body: { principal: "user:alice", on_behalf_of: "", object: "tpch.tiny.orders", decision: { allow: false, reason: "user:alice has no SELECT on tpch.tiny.orders" } } } });
    fireEvent.change(await screen.findByRole("textbox", { name: "Об'єкт" }), { target: { value: "tpch.tiny.orders" } });
    fireEvent.click(screen.getByRole("button", { name: "Пояснити" }));
    const region = await screen.findByRole("region", { name: "Відповідь" });
    expect(region.textContent).toContain("Відмовлено");
    expect(region.textContent).toContain("has no SELECT");
    expect(region.textContent).not.toContain("Без фільтрів");
    routes["/v1/explain"] = { status: 200, body: { principal: "user:alice", on_behalf_of: "", object: "tpch.tiny.nation", decision: { allow: true } } };
    fireEvent.click(screen.getByRole("button", { name: "Пояснити" }));
    expect(await screen.findByText("Без фільтрів рядків і без масок.")).toBeTruthy();
  });

  it("Scenario: Reader asks about someone else - says the refusal and shows no answer", async () => {
    const routes = openExplain({ "/v1/explain": { status: 403, body: {} } });
    fireEvent.change(await screen.findByRole("textbox", { name: "Об'єкт" }), { target: { value: "tpch.tiny.orders" } });
    fireEvent.click(screen.getByRole("button", { name: "Пояснити" }));
    expect((await screen.findByText(/Про цю людину чи агента ви спитати не можете/)).getAttribute("role")).toBe("alert");
    expect(screen.queryByRole("region", { name: "Відповідь" })).toBeNull();
    routes["/v1/explain"] = { status: 404, body: {} };
    fireEvent.click(screen.getByRole("button", { name: "Пояснити" }));
    expect(await screen.findByText(/Такого об'єкта немає/)).toBeTruthy();
    routes["/v1/explain"] = { status: 400, body: {} };
    fireEvent.click(screen.getByRole("button", { name: "Пояснити" }));
    expect(await screen.findByText(/Сервіс не прийняв запитання/)).toBeTruthy();
    routes["/v1/explain"] = { status: 503, body: {} };
    fireEvent.click(screen.getByRole("button", { name: "Пояснити" }));
    expect(await screen.findByText(/503/)).toBeTruthy();
    routes["/v1/explain"] = { status: 200, body: { decision: {} } };
    fireEvent.click(screen.getByRole("button", { name: "Пояснити" }));
    await waitFor(() => expect(screen.getAllByRole("alert").length).toBeGreaterThan(0));
    expect(screen.queryByRole("region", { name: "Відповідь" })).toBeNull();
  });
});

describe("audit screen", () => {
  const guard = { status: 200, body: { sign_in: true, user: "alice", groups: ["security"], csrf: "c-1", security: true } };
  const denial = { seq: 41, time: "2026-12-19T10:00:00Z", actor: "sp:research-agent", on_behalf_of: "user:bob", action: "trino.allow", object: "tpch.tiny.orders", decision: "deny", policies: ["deny-agents-orders"], request_id: "q-7", details: { reason: "no SELECT" }, prev_hash: "aa11", hash: "bb22" };
  const second = { seq: 42, time: "2026-12-19T10:00:01Z", actor: "sp:research-agent", action: "trino.rowFilters", decision: "deny", request_id: "q-7", prev_hash: "bb22", hash: "cc33" };

  function openAudit(routes: Record<string, { status: number; body: unknown }>, ses = guard) {
    const live: Record<string, { status: number; body: unknown }> = { ...up, "/v1/session": ses, "/v1/uploads/config": { status: 200, body: { enabled: false } }, ...routes };
    answer(live);
    window.history.replaceState(null, "", BASE + "audit");
    render(<App />);
    return live;
  }
  const audits = () => calls.filter((c) => c.path.startsWith("/v1/audit"));

  it("Scenario: Opened screen - reads the newest records once and nothing more until the person asks", async () => {
    openAudit({ "/v1/audit": { status: 200, body: { records: [denial] } } });
    expect((await screen.findByRole("link", { name: "Аудит" })).getAttribute("aria-current")).toBe("page");
    await screen.findByText("Показано записів: 1.");
    await new Promise((r) => setTimeout(r, 50));
    expect(audits()).toHaveLength(1);
    const asked = new URLSearchParams(audits()[0].path.split("?")[1]);
    expect(asked.get("order")).toBe("newest");
    expect(asked.get("summary")).toBe("true");
    expect(Date.now() - Date.parse(asked.get("from") ?? "")).toBeGreaterThan(6.9 * 24 * 3600 * 1000);
  });

  it("shows the counts, narrows by a value that is clicked, and continues with older records", async () => {
    const many = Array.from({ length: 100 }, (_, i) => ({ ...second, seq: 500 - i }));
    const summary = { total: 340, bucket: "day", times: [{ value: "2026-12-18", count: 40 }, { value: "2026-12-19", count: 300 }], denied: [{ value: "2026-12-19", count: 12 }], decisions: [{ value: "allow", count: 328 }, { value: "deny", count: 12 }], actions: [{ value: "upload.read", count: 300 }], actors: [{ value: "user:bob", count: 200 }], objects: [] };
    openAudit({ "/v1/audit": { status: 200, body: { records: many, summary } } });
    expect(await screen.findByText("Усього записів: 340")).toBeTruthy();
    expect(screen.getByText("відмов: 12")).toBeTruthy();
    expect(screen.getByRole("img", { name: /Записи за часом/ }).querySelectorAll("rect.bad")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Показати старіші" }));
    await screen.findByText("Показано записів: 200.");
    expect(new URLSearchParams(audits()[1].path.split("?")[1]).get("before")).toBe("401");
    fireEvent.click(screen.getByRole("button", { name: /^Завантажено файл/ }));
    await waitFor(() => expect(audits()).toHaveLength(3));
    expect(new URLSearchParams(audits()[2].path.split("?")[1]).get("action")).toBe("upload.read");
    await screen.findByText("Показано записів: 100.");
    fireEvent.click(screen.getByRole("button", { name: "Зміни прав" }));
    await waitFor(() => expect(audits()).toHaveLength(4));
    expect(new URLSearchParams(audits()[3].path.split("?")[1]).get("action")).toBe("grant.*,ownership.*");
  });

  it("Scenario: One agent's denials for a day - lists them in order with their policies", async () => {
    openAudit({ "/v1/audit": { status: 200, body: { records: [denial, second] } } });
    fireEvent.change(await screen.findByRole("textbox", { name: "Хто діяв" }), { target: { value: " sp:research-agent " } });
    fireEvent.change(screen.getByRole("combobox", { name: "Рішення" }), { target: { value: "deny" } });
    fireEvent.change(screen.getByLabelText("Від"), { target: { value: "2026-12-19T00:00" } });
    fireEvent.change(screen.getByLabelText("До"), { target: { value: "2026-12-20T00:00" } });
    await screen.findByText("Показано записів: 2.");
    fireEvent.click(screen.getByRole("button", { name: "Шукати" }));
    await waitFor(() => expect(audits()).toHaveLength(2));
    await screen.findByText("Показано записів: 2.");
    const rows = screen.getAllByRole("row").filter((r) => r.querySelector("th[scope=row]"));
    expect(rows.map((r) => r.querySelector("th")?.textContent)).toEqual(["41", "42"]);
    expect(rows[0].textContent).toContain("deny-agents-orders");
    expect(rows[0].textContent).toContain("від імені user:bob");
    const asked = new URLSearchParams(audits()[1].path.split("?")[1]);
    expect(asked.get("actor")).toBe("sp:research-agent");
    expect(asked.get("decision")).toBe("deny");
    expect(asked.get("from")).toBe(new Date("2026-12-19T00:00").toISOString());
    expect(asked.get("to")).toBe(new Date("2026-12-20T00:00").toISOString());
    expect(asked.get("limit")).toBe("100");
    expect(asked.has("object")).toBe(false);
  });

  it("opens one record, lists all records of its request and saves the result to a file", async () => {
    openAudit({ "/v1/audit": { status: 200, body: { records: [denial] } } });
    fireEvent.click(await screen.findByRole("button", { name: "Відкрити запис 41" }));
    const region = screen.getByRole("region", { name: "Запис 41" });
    expect(region.textContent).toContain("bb22");
    expect(region.textContent).toContain("aa11");
    expect(region.textContent).toContain("no SELECT");
    expect(region.textContent).toContain("q-7");

    const made: Blob[] = [];
    const create = vi.fn((b: Blob) => {
      made.push(b);
      return "blob:x";
    });
    const revoke = vi.fn();
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke }));
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    fireEvent.click(screen.getByRole("button", { name: "Зберегти як JSON" }));
    expect(click).toHaveBeenCalledTimes(1);
    expect(revoke).toHaveBeenCalledWith("blob:x");
    expect(JSON.parse(await made[0].text())[0].seq).toBe(41);
    fireEvent.click(screen.getByRole("button", { name: "Зберегти як CSV" }));
    expect(await made[1].text()).toContain('"41","2026-12-19T10:00:00Z","sp:research-agent","user:bob","trino.allow"');
    click.mockRestore();

    fireEvent.click(within(region).getByRole("button", { name: "Усі записи цього запиту" }));
    await waitFor(() => expect(audits()).toHaveLength(2));
    const asked = new URLSearchParams(audits()[1].path.split("?")[1]);
    expect([...asked.keys()].sort()).toEqual(["limit", "order", "request_id", "summary"]);
    expect(asked.get("request_id")).toBe("q-7");
    await screen.findByRole("button", { name: "Відкрити запис 41" });
    expect(screen.queryByRole("region", { name: "Запис 41" })).toBeNull();
  });

  it("Scenario: Chain broken - shows the first broken sequence number", async () => {
    const routes = openAudit({ "/v1/audit/verify": { status: 200, body: { intact: false, first_broken_seq: 17, head: "x" } } });
    fireEvent.click(await screen.findByRole("button", { name: "Перевірити ланцюжок" }));
    const alert = await screen.findByText(/Ланцюжок порушено/);
    expect(alert.getAttribute("role")).toBe("alert");
    expect(alert.textContent).toContain("17");
    routes["/v1/audit/verify"] = { status: 200, body: { intact: true, first_broken_seq: 0, head: "x" } };
    fireEvent.click(screen.getByRole("button", { name: "Перевірити ланцюжок" }));
    expect(await screen.findByText(/Ланцюжок цілий/)).toBeTruthy();
    routes["/v1/audit/verify"] = { status: 500, body: {} };
    fireEvent.click(screen.getByRole("button", { name: "Перевірити ланцюжок" }));
    expect(await screen.findByText(/500/)).toBeTruthy();
    expect(screen.queryByText(/Ланцюжок цілий/)).toBeNull();
  });

  it("Scenario: Hidden route called directly - a refusal or a failure is never shown as an empty result", async () => {
    const routes = openAudit({ "/v1/audit": { status: 403, body: {} } }, { status: 200, body: { sign_in: true, user: "bob", groups: ["staff"], csrf: "c-2", security: false } });
    expect(screen.queryByRole("link", { name: "Аудит" })).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: "Шукати" }));
    expect((await screen.findByText("Журнал аудиту читає лише служба безпеки.")).getAttribute("role")).toBe("alert");
    expect(screen.queryByText(/записів немає/)).toBeNull();
    routes["/v1/audit"] = { status: 400, body: {} };
    fireEvent.click(screen.getByRole("button", { name: "Шукати" }));
    expect(await screen.findByText(/Сервіс не прийняв цей пошук/)).toBeTruthy();
    routes["/v1/audit"] = { status: 503, body: {} };
    fireEvent.click(screen.getByRole("button", { name: "Шукати" }));
    expect(await screen.findByText(/503/)).toBeTruthy();
    routes["/v1/audit"] = { status: 200, body: { records: [] } };
    fireEvent.click(screen.getByRole("button", { name: "Шукати" }));
    expect(await screen.findByText("За цим пошуком записів немає.")).toBeTruthy();
  });
});

describe("policies and operations", () => {
  const ops = { status: 200, body: { sign_in: true, user: "carol", groups: ["ostrog-operators"], csrf: "c-3", security: false, operator: true } };
  const inForce = { version: "v7", change_rules: "r2", policies: [{ id: "sales-segment", description: "Sales sees its own segment", effect: "row_filter", row_filter: "mktsegment = ${principal.attr.segment}" }, { id: "mask-pii", effect: "mask", mask: "'(hidden)'" }] };

  function openOps(routes: Record<string, { status: number; body: unknown }>, ses = ops) {
    const live: Record<string, { status: number; body: unknown }> = { ...up, "/v1/session": ses, "/v1/uploads/config": { status: 200, body: { enabled: false } }, "/v1/policies": { status: 200, body: inForce }, "/v1/settings/uploads": { status: 404, body: {} }, ...routes };
    answer(live);
    window.history.replaceState(null, "", BASE + "operations");
    render(<App />);
    return live;
  }

  const SETTING = "/v1/settings/uploads";
  const byDefault = { grace_seconds: 2592000, source: "default", default_days: 30, min_days: 1, max_days: 365 };
  const stored = { ...byDefault, grace_seconds: 1209600, source: "setting", setting_days: 14, configured_seconds: 172800, changed: "not-a-date", changed_by: "user:carol" };

  it("Scenario: an operator changes the period - shows what is in force, saves whole days and can return to the configuration", async () => {
    const routes = openOps({ [SETTING]: { status: 200, body: byDefault } });
    expect(await screen.findByRole("heading", { name: "Строк відновлення видалених файлів" })).toBeTruthy();
    expect(screen.getByText("30 дн. (стандартне значення)")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Повернути значення з конфігурації" })).toBeNull();
    const field = screen.getByRole("spinbutton", { name: "Строк у днях, від 1 до 365" }) as HTMLInputElement;
    expect(field.value).toBe("30");
    // Scenario: out of range - nothing is sent.
    for (const bad of ["0", "366", "1.5"]) {
      fireEvent.change(field, { target: { value: bad } });
      fireEvent.submit(screen.getByRole("form", { name: "Строк відновлення видалених файлів" }));
      expect((await screen.findByText("Вкажіть ціле число днів від 1 до 365. Нічого не змінено.")).getAttribute("role")).toBe("alert");
    }
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
    routes[SETTING] = { status: 200, body: stored };
    fireEvent.change(field, { target: { value: "14" } });
    fireEvent.click(screen.getByRole("button", { name: "Зберегти строк" }));
    expect((await screen.findByText("Строк збережено. Він діє для файлів, які видалять відтепер.")).getAttribute("role")).toBe("status");
    const put = calls.find((c) => c.method === "PUT");
    expect(put?.path).toBe(SETTING);
    expect(JSON.parse(put?.body ?? "{}")).toEqual({ grace_days: 14 });
    expect(put?.headers["X-Ostrog-CSRF"]).toBe("c-3");
    // Scenario: the configuration file also sets a period - the page says both.
    expect(screen.getByText("14 дн. (задано тут)")).toBeTruthy();
    expect(screen.getByText("user:carol, not-a-date")).toBeTruthy();
    expect(screen.getByText("2 дн.")).toBeTruthy();
    // Scenario: the setting is removed.
    routes[SETTING] = { status: 200, body: { ...byDefault, grace_seconds: 129600, source: "configuration", configured_seconds: 129600 } };
    fireEvent.click(screen.getByRole("button", { name: "Повернути значення з конфігурації" }));
    expect(await screen.findByText("Збережений строк прибрано. Діє значення з конфігурації або стандартне.")).toBeTruthy();
    expect(calls.find((c) => c.method === "DELETE")?.headers["X-Ostrog-CSRF"]).toBe("c-3");
    expect(screen.getByText("36 год (з файлу конфігурації)")).toBeTruthy();
    expect((screen.getByRole("spinbutton", { name: "Строк у днях, від 1 до 365" }) as HTMLInputElement).value).toBe("2");
  });

  it("Scenario: uploads are off, not an operator, audit storage is down - no section, or an error and no change", async () => {
    openOps({});
    await screen.findByRole("button", { name: "Перечитати політики" });
    expect(screen.queryByRole("heading", { name: "Строк відновлення видалених файлів" })).toBeNull();
    cleanup();
    openOps({ [SETTING]: { status: 503, body: {} } });
    expect((await screen.findByText("Строк відновлення не вдалося прочитати або зберегти. Нічого не змінено.")).getAttribute("role")).toBe("alert");
    cleanup();
    for (const [status, text] of [[403, "Змінювати строк може лише оператор. Нічого не змінено."], [400, "Вкажіть ціле число днів від 1 до 365. Нічого не змінено."], [503, "Строк відновлення не вдалося прочитати або зберегти. Нічого не змінено."]] as const) {
      const routes = openOps({ [SETTING]: { status: 200, body: stored } });
      await screen.findByText("14 дн. (задано тут)");
      routes[SETTING] = { status, body: {} };
      fireEvent.click(screen.getByRole("button", { name: status === 400 ? "Зберегти строк" : "Повернути значення з конфігурації" }));
      expect((await screen.findByText(text)).getAttribute("role")).toBe("alert");
      expect(screen.getByText("14 дн. (задано тут)")).toBeTruthy();
      cleanup();
    }
    // A reader of the policies who is not an operator gets no such section.
    calls.length = 0;
    openOps({ [SETTING]: { status: 200, body: stored } }, { status: 200, body: { ...ops.body, operator: false, security: true } });
    await screen.findByRole("row", { name: /^sales-segment/ });
    expect(screen.queryByRole("heading", { name: "Строк відновлення видалених файлів" })).toBeNull();
    expect(calls.some((c) => c.path === SETTING)).toBe(false);
  });

  it("Scenario: Operator reloads policies - shows the set in force and runs the reload in the person's name", async () => {
    const routes = openOps({ "/v1/policies/reload": { status: 200, body: { applied: true, version: "v8" } } });
    expect((await screen.findByRole("link", { name: "Операції" })).getAttribute("aria-current")).toBe("page");
    const row = await screen.findByRole("row", { name: /^sales-segment/ });
    expect(row.textContent).toContain("row_filter");
    expect(row.textContent).toContain("Sales sees its own segment");
    expect(screen.getByRole("row", { name: /^mask-pii/ }).textContent).toContain("'(hidden)'");
    expect(screen.getByText("v7")).toBeTruthy();
    expect(screen.getByText("r2")).toBeTruthy();
    routes["/v1/policies"] = { status: 200, body: { ...inForce, version: "v8" } };
    fireEvent.click(screen.getByRole("button", { name: "Перечитати політики" }));
    const done = await screen.findByText("Виконано: Перечитати політики.");
    expect(done.parentElement?.getAttribute("role")).toBe("status");
    const call = calls.find((c) => c.path === "/v1/policies/reload");
    expect(call?.method).toBe("POST");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-3");
    expect(call?.headers.Authorization).toBeUndefined();
    await waitFor(() => expect(screen.getAllByText("v8").length).toBeGreaterThan(0));
  });

  it("Scenario: Reload fails its tests - shows the error with the version that stays in force", async () => {
    openOps({ "/v1/policies/reload": { status: 422, body: { applied: false, error: "policies: test \"sales\" failed", active: "v7" } } });
    fireEvent.click(await screen.findByRole("button", { name: "Перечитати політики" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Не виконано: Перечитати політики.");
    expect(alert.textContent).toContain('test "sales" failed');
    expect(alert.textContent).toContain("Діє попередня версія: v7.");
  });

  it("runs sync and discovery and shows what the service reported, also when it failed", async () => {
    const routes = openOps({ "/v1/identity/sync": { status: 200, body: { created: 2, updated: 1, removed: 0, skipped: 0, failed: false } }, "/v1/catalog/discover": { status: 502, body: { error: "unity catalog is not configured", run: { registered: 0, updated: 0, invalid: 0 } } }, "/v1/change-rules/reload": { status: 200, body: { applied: true, version: "r3" } } });
    fireEvent.click(await screen.findByRole("button", { name: "Синхронізувати людей і групи" }));
    const done = await screen.findByText("Виконано: Синхронізувати людей і групи.");
    expect(done.parentElement?.textContent).toContain("created2");
    fireEvent.click(screen.getByRole("button", { name: "Знайти нові таблиці в каталозі" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("unity catalog is not configured");
    fireEvent.click(screen.getByRole("button", { name: "Перечитати правила змін" }));
    expect((await screen.findByText("Виконано: Перечитати правила змін.")).parentElement?.textContent).toContain("r3");
    routes["/v1/identity/sync"] = { status: 503, body: {} };
    fireEvent.click(screen.getByRole("button", { name: "Синхронізувати людей і групи" }));
    expect(await screen.findByText(/503/)).toBeTruthy();
  });

  it("Scenario: Policy draft validated - shows the result and says the active set is unchanged", async () => {
    const routes = openOps({ "/v1/policies/validate": { status: 200, body: { valid: false, error: "policy x: unknown effect" } } });
    fireEvent.change(await screen.findByRole("textbox", { name: "Текст файла політик" }), { target: { value: "policies: []" } });
    fireEvent.click(screen.getByRole("button", { name: "Перевірити, не застосовуючи" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("unknown effect");
    expect(alert.textContent).toContain("діє той самий набір");
    const call = calls.find((c) => c.path === "/v1/policies/validate");
    expect(call?.body).toBe("policies: []");
    expect(call?.headers["X-Ostrog-CSRF"]).toBe("c-3");
    routes["/v1/policies/validate"] = { status: 200, body: { valid: true, version: "v9", policies: 3 } };
    fireEvent.click(screen.getByRole("button", { name: "Перевірити, не застосовуючи" }));
    expect(await screen.findByText(/версія v9, політик 3/)).toBeTruthy();
    expect(screen.getByText("v7")).toBeTruthy();
  });

  it("Scenario: Non-operator calls an operator action - security reads the policies but gets no actions; others get neither", async () => {
    openOps({}, { status: 200, body: { sign_in: true, user: "alice", groups: ["security"], csrf: "c-1", security: true, operator: false } });
    await screen.findByRole("row", { name: /^sales-segment/ });
    expect(screen.queryByRole("button", { name: "Перечитати політики" })).toBeNull();
    expect(screen.queryByRole("textbox", { name: "Текст файла політик" })).toBeNull();
    cleanup();
    openOps({ "/v1/policies": { status: 403, body: {} } }, { status: 200, body: { sign_in: true, user: "bob", groups: ["staff"], csrf: "c-2", security: false, operator: false } });
    expect((await screen.findByText(/доступний операторам і службі безпеки/)).getAttribute("role")).toBe("alert");
    expect(screen.queryByRole("link", { name: "Операції" })).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("says when the service refuses an action the page offered, and shows a failed read as an error", async () => {
    const routes = openOps({ "/v1/policies/reload": { status: 403, body: {} } });
    fireEvent.click(await screen.findByRole("button", { name: "Перечитати політики" }));
    expect(await screen.findByText(/доступний операторам і службі безпеки/)).toBeTruthy();
    cleanup();
    routes["/v1/policies"] = { status: 503, body: {} };
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toContain("503");
    expect(screen.queryByRole("table")).toBeNull();
  });
});

