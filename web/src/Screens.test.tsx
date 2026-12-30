// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, BASE } from "./App";

type Route = { status: number; body: unknown };
let calls: { path: string; method: string; body: string }[] = [];
let live: Record<string, Route> = {};

function open(path: string, routes: Record<string, Route>, security = false) {
  live = {
    "/v1/session": { status: 200, body: { sign_in: true, user: "alice", groups: ["staff"], csrf: "c-1", security } },
    "/v1/uploads/config": { status: 200, body: { enabled: true, max_bytes: 5 << 20, extensions: ["csv"], classes: ["public"], schemas: ["main.web"] } },
    ...routes,
  };
  window.history.replaceState(null, "", BASE + path);
  render(<App />);
}

beforeEach(() => {
  calls = [];
  window.localStorage.clear();
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      calls.push({ path, method, body: typeof init?.body === "string" ? init.body : "" });
      const r = live[method + " " + path] ?? live[path.split("?")[0]];
      if (!r) throw new TypeError("network");
      return new Response(JSON.stringify(r.body), { status: r.status });
    }),
  );
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const file = (object: string, file_name: string, size: number, more: object = {}) => ({ object, file_name, size, sha256: "x", owner: "user:alice", created: "2026-12-01T10:00:00Z", data_class: "public", owned_by: "user:alice", readable: true, may_delete: true, may_edit: true, kind: file_name.endsWith("pdf") ? "document" : "data", folder: "", version: 1, ...more });

describe("Files", () => {
  const files = { status: 200, body: { files: [file("main.web.a", "a.csv", 2048, { folder: "звіти/2026" }), file("main.web.b", "b.pdf", 10, { data_class: "restricted", delete_waits: true }), file("main.hr.c", "c.csv", 5, { readable: false, may_delete: false, owned_by: "user:rita" })] } };
  const names = () => screen.getAllByRole("row").map((r) => r.querySelector("th[scope=row] a")?.textContent).filter(Boolean);

  it("lists files by schema, type and text, and sorts them", async () => {
    open("files", { "/v1/files": files });
    expect(await screen.findByText(/Файлів: 3, разом 2/)).toBeTruthy();
    expect(screen.getByText("2 KB")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Розмір" }));
    expect(names()).toEqual(["a.csv", "b.pdf", "c.csv"]);
    fireEvent.click(screen.getByRole("button", { name: /^Розмір/ }));
    expect(names()).toEqual(["c.csv", "b.pdf", "a.csv"]);
    fireEvent.click(screen.getByRole("button", { name: /^main.web/ }));
    expect(names()).toEqual(["b.pdf", "a.csv"]);
    fireEvent.click(screen.getByRole("button", { name: "Дані 1" }));
    expect(names()).toEqual(["a.csv"]);
    fireEvent.click(screen.getByRole("button", { name: /^Усі файли/ }));
    fireEvent.click(screen.getByRole("button", { name: "Дані 2" }));
    fireEvent.click(screen.getByRole("button", { name: /^звіти/ }));
    expect(names()).toEqual(["a.csv"]);
    fireEvent.click(screen.getByRole("button", { name: "Плиткою" }));
    expect(screen.getByRole("article", { name: "a.csv" })).toBeTruthy();
    expect(window.localStorage.getItem("ostrog.files.grid")).toBe("1");
    fireEvent.change(screen.getByRole("searchbox", { name: /Назва файлу/ }), { target: { value: "zzz" } });
    expect(screen.getByText("За цими умовами файлів немає.")).toBeTruthy();
  });

  it("shows the beginning of a file on request only, and offers nothing for one that may not be read", async () => {
    open("files", { "/v1/files": files, "/v1/files/main.web.a/preview": { status: 200, body: { kind: "table", columns: ["city"], rows: [["Київ"]], truncated: true } } });
    const button = await screen.findByRole("button", { name: "Перегляд: a.csv" });
    expect(calls.some((c) => c.path.endsWith("/preview"))).toBe(false);
    expect(screen.queryByRole("link", { name: "Завантажити: c.csv" })).toBeNull();
    expect(screen.getByRole("link", { name: "Завантажити: a.csv" }).getAttribute("href")).toBe("/v1/files/main.web.a");
    fireEvent.click(button);
    expect(await screen.findByRole("cell", { name: "Київ" })).toBeTruthy();
    expect(screen.getByText("Показано лише початок файлу.")).toBeTruthy();
    expect(calls.filter((c) => c.path.endsWith("/preview"))).toHaveLength(1);
    // One that may not be read opens with its facts only.
    fireEvent.click(screen.getByRole("button", { name: "Перегляд: c.csv" }));
    expect(await screen.findByText(/не маєте права читати його вміст/)).toBeTruthy();
    expect(calls.filter((c) => c.path.endsWith("/preview"))).toHaveLength(1);
  });

  it("deletes the selected files after asking, and says what waits and what failed", async () => {
    open("files", { "/v1/files": files, "DELETE /v1/files/main.web.a": { status: 200, body: { purge_after: "2027-01-01T00:00:00Z" } }, "DELETE /v1/files/main.web.b": { status: 202, body: {} } });
    fireEvent.click(await screen.findByRole("checkbox", { name: "Вибрати всі, які можна видалити" }));
    fireEvent.click(screen.getByRole("button", { name: "Видалити вибрані (2)" }));
    expect(screen.getByText(/чекатимуть на погодження безпекою: 1/)).toBeTruthy();
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Так, видалити" }));
    expect(await screen.findByText(/Видалено файлів: 1\. Чекають на погодження: 1\./)).toBeTruthy();
    delete live["DELETE /v1/files/main.web.a"];
    live["/v1/files/main.web.a"] = { status: 503, body: {} };
    fireEvent.click(screen.getByRole("checkbox", { name: "Вибрати a.csv" }));
    fireEvent.click(screen.getByRole("button", { name: "Видалити вибрані (1)" }));
    fireEvent.click(screen.getByRole("button", { name: "Так, видалити" }));
    expect((await screen.findByText(/Не вдалося видалити: a.csv/)).getAttribute("role")).toBe("alert");
  });

  it("shows a list that cannot be read as an error, not as an empty list", async () => {
    open("files", { "/v1/files": { status: 503, body: {} } });
    expect(await screen.findByText(/503/)).toBeTruthy();
    expect(screen.queryByText(/поки немає/)).toBeNull();
  });
});

const access = {
  name: "main.web",
  level: 2,
  owner: "user:alice",
  owner_from: "main",
  may_manage: true,
  may_transfer: true,
  privileges: ["USE_SCHEMA", "BROWSE", "SELECT", "MODIFY", "CREATE_VOLUME", "MANAGE"],
  mine: ["BROWSE", "SELECT"],
  listed: true,
  grants: [{ grantee: "group:staff", privilege: "SELECT", from: "main.web" }, { grantee: "group:staff", privilege: "USE_CATALOG", from: "main" }],
};
const places = { status: 200, body: { securables: [{ name: "main", level: 1, grants: 1, may_manage: true }, { name: "main.web", level: 2, grants: 1, may_manage: true }, { name: "main.web.pages", level: 3, type: "table", grants: 0, may_manage: true }] } };
const people = { status: 200, body: { principals: [{ ref: "group:staff", kind: "group", members: 7 }, { ref: "user:bob", kind: "user", groups: ["staff"] }] } };

describe("Permissions", () => {
  const routes = () => ({ "/v1/access": places, "/v1/principals": people, "/v1/access/main.web": { status: 200, body: access } });

  it("shows who holds what and where it comes from, and gives a set of rights", async () => {
    open("permissions", routes());
    fireEvent.click(await screen.findByRole("button", { name: /^web/ }));
    const row = (await screen.findByRole("rowheader", { name: "group:staff" })).closest("tr") as HTMLElement;
    expect(within(row).getByRole("button", { name: "Забрати SELECT у group:staff" })).toBeTruthy();
    expect(within(row).queryByRole("button", { name: /Забрати USE_CATALOG/ })).toBeNull();
    expect(row.textContent).toContain("USE_CATALOG з main");
    expect(window.location.search).toBe("?on=main.web");
    fireEvent.change(screen.getByRole("combobox", { name: "Кому" }), { target: { value: " user:bob " } });
    fireEvent.click(screen.getByRole("button", { name: "Редагує" }));
    live["/v1/access/main.web/grant"] = { status: 200, body: { ...access, grants: [...access.grants, { grantee: "user:bob", privilege: "MODIFY", from: "main.web" }] } };
    fireEvent.click(screen.getByRole("button", { name: "Дати" }));
    expect(await screen.findByRole("rowheader", { name: "user:bob" })).toBeTruthy();
    expect(JSON.parse(calls.find((c) => c.method === "POST")?.body ?? "")).toEqual({ grantee: "user:bob", privileges: ["BROWSE", "SELECT", "MODIFY"] });
  });

  it("asks before it takes a right away, and says when nothing was changed", async () => {
    open("permissions?on=main.web", { ...routes(), "/v1/access/main.web/revoke": { status: 503, body: {} } });
    fireEvent.click(await screen.findByRole("button", { name: "Забрати SELECT у group:staff" }));
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    for (const [status, text] of [[503, /нічого не змінено/], [403, /лише власник або той, хто має MANAGE/], [400, /Вкажіть активного користувача/]] as const) {
      live["/v1/access/main.web/revoke"] = { status, body: {} };
      fireEvent.click(screen.getByRole("button", { name: "Забрати" }));
      expect((await screen.findByText(text)).getAttribute("role")).toBe("alert");
    }
    live["/v1/access/main.web/revoke"] = { status: 200, body: { ...access, grants: [] } };
    fireEvent.click(screen.getByRole("button", { name: "Забрати" }));
    expect(await screen.findByText("Окрім власника, доступу ніхто не має.")).toBeTruthy();
  });

  it("gives another owner, also when the person then loses sight of the object", async () => {
    open("permissions?on=main.web", { ...routes(), "/v1/access/main.web/owner": { status: 200, body: { name: "main.web", hidden: true } } });
    fireEvent.click(await screen.findByRole("button", { name: "Змінити власника" }));
    fireEvent.change(screen.getByRole("combobox", { name: "Новий власник" }), { target: { value: "user:bob" } });
    fireEvent.click(screen.getByRole("button", { name: "Передати" }));
    expect(await screen.findByText(/більше не маєте права бачити/)).toBeTruthy();
  });

  it("shows what one person was given and through what", async () => {
    open("permissions", { ...routes(), "/v1/principals/user%3Abob/access": { status: 200, body: { access: [{ name: "main.web", via: "group:staff", privileges: ["SELECT"] }, { name: "main.web.pages", via: "user:bob", owner: true }] } } });
    fireEvent.click(await screen.findByRole("button", { name: "За людьми" }));
    fireEvent.click(screen.getByRole("button", { name: "user:bob" }));
    expect((await screen.findByRole("row", { name: /main.web SELECT group:staff/ }))).toBeTruthy();
    expect(screen.getByRole("row", { name: /main.web.pages Власник напряму/ })).toBeTruthy();
  });

  it("offers no change to someone who does not manage the object, and does not pretend that nobody has access", async () => {
    open("permissions?on=main.web", { ...routes(), "/v1/principals": { status: 403, body: {} }, "/v1/access/main.web": { status: 200, body: { ...access, may_manage: false, may_transfer: false, listed: false, grants: [] } } });
    expect(await screen.findByText(/Список прав бачать власник/)).toBeTruthy();
    for (const name of ["Дати", "Змінити власника", "За людьми"]) expect(screen.queryByRole("button", { name })).toBeNull();
    expect(screen.queryByText(/доступу ніхто не має/)).toBeNull();
  });
});

describe("Types of objects", () => {
  const page = (type: string) => ({ name: "main.web.x", type, data_class: "public", readable: true, columns: type === "function" ? [{ name: "title", type: "string" }] : [], classes: ["public"], actions: [], tag_dictionary: {} });

  it("names each type, and shows columns only where there can be any", async () => {
    for (const [type, name, heading] of [["view", "Представлення", "Колонки"], ["function", "Функція", "Параметри"], ["volume", "Том", null], ["model", "Модель", null], ["dashboard", "dashboard", "Колонки"]] as const) {
      open("catalog/main.web.x", { "/v1/catalog/objects/main.web.x": { status: 200, body: page(type) } });
      expect(await screen.findByText(name)).toBeTruthy();
      if (heading) expect(screen.getByRole("heading", { name: heading })).toBeTruthy();
      else expect(screen.queryByRole("heading", { name: "Колонки" })).toBeNull();
      cleanup();
    }
  });

  it("filters the catalog by schema", async () => {
    open("catalog", { "/v1/catalog/search": { status: 200, body: { total: 0, offset: 0, items: [], types: [{ value: "volume", count: 1 }], classes: [], tags: [], owners: [], schemas: [{ value: "main.web", count: 2 }] } } });
    expect(await screen.findByRole("checkbox", { name: /Том/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^web/ }));
    await waitFor(() => expect(calls.some((c) => c.path.includes("schema=main.web"))).toBe(true));
  });

  it("gives security the object's records in a tab, and nobody else", async () => {
    const routes = { "/v1/catalog/objects/main.web.x": { status: 200, body: page("table") }, "/v1/audit": { status: 200, body: { records: [{ seq: 9, time: "2026-12-19T10:00:00Z", actor: "user:bob", action: "grant.create", object: "main.web.x", decision: "allow" }] } } };
    open("catalog/main.web.x", routes, true);
    fireEvent.click(await screen.findByRole("tab", { name: "Журнал" }));
    expect(await screen.findByText("Дано право")).toBeTruthy();
    expect(calls.find((c) => c.path.startsWith("/v1/audit"))?.path).toContain("object=main.web.x");
    cleanup();
    open("catalog/main.web.x", routes);
    await screen.findByRole("tab", { name: "Огляд" });
    expect(screen.queryByRole("tab", { name: "Журнал" })).toBeNull();
  });
});

describe("The first page and the catalog", () => {
  const items = [{ name: "main.web.pages", type: "view", data_class: "public", owner: "user:alice", comment: "Most read", readable: true }, { name: "main.hr.people", type: "table", data_class: "personal", owner: "user:rita", readable: false }];
  const found = { status: 200, body: { total: 2, offset: 0, items, types: [{ value: "view", count: 1 }, { value: "table", count: 1 }], classes: [{ value: "public", count: 1 }], tags: [], owners: [], schemas: [{ value: "main.web", count: 1 }, { value: "main.hr", count: 1 }] } };
  const home = { status: 200, body: { waiting: [{ id: 3, object: "main.web.pages", field: "description", requester: "user:dave", status: "open", created: new Date().toISOString(), may_decide: true }, { id: 4, object: "main.hr.people", field: "data_class", requester: "user:alice", status: "open", created: "2026-12-01T10:00:00Z", may_withdraw: true }], changes: [{ object: "main.web.pages", number: "1.1", time: "2026-12-01T10:00:00Z", actor: "user:rita", changes: [{ field: "description", new: "Most read" }] }] } };

  it("starts with the person's data, what waits for them and what changed", async () => {
    open("", { "/v1/catalog/search": found, "/v1/home": home });
    expect(await screen.findByRole("heading", { name: "Вітаю, alice" })).toBeTruthy();
    expect(calls.some((c) => c.path === "/v1/catalog/search?owner=user%3Aalice&limit=50")).toBe(true);
    expect(await screen.findByText("вирішуєте ви")).toBeTruthy();
    expect(screen.getByText("ваш запит")).toBeTruthy();
    expect(screen.getByText(/опис: додано «Most read»|опис.*Most read/)).toBeTruthy();
    expect(screen.getAllByRole("searchbox")).toHaveLength(1);
    fireEvent.click(screen.getByRole("link", { name: /Представлення/ }));
    expect(window.location.pathname + window.location.search).toBe(BASE + "catalog?type=view");
    await waitFor(() => expect(calls.at(-1)?.path).toBe("/v1/catalog/search?type=view&limit=50"));
  });

  it("shows a part that cannot be read as an error", async () => {
    open("", { "/v1/catalog/search": found, "/v1/home": { status: 503, body: {} } });
    expect(await screen.findByText(/503/)).toBeTruthy();
    expect(screen.queryByText("Нічого не чекає.")).toBeNull();
  });

  it("searches from any page and leads to the catalog", async () => {
    open("state", { "/healthz": { status: 200, body: {} }, "/readyz": { status: 200, body: {} }, "/v1/catalog/search": found });
    fireEvent.change(await screen.findByRole("searchbox"), { target: { value: " people " } });
    fireEvent.click(screen.getByRole("button", { name: "Знайти" }));
    expect(await screen.findByRole("heading", { name: "Пошук: people" })).toBeTruthy();
    expect(window.location.search).toBe("?q=people");
    expect((screen.getByRole("searchbox") as HTMLInputElement).value).toBe("people");
  });

  it("shows an object beside the list without leaving it, and closes on Escape", async () => {
    open("catalog", { "/v1/catalog/search": found, "/v1/catalog/objects/main.web.pages": { status: 200, body: { ...items[0], columns: [{ name: "url", type: "string" }, { name: "who", masked: true }], classes: [], actions: [], tag_dictionary: {} } } });
    fireEvent.click(await screen.findByRole("article", { name: "main.web.pages" }));
    const look = await screen.findByRole("complementary", { name: "Швидкий перегляд: main.web.pages" });
    expect(await within(look).findByText("Колонок: 2")).toBeTruthy();
    expect(within(look).getByText("значення замасковано")).toBeTruthy();
    expect(window.location.pathname).toBe(BASE + "catalog");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("complementary", { name: /Швидкий перегляд/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Швидкий перегляд: main.web.pages" }));
    fireEvent.click(await screen.findByRole("link", { name: "Відкрити сторінку" }));
    expect(window.location.pathname).toBe(BASE + "catalog/main.web.pages");
  });
});

describe("A file's folder and versions", () => {
  const one = { status: 200, body: { files: [file("main.web.a", "a.png", 10, { kind: "image", version: 2 })] } };
  const contents = { status: 200, body: { contents: [{ version: 2, file_name: "a.png", size: 10, created: "2026-12-02T10:00:00Z", by: "user:rita", current: true }, { version: 1, file_name: "old.png", size: 5, created: "2026-12-01T10:00:00Z", by: "user:alice" }] } };
  it("shows an image, moves it, replaces it and offers the earlier version", async () => {
    open("files", { "/v1/files": one, "/v1/files/main.web.a/preview": { status: 200, body: { kind: "image" } }, "GET /v1/files/main.web.a/contents": contents, "PATCH /v1/files/main.web.a": { status: 200, body: {} }, "PUT /v1/files/main.web.a/contents?file=b.png": { status: 200, body: { version: 3 } }, "PUT /v1/files/main.web.a/contents?file=c.pdf": { status: 400, body: {} } });
    fireEvent.click(await screen.findByRole("button", { name: "Перегляд: a.png" }));
    expect((await screen.findByRole("img", { name: "main.web.a" })).getAttribute("src")).toBe("/v1/files/main.web.a/view");
    expect((await screen.findByRole("link", { name: "Завантажити версію 1" })).getAttribute("href")).toBe("/v1/files/main.web.a?version=1");
    fireEvent.change(screen.getByRole("textbox", { name: "Папка" }), { target: { value: " лого " } });
    fireEvent.click(screen.getByRole("button", { name: "Перемістити" }));
    expect(await screen.findByText("Файл переміщено.")).toBeTruthy();
    expect(calls.find((c) => c.method === "PATCH")?.body).toBe('{"folder":"лого"}');
    const pick = screen.getByLabelText("Додати нову версію");
    fireEvent.change(pick, { target: { files: [new File(["x"], "b.png")] } });
    expect(await screen.findByText(/Нову версію збережено/)).toBeTruthy();
    fireEvent.change(pick, { target: { files: [new File(["x"], "c.pdf")] } });
    expect((await screen.findByText(/має бути файлом того самого типу/)).getAttribute("role")).toBe("alert");
  });
});

describe("Schemas", () => {
  const web = { name: "main.web", description: "Сайт", data_class: "public", max_class: "internal", owner: "user:alice", source: "unity_catalog", objects: { table: 2 }, total: 2, may_describe: true, may_classify: true, may_add_files: true };
  const crm = { name: "main.crm", objects: {}, total: 0, unsorted: 3, may_classify: true };
  const list = { status: 200, body: { schemas: [crm, web], create_in: ["main"], classes: ["public", "internal", "personal"], sees_unsorted: true } };
  const empty = { status: 200, body: { total: 0, offset: 0, items: [], types: [], classes: [], tags: [], owners: [] } };

  it("lists schemas, empty ones too, and makes a new one that then opens", async () => {
    open("schemas", { "GET /v1/schemas": list, "/v1/catalog/search": empty });
    expect((await screen.findByRole("article", { name: "main.crm" })).textContent).toContain("без класу");
    expect(screen.getByText(/Знайдено об'єкти без класу даних: 3/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Створити схему" }));
    const make = screen.getByRole("button", { name: "Створити" }) as HTMLButtonElement;
    expect(make.disabled).toBe(true);
    fireEvent.change(screen.getByRole("textbox", { name: "Назва латиницею" }), { target: { value: "marketing" } });
    fireEvent.change(screen.getByRole("combobox", { name: "Виберіть клас" }), { target: { value: "internal" } });
    live["POST /v1/schemas"] = { status: 409, body: {} };
    fireEvent.click(make);
    expect((await screen.findByText("Така схема вже є.")).getAttribute("role")).toBe("alert");
    live["POST /v1/schemas"] = { status: 201, body: { ...web, name: "main.marketing" } };
    fireEvent.click(make);
    await waitFor(() => expect(window.location.pathname).toBe(BASE + "schemas/main.marketing"));
    expect(JSON.parse(calls.filter((c) => c.method === "POST").at(-1)?.body ?? "")).toEqual({ catalog: "main", name: "marketing", description: "", data_class: "internal" });
  });

  it("describes a schema and offers no class above its limit", async () => {
    open("schemas/main.web", { "GET /v1/schemas": list, "/v1/catalog/search": empty, "/v1/access/main.web": { status: 200, body: { ...access, may_manage: false, listed: false, grants: [] } }, "PATCH /v1/schemas/main.web": { status: 200, body: web } });
    fireEvent.click(await screen.findByRole("button", { name: "Редагувати" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Опис" }), { target: { value: "Наш сайт" } });
    fireEvent.click(screen.getByRole("button", { name: "Зберегти" }));
    expect(await screen.findByText(/Збережено/)).toBeTruthy();
    expect(calls.find((c) => c.method === "PATCH")?.body).toBe('{"description":"Наш сайт"}');
    const pick = screen.getByRole("combobox", { name: "Виберіть клас" }) as HTMLSelectElement;
    expect(Array.from(pick.options).map((o) => o.value)).toEqual(["", "public", "internal"]);
  });

  it("opens what was unsorted once security gives the schema a class; an operator only sees it", async () => {
    const groups = [{ schema: "main.crm", source: "trino", objects: [{ name: "main.crm.leads", type: "table", columns: 4 }] }];
    open("unsorted", { "GET /v1/unsorted": { status: 200, body: { groups, classes: ["public", "internal"], may_classify: true } }, "PATCH /v1/schemas/main.crm": { status: 200, body: crm } }, true);
    fireEvent.change(await screen.findByRole("combobox", { name: "Виберіть клас" }), { target: { value: "internal" } });
    live["GET /v1/unsorted"] = { status: 200, body: { groups: [], classes: [], may_classify: true } };
    fireEvent.click(screen.getByRole("button", { name: "Відкрити" }));
    expect(await screen.findByText(/Усе розібрано/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "main.crm" })).toBeTruthy();
    cleanup();
    open("unsorted", { "GET /v1/unsorted": { status: 200, body: { groups, classes: [], may_classify: false } } });
    expect(await screen.findByText("Клас призначає служба безпеки.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Відкрити" })).toBeNull();
  });
});

describe("Files of a connected bucket", () => {
  it("offers no change to them, says where they lie, and draws a long list in parts", async () => {
    const many = Array.from({ length: 230 }, (_, i) => file(`files.docs.f${i}`, `f${i}.csv`, i, { source: "archive", may_edit: false, may_delete: false, sha256: "" }));
    open("files", { "/v1/files": { status: 200, body: { files: many } }, "/v1/files/files.docs.f0/preview": { status: 200, body: { kind: "none" } } });
    expect(await screen.findAllByRole("rowheader")).toHaveLength(200);
    fireEvent.click(screen.getByRole("button", { name: "Показати ще (лишилося 30)" }));
    expect(screen.getAllByRole("rowheader")).toHaveLength(230);
    fireEvent.click(screen.getByRole("button", { name: "Перегляд: f0.csv" }));
    expect(await screen.findByText(/Ostrog лише читає його/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Перемістити" })).toBeNull();
    expect(calls.some((c) => c.path.endsWith("/contents"))).toBe(false);
  });
});
