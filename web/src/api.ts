// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

/** A failed or refused request. Screens show it as an error, never as an empty result. */
export class ApiError extends Error {
  constructor(readonly status: number | null) {
    super(status === null ? "unreachable" : `status ${status}`);
  }
}

export interface ServiceState {
  ready: boolean;
  policies?: string;
  objects?: number;
  audit?: string;
}

async function getJSON(path: string, accept: number[]): Promise<{ status: number; body: unknown }> {
  let res: Response;
  try {
    res = await fetch(path, { headers: { Accept: "application/json" }, credentials: "same-origin" });
  } catch {
    throw new ApiError(null);
  }
  if (!accept.includes(res.status)) throw new ApiError(res.status);
  try {
    return { status: res.status, body: await res.json() };
  } catch {
    throw new ApiError(res.status);
  }
}

/** Liveness first, then readiness. "Not ready" is an answer; anything else is an error. */
export async function serviceState(): Promise<ServiceState> {
  await getJSON("/healthz", [200]);
  const { status, body } = await getJSON("/readyz", [200, 503]);
  if (status === 503) return { ready: false };
  const b = body as Record<string, unknown>;
  return {
    ready: true,
    policies: typeof b.policies === "string" ? b.policies : undefined,
    objects: typeof b.objects === "number" ? b.objects : undefined,
    audit: typeof b.audit === "string" ? b.audit : undefined,
  };
}

/** Whether sign-in is offered and who is signed in. The page never gets a token. */
export interface Session {
  signIn: boolean;
  user?: string;
  groups: string[];
  /** The value a changing request echoes back. It is not a credential. */
  csrf?: string;
}

export async function session(): Promise<Session> {
  const { body } = await getJSON("/v1/session", [200]);
  const b = body as Record<string, unknown>;
  return {
    signIn: b.sign_in === true,
    user: typeof b.user === "string" ? b.user : undefined,
    groups: Array.isArray(b.groups) ? b.groups.filter((g): g is string => typeof g === "string") : [],
    csrf: typeof b.csrf === "string" ? b.csrf : undefined,
  };
}

/** Ends the session on the server. */
export async function signOut(csrf: string): Promise<void> {
  let res: Response;
  try {
    res = await fetch("/ui/auth/logout", { method: "POST", headers: { "X-Ostrog-CSRF": csrf }, credentials: "same-origin" });
  } catch {
    throw new ApiError(null);
  }
  if (res.status !== 204) throw new ApiError(res.status);
}

/** Where the browser goes to sign in; it comes back to the page it left. */
export function signInAddress(path: string): string {
  return "/ui/auth/login?return=" + encodeURIComponent(path);
}

export interface Count {
  value: string;
  count: number;
}

/** An object in a result list: what it is, never what it holds. */
export interface CatalogItem {
  name: string;
  type: string;
  dataClass: string;
  owner: string;
  comment: string;
  tags: Record<string, string>;
  readable: boolean;
}

export interface CatalogPage {
  total: number;
  offset: number;
  items: CatalogItem[];
  types: Count[];
  classes: Count[];
  tags: Count[];
  owners: Count[];
}

export interface CatalogQuery {
  q: string;
  types: string[];
  classes: string[];
  tags: string[];
  owners: string[];
  offset: number;
}

export const CATALOG_PAGE = 50;

/** The query as an address: the same text the screen keeps in its own address. */
export function catalogParams(query: CatalogQuery): URLSearchParams {
  const p = new URLSearchParams();
  if (query.q) p.set("q", query.q);
  for (const v of query.types) p.append("type", v);
  for (const v of query.classes) p.append("class", v);
  for (const v of query.tags) p.append("tag", v);
  for (const v of query.owners) p.append("owner", v);
  if (query.offset > 0) p.set("offset", String(query.offset));
  return p;
}

function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function countList(v: unknown): Count[] {
  if (!Array.isArray(v)) throw new ApiError(200);
  return v.map((c: Record<string, unknown>) => ({ value: str(c.value), count: typeof c.count === "number" ? c.count : 0 }));
}

/** Objects the signed-in person holds BROWSE on, with the counts of every filter. */
export async function searchCatalog(query: CatalogQuery): Promise<CatalogPage> {
  const params = catalogParams(query);
  params.set("limit", String(CATALOG_PAGE));
  const { body } = await getJSON("/v1/catalog/search?" + params.toString(), [200]);
  const b = body as Record<string, unknown>;
  if (typeof b.total !== "number" || !Array.isArray(b.items)) throw new ApiError(200);
  return {
    total: b.total,
    offset: typeof b.offset === "number" ? b.offset : 0,
    items: b.items.map((i: Record<string, unknown>) => ({
      name: str(i.name),
      type: str(i.type),
      dataClass: str(i.data_class),
      owner: str(i.owner),
      comment: str(i.comment),
      tags: i.tags && typeof i.tags === "object" ? (i.tags as Record<string, string>) : {},
      readable: i.readable === true,
    })),
    types: countList(b.types),
    classes: countList(b.classes),
    tags: countList(b.tags),
    owners: countList(b.owners),
  };
}

export interface ObjectColumn {
  name: string;
  type: string;
  masked: boolean;
  tags: Record<string, string>;
}

export interface ObjectAction {
  action: string;
  allowed: boolean;
  reason: string;
}

export interface ObjectPage extends CatalogItem {
  rowFiltered: boolean;
  columns: ObjectColumn[];
  classes: string[];
  maxClass: string;
  actions: ObjectAction[];
}

function tagMap(v: unknown): Record<string, string> {
  return v && typeof v === "object" ? (v as Record<string, string>) : {};
}

/** One object's page. A hidden object answers 404, exactly like a missing one. */
export async function objectPage(name: string): Promise<ObjectPage> {
  const { body } = await getJSON("/v1/catalog/objects/" + encodeURIComponent(name), [200]);
  const b = body as Record<string, unknown>;
  if (typeof b.name !== "string" || !Array.isArray(b.columns) || !Array.isArray(b.actions) || !Array.isArray(b.classes)) throw new ApiError(200);
  return {
    name: b.name,
    type: str(b.type),
    dataClass: str(b.data_class),
    owner: str(b.owner),
    comment: str(b.comment),
    tags: tagMap(b.tags),
    readable: b.readable === true,
    rowFiltered: b.row_filtered === true,
    columns: b.columns.map((c: Record<string, unknown>) => ({ name: str(c.name), type: str(c.type), masked: c.masked === true, tags: tagMap(c.tags) })),
    classes: b.classes.filter((c): c is string => typeof c === "string"),
    maxClass: str(b.max_class),
    actions: b.actions.map((a: Record<string, unknown>) => ({ action: str(a.action), allowed: a.allowed === true, reason: str(a.reason) })),
  };
}

/** Changes an object's data class. "review" means the change waits for security. */
export async function changeClass(csrf: string, object: string, dataClass: string): Promise<"applied" | "review"> {
  let res: Response;
  try {
    res = await fetch("/v1/objects/class", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Ostrog-CSRF": csrf },
      credentials: "same-origin",
      body: JSON.stringify({ object, class: dataClass }),
    });
  } catch {
    throw new ApiError(null);
  }
  if (res.status === 200) return "applied";
  if (res.status === 202) return "review";
  throw new ApiError(res.status);
}
