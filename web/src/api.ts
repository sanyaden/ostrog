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
  /** Whether the service counts this person in the security role. It checks again on every call. */
  security: boolean;
  /** Whether this person is in the operators group. The service checks again on every call. */
  operator: boolean;
}

export async function session(): Promise<Session> {
  const { body } = await getJSON("/v1/session", [200]);
  const b = body as Record<string, unknown>;
  return {
    signIn: b.sign_in === true,
    user: typeof b.user === "string" ? b.user : undefined,
    groups: Array.isArray(b.groups) ? b.groups.filter((g): g is string => typeof g === "string") : [],
    csrf: typeof b.csrf === "string" ? b.csrf : undefined,
    security: b.security === true,
    operator: b.operator === true,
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
  /** The kind of a file, such as "document"; empty for anything else. */
  format: string;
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
  schemas: Count[];
  formats: Count[];
}

export interface CatalogQuery {
  q: string;
  types: string[];
  classes: string[];
  tags: string[];
  owners: string[];
  schemas: string[];
  formats: string[];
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
  for (const v of query.schemas) p.append("schema", v);
  for (const v of query.formats) p.append("format", v);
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
      format: str(i.format),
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
    schemas: b.schemas === undefined ? [] : countList(b.schemas),
    formats: b.formats === undefined ? [] : countList(b.formats),
  };
}

export interface ObjectColumn {
  name: string;
  type: string;
  masked: boolean;
  tags: Record<string, string>;
  /** The column's description. */
  comment: string;
}

export interface ObjectAction {
  action: string;
  allowed: boolean;
  reason: string;
  /** What the change rules do with an allowed change: "apply", "wait" or "refuse". */
  outcome: string;
  /** Who approves a change that waits: "owner" or "security". */
  approver: string;
}

export interface ObjectPage extends CatalogItem {
  rowFiltered: boolean;
  columns: ObjectColumn[];
  classes: string[];
  maxClass: string;
  actions: ObjectAction[];
  /** The governed tags a person may choose from: key to allowed values. */
  tagDictionary: Record<string, string[]>;
  /** Set for an uploaded file. */
  file: UploadedFile | null;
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
    format: str(b.format),
    dataClass: str(b.data_class),
    owner: str(b.owner),
    comment: str(b.comment),
    tags: tagMap(b.tags),
    readable: b.readable === true,
    rowFiltered: b.row_filtered === true,
    columns: b.columns.map((c: Record<string, unknown>) => ({ name: str(c.name), type: str(c.type), masked: c.masked === true, tags: tagMap(c.tags), comment: str(c.comment) })),
    classes: b.classes.filter((c): c is string => typeof c === "string"),
    maxClass: str(b.max_class),
    actions: b.actions.map((a: Record<string, unknown>) => ({ action: str(a.action), allowed: a.allowed === true, reason: str(a.reason), outcome: str(a.outcome), approver: str(a.approver) })),
    tagDictionary: b.tag_dictionary && typeof b.tag_dictionary === "object" ? (b.tag_dictionary as Record<string, string[]>) : {},
    file: uploaded(b.file),
  };
}

async function post(path: string, csrf: string, body: unknown): Promise<Response> {
  try {
    return await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Ostrog-CSRF": csrf },
      credentials: "same-origin",
      body: JSON.stringify(body),
    });
  } catch {
    throw new ApiError(null);
  }
}

async function answerBody(res: Response): Promise<Record<string, unknown>> {
  try {
    return (await res.json()) as Record<string, unknown>;
  } catch {
    throw new ApiError(res.status);
  }
}

/** True when a 403 says that a change rule, not a missing privilege, refused the change. */
async function ruled(res: Response): Promise<boolean> {
  if (res.status !== 403) return false;
  try {
    return ((await res.json()) as Record<string, unknown>).refused_by_rule === true;
  } catch {
    return false;
  }
}

/**
 * What became of a save: "changed" at once, "same" (nothing differed), "waiting" for
 * approval, "partly" (some fields changed, the others wait), or "ruled" (a change rule
 * refused it and nothing changed).
 */
export type SaveResult = "changed" | "same" | "waiting" | "partly" | "ruled";

/** Saves a description, tags, or both. The change rules decide what applies at once. */
export async function editObject(csrf: string, object: string, change: { description?: string; tags?: Record<string, string> }): Promise<SaveResult> {
  const res = await post("/v1/objects/edit", csrf, { object, ...change });
  if (await ruled(res.clone())) return "ruled";
  if (res.status !== 200 && res.status !== 202) throw new ApiError(res.status);
  const b = await answerBody(res);
  const waiting = Array.isArray(b.waiting) && b.waiting.length > 0;
  if (b.changed === true) return waiting ? "partly" : "changed";
  return waiting ? "waiting" : "same";
}

/**
 * Changes an object's data class. "review" means a lowering waits for security,
 * "waiting" that a raise waits for approval, "ruled" that a change rule refused it.
 */
export async function changeClass(csrf: string, object: string, dataClass: string): Promise<"applied" | "review" | "waiting" | "ruled"> {
  const res = await post("/v1/objects/class", csrf, { object, class: dataClass });
  if (await ruled(res.clone())) return "ruled";
  if (res.status === 200) return "applied";
  if (res.status !== 202) throw new ApiError(res.status);
  const waiting = (await answerBody(res)).waiting;
  const first = Array.isArray(waiting) ? (waiting[0] as Record<string, unknown> | undefined) : undefined;
  return first?.approver === "security" ? "review" : "waiting";
}

/** One field of a version: its value before and after. null means "not there". */
export interface FieldChange {
  field: string;
  old: string | null;
  new: string | null;
}

export interface ObjectVersion {
  number: string;
  time: string;
  actor: string;
  changes: FieldChange[];
}

function changeList(v: unknown): FieldChange[] {
  if (!Array.isArray(v)) throw new ApiError(200);
  return v.map((c: Record<string, unknown>) => ({ field: str(c.field), old: typeof c.old === "string" ? c.old : null, new: typeof c.new === "string" ? c.new : null }));
}

/** The object's versions, oldest first. The starting state, 1.0, is not in the list. */
export async function objectVersions(name: string): Promise<ObjectVersion[]> {
  const { body } = await getJSON("/v1/catalog/objects/" + encodeURIComponent(name) + "/versions", [200]);
  const list = (body as Record<string, unknown>).versions;
  if (!Array.isArray(list)) throw new ApiError(200);
  return list.map((v: Record<string, unknown>) => ({ number: str(v.number), time: str(v.time), actor: str(v.actor), changes: changeList(v.changes) }));
}

/** Every field that differs between two versions, once, with both values. */
export async function compareVersions(name: string, from: string, to: string): Promise<FieldChange[]> {
  const q = new URLSearchParams({ from, to }).toString();
  const { body } = await getJSON("/v1/catalog/objects/" + encodeURIComponent(name) + "/versions/compare?" + q, [200]);
  return changeList((body as Record<string, unknown>).changes);
}

/** A proposal to change an object's description or one tag, for whoever may decide. */
export interface ChangeRequest {
  id: number;
  object: string;
  field: string;
  /** The proposed value; null proposes to remove what is there. */
  value: string | null;
  /** The value the object had when the request was filed. */
  base: string | null;
  /** The value the object has now. */
  current: string | null;
  reason: string;
  requester: string;
  assignee: string;
  /** The role that decides: "owner" or "security". */
  approver: string;
  status: string;
  created: string;
  decidedBy: string;
  decisionReason: string;
  /** What the signed-in person may do with this request. */
  mayDecide: boolean;
  mayWithdraw: boolean;
}

function orNull(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}

function request(v: unknown): ChangeRequest {
  const r = v as Record<string, unknown>;
  if (!r || typeof r.id !== "number" || typeof r.status !== "string") throw new ApiError(200);
  return {
    id: r.id,
    object: str(r.object),
    field: str(r.field),
    value: orNull(r.value),
    base: orNull(r.base),
    current: orNull(r.current),
    reason: str(r.reason),
    requester: str(r.requester),
    assignee: str(r.assignee),
    approver: str(r.approver),
    mayDecide: r.may_decide === true,
    mayWithdraw: r.may_withdraw === true,
    status: r.status,
    created: str(r.created),
    decidedBy: str(r.decided_by),
    decisionReason: str(r.decision_reason),
  };
}

/** The requests on an object, newest first. */
export async function objectRequests(name: string): Promise<ChangeRequest[]> {
  const { body } = await getJSON("/v1/catalog/objects/" + encodeURIComponent(name) + "/requests", [200]);
  const list = (body as Record<string, unknown>).requests;
  if (!Array.isArray(list)) throw new ApiError(200);
  return list.map(request);
}

/** What waits for the security role, oldest first. Only that role gets an answer. */
export async function reviewQueue(): Promise<ChangeRequest[]> {
  const { body } = await getJSON("/v1/reviews", [200]);
  const list = (body as Record<string, unknown>).reviews;
  if (!Array.isArray(list)) throw new ApiError(200);
  return list.map(request);
}

/** Proposes a new description or tag value. An empty value proposes to remove it. */
export async function fileRequest(csrf: string, object: string, field: string, value: string, reason: string): Promise<void> {
  const res = await post("/v1/requests", csrf, { object, field, value, reason });
  if (res.status !== 201) throw new ApiError(res.status);
}

/**
 * Approves, rejects or withdraws a request. "stale" means nothing was applied because the
 * object changed after the request was filed, or someone else closed the request first;
 * "passed" that the approval stands but the rules send the request on to security;
 * "ruled" that a change rule refuses the change.
 */
export async function decideRequest(csrf: string, id: number, decision: "approve" | "reject" | "withdraw", reason = ""): Promise<"done" | "stale" | "passed" | "ruled"> {
  const res = await post(`/v1/requests/${id}/${decision}`, csrf, { reason });
  if (await ruled(res.clone())) return "ruled";
  if (res.status === 200) return "done";
  if (res.status === 202) return "passed";
  if (res.status === 409) return "stale";
  throw new ApiError(res.status);
}

/** Where the browser downloads a schema's descriptions as CSV. */
export function descriptionsAddress(schema: string): string {
  return "/v1/catalog/schemas/" + encodeURIComponent(schema) + "/descriptions";
}

export interface ImportRow {
  line: number;
  object: string;
  column: string;
  outcome: string;
  reason: string;
  approver: string;
}

export interface ImportResult {
  trial: boolean;
  rows: ImportRow[];
  /** Columns of the file that an import never reads. */
  ignored: string[];
  counts: Record<string, number>;
}

function importResult(v: unknown): ImportResult {
  const b = v as Record<string, unknown>;
  if (!b || !Array.isArray(b.rows)) throw new ApiError(200);
  return {
    trial: b.trial === true,
    rows: b.rows.map((r: Record<string, unknown>) => ({
      line: typeof r.line === "number" ? r.line : 0,
      object: str(r.object),
      column: str(r.column),
      outcome: str(r.outcome),
      reason: str(r.reason),
      approver: str(r.approver),
    })),
    ignored: Array.isArray(b.ignored_columns) ? b.ignored_columns.filter((c): c is string => typeof c === "string") : [],
    counts: b.counts && typeof b.counts === "object" ? (b.counts as Record<string, number>) : {},
  };
}

/**
 * Sends a CSV of descriptions. Without apply it is a trial run that writes nothing.
 * `stopped` means a change could not be stored: the rows listed were done, the rest not.
 */
export async function importDescriptions(csrf: string, csv: string, apply: boolean): Promise<{ result: ImportResult; stopped: boolean }> {
  let res: Response;
  try {
    res = await fetch("/v1/descriptions/import" + (apply ? "?apply=true" : ""), {
      method: "POST",
      headers: { "Content-Type": "text/csv", "X-Ostrog-CSRF": csrf },
      credentials: "same-origin",
      body: csv,
    });
  } catch {
    throw new ApiError(null);
  }
  if (res.status === 200) return { result: importResult(await answerBody(res)), stopped: false };
  if (res.status === 503) {
    const partial = (await answerBody(res)).result;
    if (partial) return { result: importResult(partial), stopped: true };
  }
  throw new ApiError(res.status);
}

export interface UploadConfig {
  enabled: boolean;
  maxBytes: number;
  extensions: string[];
  classes: string[];
  /** The schemas this person may add files to. */
  schemas: string[];
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

/** Whether uploads are on, and their limits. */
export async function uploadConfig(): Promise<UploadConfig> {
  const { body } = await getJSON("/v1/uploads/config", [200]);
  const b = body as Record<string, unknown>;
  return { enabled: b.enabled === true, maxBytes: typeof b.max_bytes === "number" ? b.max_bytes : 0, extensions: strings(b.extensions), classes: strings(b.classes), schemas: strings(b.schemas) };
}

/** The stored facts of an uploaded file. */
export interface UploadedFile {
  object: string;
  fileName: string;
  size: number;
  sha256: string;
  owner: string;
  created: string;
  folder: string;
  version: number;
  /** The connected bucket the file lies in; empty for a file added here. */
  source: string;
}

function uploaded(v: unknown): UploadedFile | null {
  const b = v as Record<string, unknown> | null;
  if (!b || typeof b.object !== "string") return null;
  return { object: b.object, fileName: str(b.file_name), size: typeof b.size === "number" ? b.size : 0, sha256: str(b.sha256), owner: str(b.owner), created: str(b.created), folder: str(b.folder), version: typeof b.version === "number" ? b.version : 1, source: str(b.source) };
}

/** Sends a file into a schema. An empty name or class leaves the choice to the service. */
export async function uploadFile(csrf: string, what: { schema: string; name: string; dataClass: string; description: string; folder: string }, file: File): Promise<UploadedFile> {
  const q = new URLSearchParams({ schema: what.schema, file: file.name });
  if (what.name) q.set("name", what.name);
  if (what.dataClass) q.set("class", what.dataClass);
  if (what.description) q.set("description", what.description);
  if (what.folder) q.set("folder", what.folder);
  let res: Response;
  try {
    res = await fetch("/v1/uploads?" + q.toString(), { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-Ostrog-CSRF": csrf }, credentials: "same-origin", body: file });
  } catch {
    throw new ApiError(null);
  }
  if (res.status !== 201) throw new ApiError(res.status);
  const f = uploaded(await answerBody(res));
  if (!f) throw new ApiError(res.status);
  return f;
}

/** Where the browser downloads an uploaded file. */
export function fileAddress(object: string): string {
  return "/v1/files/" + encodeURIComponent(object);
}

/** A deleted file that can still be restored. */
export interface DeletedFile extends UploadedFile {
  deleted: string;
  deletedBy: string;
  /** When the file is removed for good. */
  purgeAfter: string;
}

/** The deleted files the signed-in person may still restore. */
export async function deletedFiles(): Promise<DeletedFile[]> {
  const { body } = await getJSON("/v1/files/deleted", [200]);
  const list = (body as Record<string, unknown>).files;
  if (!Array.isArray(list)) throw new ApiError(200);
  return list.flatMap((v: Record<string, unknown>) => {
    const f = uploaded(v);
    return f ? [{ ...f, deleted: str(v.deleted), deletedBy: str(v.deleted_by), purgeAfter: str(v.purge_after) }] : [];
  });
}

/**
 * Deletes an uploaded file. It can be restored until the time returned. A file of the
 * two highest data classes is not deleted: the answer is null, and the deletion waits
 * for approval by security.
 */
export async function deleteFile(csrf: string, object: string): Promise<string | null> {
  let res: Response;
  try {
    res = await fetch(fileAddress(object), { method: "DELETE", headers: { "X-Ostrog-CSRF": csrf }, credentials: "same-origin" });
  } catch {
    throw new ApiError(null);
  }
  if (res.status === 202) return null;
  if (res.status !== 200) throw new ApiError(res.status);
  return str((await answerBody(res)).purge_after);
}

/** Brings a deleted file back. */
export async function restoreFile(csrf: string, object: string): Promise<void> {
  const res = await post(fileAddress(object) + "/restore", csrf, {});
  if (res.status !== 200) throw new ApiError(res.status);
}

/** What the policy service would decide for a principal and an object. No data is read for it. */
export interface Explanation {
  principal: string;
  onBehalfOf: string;
  object: string;
  allow: boolean;
  reason: string;
  rowFilters: string[];
  masks: Record<string, string>;
  policies: string[];
  matched: string[];
}

/**
 * Asks why a principal is allowed or denied an object. An empty principal means the
 * signed-in person. The service decides who may ask about whom.
 */
export async function explainAccess(csrf: string, ask: { object: string; principal: string; onBehalfOf: string; columns: string[] }): Promise<Explanation> {
  const res = await post("/v1/explain", csrf, { object: ask.object, principal: ask.principal, on_behalf_of: ask.onBehalfOf, columns: ask.columns });
  if (res.status !== 200) throw new ApiError(res.status);
  const b = await answerBody(res);
  const d = b.decision as Record<string, unknown> | undefined;
  if (!d || typeof d.allow !== "boolean") throw new ApiError(200);
  const masks: Record<string, string> = {};
  if (d.masks && typeof d.masks === "object") {
    for (const [k, v] of Object.entries(d.masks as Record<string, unknown>)) if (typeof v === "string") masks[k] = v;
  }
  return { principal: str(b.principal), onBehalfOf: str(b.on_behalf_of), object: str(b.object), allow: d.allow, reason: str(d.reason), rowFilters: strings(d.row_filters), masks, policies: strings(d.policies), matched: strings(d.matched) };
}

/** One record of the audit log, as the service returns it. */
export interface AuditRecord {
  seq: number;
  time: string;
  actor: string;
  onBehalfOf: string;
  action: string;
  object: string;
  decision: string;
  policies: string[];
  requestId: string;
  /** The record's details, as JSON text; empty when it has none. */
  details: string;
  prevHash: string;
  hash: string;
}

/** What to look for in the audit log. Empty fields match anything. */
export interface AuditQuery {
  actor: string;
  onBehalfOf: string;
  object: string;
  action: string;
  decision: string;
  requestId: string;
  /** Any part of the actor, the action or the object. */
  text: string;
  /** RFC 3339 times, or empty. */
  from: string;
  to: string;
  limit: number;
}

export function auditParams(q: AuditQuery): URLSearchParams {
  const p = new URLSearchParams();
  const put = (k: string, v: string) => {
    if (v.trim() !== "") p.set(k, v.trim());
  };
  put("actor", q.actor);
  put("on_behalf_of", q.onBehalfOf);
  put("object", q.object);
  put("action", q.action);
  put("decision", q.decision);
  put("request_id", q.requestId);
  put("q", q.text);
  put("from", q.from);
  put("to", q.to);
  if (q.limit > 0) p.set("limit", String(q.limit));
  return p;
}

/** How many records hold a value. */
export type Tally = Count;

/** The counts of every record that matches a search, however many are shown. */
export interface AuditSummary {
  total: number;
  bucket: "hour" | "day";
  times: Tally[];
  denied: Tally[];
  decisions: Tally[];
  actions: Tally[];
  actors: Tally[];
  objects: Tally[];
}

export interface AuditPage {
  records: AuditRecord[];
  summary: AuditSummary | null;
}

function auditRecord(v: unknown): AuditRecord {
  const r = v as Record<string, unknown>;
  if (!r || typeof r.seq !== "number") throw new ApiError(200);
  return {
    seq: r.seq,
    time: str(r.time),
    actor: str(r.actor),
    onBehalfOf: str(r.on_behalf_of),
    action: str(r.action),
    object: str(r.object),
    decision: str(r.decision),
    policies: strings(r.policies),
    requestId: str(r.request_id),
    details: r.details === undefined || r.details === null ? "" : JSON.stringify(r.details, null, 2),
    prevHash: str(r.prev_hash),
    hash: str(r.hash),
  };
}

/**
 * Reads audit records, the newest first. `before` continues below a record already shown.
 * Only the security role gets an answer, and the read is itself recorded.
 */
export async function auditRecords(q: AuditQuery, more: { before?: number; summary?: boolean } = {}): Promise<AuditPage> {
  const p = auditParams(q);
  p.set("order", "newest");
  if (more.before) p.set("before", String(more.before));
  if (more.summary) p.set("summary", "true");
  const { body } = await getJSON("/v1/audit?" + p.toString(), [200]);
  const b = body as Record<string, unknown>;
  if (!Array.isArray(b.records)) throw new ApiError(200);
  const s = b.summary as Record<string, unknown> | undefined;
  return {
    records: b.records.map(auditRecord),
    summary: s
      ? {
          total: typeof s.total === "number" ? s.total : 0,
          bucket: s.bucket === "hour" ? "hour" : "day",
          times: countList(s.times),
          denied: countList(s.denied),
          decisions: countList(s.decisions),
          actions: countList(s.actions),
          actors: countList(s.actors),
          objects: countList(s.objects),
        }
      : null,
  };
}

/** Checks the hash chain of the audit log. firstBroken is 0 when the chain is intact. */
export async function verifyAudit(): Promise<{ intact: boolean; firstBroken: number }> {
  const { body } = await getJSON("/v1/audit/verify", [200]);
  const b = body as Record<string, unknown>;
  if (typeof b.intact !== "boolean") throw new ApiError(200);
  return { intact: b.intact, firstBroken: typeof b.first_broken_seq === "number" ? b.first_broken_seq : 0 };
}

/** One policy of the set in force, for reading only. */
export interface PolicyLine {
  id: string;
  description: string;
  effect: string;
  rowFilter: string;
  mask: string;
}

export interface PoliciesInForce {
  version: string;
  /** The version of the change rules in force; empty when the service does not say. */
  changeRules: string;
  policies: PolicyLine[];
}

/** The policy set in force. Operators and security read it; nobody changes it here. */
export async function policiesInForce(): Promise<PoliciesInForce> {
  const { body } = await getJSON("/v1/policies", [200]);
  const b = body as Record<string, unknown>;
  if (typeof b.version !== "string" || !Array.isArray(b.policies)) throw new ApiError(200);
  return {
    version: b.version,
    changeRules: str(b.change_rules),
    policies: b.policies.map((v) => {
      const p = (v ?? {}) as Record<string, unknown>;
      return { id: str(p.id), description: str(p.description), effect: typeof p.effect === "string" ? p.effect : JSON.stringify(p.effect ?? ""), rowFilter: str(p.row_filter), mask: str(p.mask) };
    }),
  };
}

export type OperatorAction = "policies" | "rules" | "sync" | "discover";

const ACTION_PATH: Record<OperatorAction, string> = { policies: "/v1/policies/reload", rules: "/v1/change-rules/reload", sync: "/v1/identity/sync", discover: "/v1/catalog/discover" };

/** What an operator action answered: done with its figures, or not done with the reason. */
export interface ActionResult {
  done: boolean;
  /** Why it was not done, in the service's words. */
  error: string;
  /** The version that stays in force after a reload that was refused. */
  active: string;
  /** What the service reported: a version, or counts. */
  facts: Record<string, string>;
}

/** Runs one operator action. A reload that fails its tests is an answer, not an error. */
export async function operatorAction(csrf: string, action: OperatorAction): Promise<ActionResult> {
  const res = await post(ACTION_PATH[action], csrf, {});
  if (res.status !== 200 && res.status !== 422 && res.status !== 502) throw new ApiError(res.status);
  const b = await answerBody(res);
  const facts: Record<string, string> = {};
  const from = res.status === 502 && b.run && typeof b.run === "object" ? (b.run as Record<string, unknown>) : b;
  for (const [k, v] of Object.entries(from)) {
    if (k === "error" || k === "active" || k === "applied" || k === "failed") continue;
    if (typeof v === "string" || typeof v === "number") facts[k] = String(v);
    else if (Array.isArray(v)) facts[k] = v.filter((x) => typeof x === "string").join(", ");
  }
  return { done: res.status === 200, error: str(b.error), active: str(b.active), facts };
}

/** How long a deleted file can be restored, and where that period comes from. */
export interface RestorePeriod {
  seconds: number;
  source: "setting" | "configuration" | "default";
  /** The stored setting in days; null when there is none. */
  settingDays: number | null;
  /** The period of the configuration file in seconds; 0 when it sets none. */
  configuredSeconds: number;
  minDays: number;
  maxDays: number;
  changed: string;
  changedBy: string;
}

const RESTORE_PERIOD = "/v1/settings/uploads";

function asRestorePeriod(b: Record<string, unknown>): RestorePeriod {
  const num = (v: unknown, or: number) => (typeof v === "number" && Number.isFinite(v) ? v : or);
  const source = b.source === "setting" || b.source === "configuration" ? b.source : "default";
  return {
    seconds: num(b.grace_seconds, 0),
    source,
    settingDays: typeof b.setting_days === "number" ? b.setting_days : null,
    configuredSeconds: num(b.configured_seconds, 0),
    minDays: num(b.min_days, 1),
    maxDays: num(b.max_days, 365),
    changed: str(b.changed),
    changedBy: str(b.changed_by),
  };
}

/** The restore period in force, for an operator; null when uploads are off. */
export async function restorePeriod(): Promise<RestorePeriod | null> {
  const { status, body } = await getJSON(RESTORE_PERIOD, [200, 404]);
  return status === 200 && body && typeof body === "object" ? asRestorePeriod(body as Record<string, unknown>) : null;
}

async function changeRestorePeriod(method: "PUT" | "DELETE", csrf: string, body?: unknown): Promise<RestorePeriod> {
  let res: Response;
  try {
    res = await fetch(RESTORE_PERIOD, {
      method,
      headers: { "Content-Type": "application/json", "X-Ostrog-CSRF": csrf },
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(null);
  }
  if (res.status !== 200) throw new ApiError(res.status);
  return asRestorePeriod(await answerBody(res));
}

/** Stores the restore period, in whole days. It applies to files deleted from now on. */
export function setRestorePeriod(csrf: string, days: number): Promise<RestorePeriod> {
  return changeRestorePeriod("PUT", csrf, { grace_days: days });
}

/** Removes the stored restore period: the configuration's value or the default applies again. */
export function resetRestorePeriod(csrf: string): Promise<RestorePeriod> {
  return changeRestorePeriod("DELETE", csrf);
}

/** Checks a policy file without applying it: its schema and its own tests. */
export async function validatePolicies(csrf: string, source: string): Promise<{ valid: boolean; error: string; version: string; policies: number }> {
  let res: Response;
  try {
    res = await fetch("/v1/policies/validate", { method: "POST", headers: { "Content-Type": "text/plain", "X-Ostrog-CSRF": csrf }, credentials: "same-origin", body: source });
  } catch {
    throw new ApiError(null);
  }
  if (res.status !== 200) throw new ApiError(res.status);
  const b = await answerBody(res);
  if (typeof b.valid !== "boolean") throw new ApiError(200);
  return { valid: b.valid, error: str(b.error), version: str(b.version), policies: typeof b.policies === "number" ? b.policies : 0 };
}


/** An uploaded file in the list of files. `owner` is who added it, `ownedBy` who owns it now. */
export interface ListedFile extends UploadedFile {
  dataClass: string;
  description: string;
  ownedBy: string;
  kind: string;
  mayEdit: boolean;
  readable: boolean;
  mayDelete: boolean;
  deleteWaits: boolean;
}

/** The uploaded files the signed-in person may see. */
export async function listFiles(): Promise<ListedFile[]> {
  const { body } = await getJSON("/v1/files", [200]);
  const list = (body as Record<string, unknown>).files;
  if (!Array.isArray(list)) throw new ApiError(200);
  return list.flatMap((v: Record<string, unknown>) => {
    const f = uploaded(v);
    return f ? [{ ...f, dataClass: str(v.data_class), description: str(v.description), ownedBy: str(v.owned_by), kind: str(v.kind), mayEdit: v.may_edit === true, readable: v.readable === true, mayDelete: v.may_delete === true, deleteWaits: v.delete_waits === true }] : [];
  });
}

/** The beginning of a file. "none" is a file whose beginning says nothing to a person. */
export interface FilePreview {
  kind: "table" | "text" | "image" | "pdf" | "none";
  columns: string[];
  rows: string[][];
  text: string;
  truncated: boolean;
}

/** Reads the beginning of a file. It is a read of the data, and is recorded as one. */
export async function previewFile(object: string): Promise<FilePreview> {
  const { body } = await getJSON(fileAddress(object) + "/preview", [200]);
  const b = body as Record<string, unknown>;
  return {
    kind: b.kind === "table" || b.kind === "text" || b.kind === "image" || b.kind === "pdf" ? b.kind : "none",
    columns: strings(b.columns),
    rows: Array.isArray(b.rows) ? b.rows.map(strings) : [],
    text: str(b.text),
    truncated: b.truncated === true,
  };
}

/** A catalog, a schema or an object whose access the person may look at. */
export interface Securable {
  name: string;
  level: number;
  type: string;
  dataClass: string;
  owner: string;
  grants: number;
  mayManage: boolean;
}

export async function listAccess(): Promise<Securable[]> {
  const { body } = await getJSON("/v1/access", [200]);
  const list = (body as Record<string, unknown>).securables;
  if (!Array.isArray(list)) throw new ApiError(200);
  return list.map((v: Record<string, unknown>) => ({ name: str(v.name), level: typeof v.level === "number" ? v.level : 3, type: str(v.type), dataClass: str(v.data_class), owner: str(v.owner), grants: typeof v.grants === "number" ? v.grants : 0, mayManage: v.may_manage === true }));
}

export interface GrantLine {
  grantee: string;
  privilege: string;
  /** The securable the grant is on: this one, or one above it. */
  from: string;
}

export interface Access {
  name: string;
  owner: string;
  ownerFrom: string;
  mayManage: boolean;
  mayTransfer: boolean;
  /** The privileges that can be given here. */
  privileges: string[];
  /** What the signed-in person holds here. */
  mine: string[];
  grants: GrantLine[];
  /** False when the list of grants is not for this person; then `grants` is empty. */
  listed: boolean;
}

function accessAnswer(v: unknown): Access {
  const b = v as Record<string, unknown>;
  if (!b || typeof b.name !== "string" || !Array.isArray(b.grants)) throw new ApiError(200);
  return {
    name: b.name,
    owner: str(b.owner),
    ownerFrom: str(b.owner_from),
    mayManage: b.may_manage === true,
    mayTransfer: b.may_transfer === true,
    privileges: strings(b.privileges),
    mine: strings(b.mine),
    grants: b.grants.map((g: Record<string, unknown>) => ({ grantee: str(g.grantee), privilege: str(g.privilege), from: str(g.from) })),
    listed: b.listed === true,
  };
}

export async function accessTo(name: string): Promise<Access> {
  const { body } = await getJSON("/v1/access/" + encodeURIComponent(name), [200]);
  return accessAnswer(body);
}

/** Gives or takes privileges, or gives another owner. null: the person no longer sees the page. */
export async function changeAccess(csrf: string, name: string, op: "grant" | "revoke" | "owner", grantee: string, privileges: string[] = []): Promise<Access | null> {
  const res = await post("/v1/access/" + encodeURIComponent(name) + "/" + op, csrf, op === "owner" ? { grantee } : { grantee, privileges });
  if (res.status !== 200) throw new ApiError(res.status);
  const b = await answerBody(res);
  return b.hidden === true ? null : accessAnswer(b);
}

export interface PrincipalEntry {
  ref: string;
  kind: string;
  groups: string[];
  members: number;
}

/** Who can receive access: active people, groups and agents. */
export async function listPrincipals(): Promise<PrincipalEntry[]> {
  const { body } = await getJSON("/v1/principals", [200]);
  const list = (body as Record<string, unknown>).principals;
  if (!Array.isArray(list)) throw new ApiError(200);
  return list.map((v: Record<string, unknown>) => ({ ref: str(v.ref), kind: str(v.kind), groups: strings(v.groups), members: typeof v.members === "number" ? v.members : 0 }));
}

export interface HeldAccess {
  name: string;
  via: string;
  owner: boolean;
  privileges: string[];
}

/** What one principal was given, directly or through its groups. */
export async function principalAccess(ref: string): Promise<HeldAccess[]> {
  const { body } = await getJSON("/v1/principals/" + encodeURIComponent(ref) + "/access", [200]);
  const list = (body as Record<string, unknown>).access;
  if (!Array.isArray(list)) throw new ApiError(200);
  return list.map((v: Record<string, unknown>) => ({ name: str(v.name), via: str(v.via), owner: v.owner === true, privileges: strings(v.privileges) }));
}

export interface RecentChange extends ObjectVersion {
  object: string;
}

/** The first page: what waits for the person, and the latest changes they may see. */
export async function homePage(): Promise<{ waiting: ChangeRequest[]; changes: RecentChange[] }> {
  const { body } = await getJSON("/v1/home", [200]);
  const b = body as Record<string, unknown>;
  if (!Array.isArray(b.waiting) || !Array.isArray(b.changes)) throw new ApiError(200);
  return {
    waiting: b.waiting.map(request),
    changes: b.changes.map((v: Record<string, unknown>) => ({ object: str(v.object), number: str(v.number), time: str(v.time), actor: str(v.actor), changes: changeList(v.changes) })),
  };
}

async function send(method: "PATCH" | "PUT", path: string, csrf: string, body: BodyInit, type: string): Promise<Record<string, unknown>> {
  let res: Response;
  try {
    res = await fetch(path, { method, headers: { "Content-Type": type, "X-Ostrog-CSRF": csrf }, credentials: "same-origin", body });
  } catch {
    throw new ApiError(null);
  }
  if (res.status !== 200) throw new ApiError(res.status);
  return answerBody(res);
}

/** Puts a file into a folder; "" is the top of the schema. */
export async function moveFile(csrf: string, object: string, folder: string): Promise<void> {
  await send("PATCH", fileAddress(object), csrf, JSON.stringify({ folder }), "application/json");
}

/** Gives a file new contents of the same type. Returns the number of the version. */
export async function replaceFile(csrf: string, object: string, file: File): Promise<number> {
  const b = await send("PUT", fileAddress(object) + "/contents?" + new URLSearchParams({ file: file.name }).toString(), csrf, file, "application/octet-stream");
  return typeof b.version === "number" ? b.version : 0;
}

export interface FileContents {
  version: number;
  fileName: string;
  size: number;
  created: string;
  by: string;
  current: boolean;
}

/** What a file has held, the newest first. */
export async function fileContents(object: string): Promise<FileContents[]> {
  const { body } = await getJSON(fileAddress(object) + "/contents", [200]);
  const list = (body as Record<string, unknown>).contents;
  if (!Array.isArray(list)) throw new ApiError(200);
  return list.map((v: Record<string, unknown>) => ({ version: typeof v.version === "number" ? v.version : 0, fileName: str(v.file_name), size: typeof v.size === "number" ? v.size : 0, created: str(v.created), by: str(v.by), current: v.current === true }));
}

export interface Schema {
  name: string;
  description: string;
  /** The class new objects take; empty keeps them closed. */
  dataClass: string;
  maxClass: string;
  owner: string;
  source: string;
  objects: Record<string, number>;
  total: number;
  unsorted: number;
  mayAddFiles: boolean;
  mayDescribe: boolean;
  mayClassify: boolean;
}

function schemaAnswer(v: unknown): Schema {
  const b = v as Record<string, unknown>;
  if (!b || typeof b.name !== "string") throw new ApiError(200);
  const n = (x: unknown) => (typeof x === "number" ? x : 0);
  return { name: b.name, description: str(b.description), dataClass: str(b.data_class), maxClass: str(b.max_class), owner: str(b.owner), source: str(b.source), objects: (b.objects ?? {}) as Record<string, number>, total: n(b.total), unsorted: n(b.unsorted), mayAddFiles: b.may_add_files === true, mayDescribe: b.may_describe === true, mayClassify: b.may_classify === true };
}

export interface SchemaList {
  schemas: Schema[];
  /** The catalogs this person may make a schema in. */
  createIn: string[];
  classes: string[];
  seesUnsorted: boolean;
}

export async function listSchemas(): Promise<SchemaList> {
  const { body } = await getJSON("/v1/schemas", [200]);
  const b = body as Record<string, unknown>;
  if (!Array.isArray(b.schemas)) throw new ApiError(200);
  return { schemas: b.schemas.map(schemaAnswer), createIn: strings(b.create_in), classes: strings(b.classes), seesUnsorted: b.sees_unsorted === true };
}

export async function createSchema(csrf: string, what: { catalog: string; name: string; description: string; dataClass: string }): Promise<Schema> {
  const res = await post("/v1/schemas", csrf, { catalog: what.catalog, name: what.name, description: what.description, data_class: what.dataClass });
  if (res.status !== 201) throw new ApiError(res.status);
  return schemaAnswer(await answerBody(res));
}

export async function changeSchema(csrf: string, name: string, change: { description?: string; dataClass?: string }): Promise<Schema> {
  return schemaAnswer(await send("PATCH", "/v1/schemas/" + encodeURIComponent(name), csrf, JSON.stringify({ description: change.description, data_class: change.dataClass }), "application/json"));
}

export interface UnsortedGroup {
  schema: string;
  source: string;
  maxClass: string;
  objects: { name: string; type: string; title: string; format: string; comment: string; columns: number }[];
}

/** What was found and stays closed until its schema gets a class. */
export async function unsorted(): Promise<{ groups: UnsortedGroup[]; classes: string[]; mayClassify: boolean }> {
  const { body } = await getJSON("/v1/unsorted", [200]);
  const b = body as Record<string, unknown>;
  if (!Array.isArray(b.groups)) throw new ApiError(200);
  return {
    groups: b.groups.map((g: Record<string, unknown>) => ({ schema: str(g.schema), source: str(g.source), maxClass: str(g.max_class), objects: (Array.isArray(g.objects) ? g.objects : []).map((o: Record<string, unknown>) => ({ name: str(o.name), type: str(o.type), title: str(o.title), format: str(o.format), comment: str(o.comment), columns: typeof o.columns === "number" ? o.columns : 0 })) })),
    classes: strings(b.classes),
    mayClassify: b.may_classify === true,
  };
}
