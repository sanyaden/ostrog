// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type AuditQuery, type AuditRecord, type AuditSummary, type Tally, auditRecords, verifyAudit } from "./api";
import { type T, saveAs } from "./Bits";
import { type Key, actionName } from "./i18n";

const PAGE = 100;
const EMPTY: AuditQuery = { actor: "", onBehalfOf: "", object: "", action: "", decision: "", requestId: "", text: "", from: "", to: "", limit: PAGE };

type Form = Omit<AuditQuery, "limit">;
const BLANK: Form = { actor: "", onBehalfOf: "", object: "", action: "", decision: "", requestId: "", text: "", from: "", to: "" };

const HOUR = 3600 * 1000;
const RANGES: { name: Key; ms: number }[] = [
  { name: "audit.range.hour", ms: HOUR },
  { name: "audit.range.day", ms: 24 * HOUR },
  { name: "audit.range.week", ms: 7 * 24 * HOUR },
  { name: "audit.range.month", ms: 30 * 24 * HOUR },
  { name: "audit.range.all", ms: 0 },
];
const VIEWS: { name: Key; set: Partial<Form> }[] = [
  { name: "audit.view.all", set: {} },
  { name: "audit.view.denied", set: { decision: "deny" } },
  { name: "audit.view.access", set: { action: "grant.*,ownership.*" } },
  { name: "audit.view.files", set: { action: "upload.*" } },
  { name: "audit.view.objects", set: { action: "object.*" } },
  { name: "audit.view.signins", set: { action: "web.*" } },
];

/** A local date and time from the form as an RFC 3339 instant, or "" when it is not one. */
function instant(local: string): string {
  if (local === "") return "";
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

function csvCell(v: string): string {
  // A cell a spreadsheet would run as a formula is written as text.
  const safe = /^[=+\-@\t\r]/.test(v) ? "'" + v : v;
  return '"' + safe.replaceAll('"', '""') + '"';
}

function csv(list: AuditRecord[]): string {
  const rows = list.map((r) => [String(r.seq), r.time, r.actor, r.onBehalfOf, r.action, r.object, r.decision, r.policies.join(" "), r.requestId, r.details.replace(/\s+/g, " "), r.hash]);
  return [["seq", "time", "actor", "on_behalf_of", "action", "object", "decision", "policies", "request_id", "details", "hash"], ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

/** The records over time: one bar for each hour or day that has any, refusals in their own colour. */
function Timeline({ summary, lang, t }: { summary: AuditSummary; lang: string; t: T }) {
  const denied = new Map(summary.denied.map((d) => [d.value, d.count]));
  const step = summary.bucket === "hour" ? HOUR : 24 * HOUR;
  const at = (v: string) => Date.parse(summary.bucket === "hour" ? v + ":00:00Z" : v + "T00:00:00Z");
  const first = summary.times[0];
  const last = summary.times[summary.times.length - 1];
  if (!first || !last) return null;
  const slots = Math.max(1, Math.round((at(last.value) - at(first.value)) / step) + 1);
  const top = Math.max(...summary.times.map((x) => x.count));
  const name = (v: string) => (summary.bucket === "hour" ? new Date(at(v)).toLocaleString(lang, { dateStyle: "short", timeStyle: "short" }) : new Date(at(v)).toLocaleDateString(lang, { timeZone: "UTC" }));
  const width = Math.min(100 / slots, 6);
  return (
    <figure className="timeline">
      <svg viewBox="0 0 100 24" preserveAspectRatio="none" role="img" aria-label={t("audit.timeline", { top })}>
        {summary.times.map((x) => {
          const left = ((at(x.value) - at(first.value)) / step) * (100 / slots);
          const h = Math.max(0.6, (x.count / top) * 24);
          const bad = ((denied.get(x.value) ?? 0) / top) * 24;
          return (
            <g key={x.value}>
              <title>{t("audit.bar", { when: name(x.value), n: x.count, denied: denied.get(x.value) ?? 0 })}</title>
              <rect className="bar" x={left} width={width * 0.85} y={24 - h} height={h} />
              {bad > 0 && <rect className="bar bad" x={left} width={width * 0.85} y={24 - bad} height={bad} />}
            </g>
          );
        })}
      </svg>
      <figcaption>
        <span>{name(first.value)}</span>
        <span>{name(last.value)}</span>
      </figcaption>
    </figure>
  );
}

function Top({ title, list, label, onPick }: { title: string; list: Tally[]; label?: (v: string) => string; onPick: (v: string) => void }) {
  const most = Math.max(1, ...list.map((x) => x.count));
  return (
    <div className="top-list">
      <h3>{title}</h3>
      {list.slice(0, 6).map((x) => (
        <button key={x.value} type="button" title={x.value} onClick={() => onPick(x.value)}>
          <span>{label ? label(x.value) : x.value}</span>
          <span className="count">{x.count}</span>
          <meter min={0} max={most} value={x.count} aria-hidden="true" />
        </button>
      ))}
    </div>
  );
}

function Details({ r, lang, t, children }: { r: AuditRecord; lang: string; t: T; children?: ReactNode }) {
  const fact = (label: Key, value: ReactNode) => (
    <>
      <dt>{t(label)}</dt>
      <dd>{value}</dd>
    </>
  );
  return (
    <div role="region" aria-label={t("audit.record", { seq: r.seq })}>
      <dl className="facts">
        {fact("audit.time", new Date(r.time).toLocaleString(lang) + " (" + r.time + ")")}
        {fact("audit.actor", r.actor)}
        {r.onBehalfOf && fact("audit.onBehalfOf", r.onBehalfOf)}
        {fact("audit.action", <code>{r.action}</code>)}
        {r.object && fact("desc.object", r.object)}
        {r.decision && fact("audit.decision", r.decision)}
        {r.policies.length > 0 && fact("explain.policies", r.policies.join(", "))}
        {r.requestId && fact("audit.requestId", r.requestId)}
        {fact("audit.hash", <code>{r.hash}</code>)}
        {fact("audit.prevHash", <code>{r.prevHash}</code>)}
      </dl>
      {r.details && <pre>{r.details}</pre>}
      {children}
    </div>
  );
}

/** Records, the newest first, under the day they belong to. One opens in its place. */
export function AuditTable({ list, lang, t, busy, onPick, onRequest }: { list: AuditRecord[]; lang: string; t: T; busy: boolean; onPick?: (set: Partial<Form>) => void; onRequest?: (id: string) => void }) {
  const [open, setOpen] = useState<number | null>(null);
  const pick = (value: string, set: Partial<Form>, text: ReactNode = value) =>
    onPick && value ? (
      <button type="button" className="link" title={t("audit.only", { value })} onClick={() => onPick(set)}>
        {text}
      </button>
    ) : (
      text
    );
  let day = "";
  return (
    <div className="table-wrap">
      <table className="log">
        <thead>
          <tr>
            <th scope="col">{t("audit.seq")}</th>
            <th scope="col">{t("audit.time")}</th>
            <th scope="col">{t("audit.actor")}</th>
            <th scope="col">{t("audit.action")}</th>
            <th scope="col">{t("desc.object")}</th>
            <th scope="col">{t("audit.decision")}</th>
            <th scope="col">{t("audit.more")}</th>
          </tr>
        </thead>
        {list.map((r) => {
          const d = new Date(r.time);
          const today = d.toLocaleDateString(lang, { dateStyle: "full" });
          const heads = today !== day;
          day = today;
          return (
            <tbody key={r.seq}>
              {heads && (
                <tr className="day">
                  <td colSpan={7}>{today}</td>
                </tr>
              )}
              <tr>
                <th scope="row">{r.seq}</th>
                <td className="nowrap">{d.toLocaleTimeString(lang)}</td>
                <td>
                  {pick(r.actor, { actor: r.actor })}
                  {r.onBehalfOf && <span className="sub">{t("audit.for", { user: r.onBehalfOf })}</span>}
                </td>
                <td>
                  {pick(r.action, { action: r.action }, actionName(lang, r.action))}
                  {r.policies.length > 0 && <span className="sub">{r.policies.join(", ")}</span>}
                </td>
                <td>{pick(r.object, { object: r.object })}</td>
                <td>{r.decision && <span className={r.decision === "deny" ? "badge danger" : r.decision === "allow" ? "badge ok" : "badge"}>{r.decision}</span>}</td>
                <td>
                  <button type="button" aria-expanded={open === r.seq} aria-label={t(open === r.seq ? "audit.close" : "audit.open", { seq: r.seq })} onClick={() => setOpen(open === r.seq ? null : r.seq)}>
                    {open === r.seq ? "−" : "+"}
                  </button>
                </td>
              </tr>
              {open === r.seq && (
                <tr className="opened">
                  <td colSpan={7}>
                    <Details r={r} lang={lang} t={t}>
                      {r.requestId && onRequest && (
                        <button type="button" disabled={busy} onClick={() => onRequest(r.requestId)}>
                          {t("audit.sameRequest")}
                        </button>
                      )}
                    </Details>
                  </td>
                </tr>
              )}
            </tbody>
          );
        })}
      </table>
    </div>
  );
}

/**
 * The audit log for the security role. Opening the screen reads the newest records once;
 * after that it reads only when the person asks, because every read is itself recorded.
 */
export function AuditPage({ lang, t, onError }: { lang: string; t: T; onError: (error: ApiError) => ReactNode }) {
  const [form, setForm] = useState<Form>(BLANK);
  const [range, setRange] = useState(7 * 24 * HOUR);
  const [asked, setAsked] = useState<AuditQuery>(EMPTY);
  const [list, setList] = useState<AuditRecord[] | null>(null);
  const [summary, setSummary] = useState<AuditSummary | null>(null);
  const [ended, setEnded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [chain, setChain] = useState<{ intact: boolean; firstBroken: number } | null>(null);
  const [forbidden, setForbidden] = useState(false);
  const [invalid, setInvalid] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const clear = () => {
    setForbidden(false);
    setInvalid(false);
    setError(null);
  };
  const failed = (e: unknown) => {
    const err = e instanceof ApiError ? e : new ApiError(null);
    if (err.status === 403) setForbidden(true);
    else if (err.status === 400) setInvalid(true);
    else setError(err);
  };

  const run = useCallback((f: Form, ms: number) => {
    const q: AuditQuery = { ...f, from: f.from ? instant(f.from) : ms > 0 ? new Date(Date.now() - ms).toISOString() : "", to: instant(f.to), limit: PAGE };
    setForm(f);
    setRange(ms);
    setAsked(q);
    setBusy(true);
    setList(null);
    setSummary(null);
    clear();
    auditRecords(q, { summary: true })
      .then((p) => {
        setList(p.records);
        setSummary(p.summary);
        setEnded(p.records.length < PAGE);
      })
      .catch(failed)
      .finally(() => setBusy(false));
  }, []);
  const opened = useRef(false);
  useEffect(() => {
    if (opened.current) return;
    opened.current = true;
    run(BLANK, 7 * 24 * HOUR);
  }, [run]);

  const older = () => {
    const last = list?.[list.length - 1];
    if (!list || !last) return;
    setBusy(true);
    clear();
    auditRecords(asked, { before: last.seq })
      .then((p) => {
        setList([...list, ...p.records]);
        setEnded(p.records.length < PAGE);
      })
      .catch(failed)
      .finally(() => setBusy(false));
  };

  const search = (event: FormEvent) => {
    event.preventDefault();
    run(form, range);
  };
  const narrow = (set: Partial<Form>) => run({ ...form, ...set }, range);

  const verify = () => {
    setBusy(true);
    setChain(null);
    clear();
    verifyAudit()
      .then(setChain)
      .catch(failed)
      .finally(() => setBusy(false));
  };

  const field = (key: "actor" | "onBehalfOf" | "object" | "action" | "requestId", label: Key) => (
    <label>
      <span>{t(label)}</span>
      <input type="text" value={form[key]} maxLength={300} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
    </label>
  );
  const applied = (["actor", "onBehalfOf", "object", "action", "decision", "requestId", "text"] as const).filter((k) => asked[k] !== "");

  return (
    <section aria-labelledby="page-title">
      <div className="page-head">
        <h1 id="page-title">{t("audit.title")}</h1>
        <button type="button" disabled={busy} onClick={verify}>
          {t("audit.verify")}
        </button>
      </div>
      <p className="hint">{t("audit.intro")}</p>
      <div className="chips" role="group" aria-label={t("audit.views")}>
        {VIEWS.map((v) => (
          <button key={v.name} type="button" disabled={busy} aria-pressed={(v.set.action ?? "") === asked.action && (v.set.decision ?? "") === asked.decision} onClick={() => run({ ...form, action: "", decision: "", ...v.set }, range)}>
            {t(v.name)}
          </button>
        ))}
      </div>
      <form className="filter-form" aria-label={t("audit.search")} onSubmit={search}>
        <label className="span-2">
          <span>{t("audit.text")}</span>
          <input type="search" value={form.text} maxLength={200} onChange={(e) => setForm({ ...form, text: e.target.value })} />
        </label>
        <label>
          <span>{t("audit.range")}</span>
          <select value={String(range)} disabled={form.from !== ""} onChange={(e) => run(form, Number(e.target.value))}>
            {RANGES.map((r) => (
              <option key={r.name} value={String(r.ms)}>
                {t(r.name)}
              </option>
            ))}
          </select>
        </label>
        <details className="more">
          <summary>{t("audit.exact")}</summary>
          <div className="filter-grid">
            {field("actor", "audit.actor")}
            {field("onBehalfOf", "audit.onBehalfOf")}
            {field("object", "desc.object")}
            {field("action", "audit.action")}
            <label>
              <span>{t("audit.decision")}</span>
              <select value={form.decision} onChange={(e) => setForm({ ...form, decision: e.target.value })}>
                <option value="">{t("audit.any")}</option>
                <option value="allow">allow</option>
                <option value="deny">deny</option>
              </select>
            </label>
            {field("requestId", "audit.requestId")}
            <label>
              <span>{t("audit.from")}</span>
              <input type="datetime-local" value={form.from} onChange={(e) => setForm({ ...form, from: e.target.value })} />
            </label>
            <label>
              <span>{t("audit.to")}</span>
              <input type="datetime-local" value={form.to} onChange={(e) => setForm({ ...form, to: e.target.value })} />
            </label>
          </div>
        </details>
        <div className="form-actions">
          <button type="submit" disabled={busy}>
            {t("audit.search")}
          </button>
          <button type="button" disabled={busy} onClick={() => run(BLANK, 7 * 24 * HOUR)}>
            {t("catalog.reset")}
          </button>
        </div>
      </form>
      {applied.length > 0 && (
        <p className="applied">
          {applied.map((k) => (
            <button key={k} type="button" disabled={busy} aria-label={t("audit.drop", { value: asked[k] })} onClick={() => narrow({ [k]: "" })}>
              {asked[k]} ×
            </button>
          ))}
        </p>
      )}
      {busy && (
        <p role="status" className="loading">
          {t("audit.reading")}
        </p>
      )}
      {forbidden && <p role="alert">{t("audit.forbidden")}</p>}
      {invalid && <p role="alert">{t("audit.invalid")}</p>}
      {error && onError(error)}
      {chain && (chain.intact ? <p role="status">{t("audit.intact")}</p> : <p role="alert">{t("audit.broken", { seq: chain.firstBroken })}</p>)}
      {summary && summary.total > 0 && (
        <div className="summary">
          <div className="summary-head">
            <strong>{t("audit.total", { n: summary.total })}</strong>
            <span>{t("audit.denials", { n: summary.decisions.find((d) => d.value === "deny")?.count ?? 0 })}</span>
          </div>
          <Timeline summary={summary} lang={lang} t={t} />
          <div className="tops">
            <Top title={t("audit.top.actions")} list={summary.actions} label={(v) => actionName(lang, v)} onPick={(v) => narrow({ action: v })} />
            <Top title={t("audit.top.actors")} list={summary.actors} onPick={(v) => narrow({ actor: v })} />
            <Top title={t("audit.top.objects")} list={summary.objects} onPick={(v) => narrow({ object: v })} />
          </div>
        </div>
      )}
      {list !== null &&
        (list.length === 0 ? (
          <p className="empty">{t("audit.empty")}</p>
        ) : (
          <>
            <div className="toolbar">
              <span className="total">{t("audit.count", { n: list.length })}</span>
              <button type="button" onClick={() => saveAs("ostrog-audit.csv", "text/csv", csv(list))}>
                {t("audit.exportCsv")}
              </button>
              <button type="button" onClick={() => saveAs("ostrog-audit.json", "application/json", JSON.stringify(list, null, 2))}>
                {t("audit.export")}
              </button>
            </div>
            <AuditTable list={list} lang={lang} t={t} busy={busy} onPick={narrow} onRequest={(id) => run({ ...BLANK, requestId: id }, 0)} />
            {!ended && (
              <p className="pager">
                <button type="button" disabled={busy} onClick={older}>
                  {t("audit.older")}
                </button>
              </p>
            )}
          </>
        ))}
    </section>
  );
}

/** What happened to one object, for security, on the object's page. */
export function ObjectAudit({ name, lang, t, onError }: { name: string; lang: string; t: T; onError: (error: ApiError) => ReactNode }) {
  const [list, setList] = useState<AuditRecord[] | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  useEffect(() => {
    let current = true;
    auditRecords({ ...EMPTY, object: name, limit: 50 })
      .then((p) => current && setList(p.records))
      .catch((e: unknown) => current && setError(e instanceof ApiError ? e : new ApiError(null)));
    return () => {
      current = false;
    };
  }, [name]);
  if (error) return <>{onError(error)}</>;
  if (!list)
    return (
      <p role="status" className="loading">
        {t("audit.reading")}
      </p>
    );
  if (list.length === 0) return <p className="empty">{t("audit.empty")}</p>;
  return <AuditTable list={list} lang={lang} t={t} busy={false} />;
}
