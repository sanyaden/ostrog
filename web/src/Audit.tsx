// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type ReactNode, useState } from "react";
import { ApiError, type AuditQuery, type AuditRecord, auditRecords, verifyAudit } from "./api";
import type { Key } from "./i18n";

type T = (key: Key, vars?: Record<string, string | number>) => string;

const EMPTY: AuditQuery = { actor: "", onBehalfOf: "", object: "", action: "", decision: "", requestId: "", from: "", to: "", limit: 200 };

/** A local date and time from the form as an RFC 3339 instant, or "" when it is not one. */
function instant(local: string): string {
  if (local === "") return "";
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

/**
 * The audit log for the security role. The screen asks the service only when the person
 * presses a button: every read of the log is itself recorded, so an idle screen reads nothing.
 */
export function AuditPage({ lang, t, onError }: { lang: string; t: T; onError: (error: ApiError) => ReactNode }) {
  const [form, setForm] = useState({ ...EMPTY, limit: "200" });
  const [list, setList] = useState<AuditRecord[] | null>(null);
  const [open, setOpen] = useState<AuditRecord | null>(null);
  const [busy, setBusy] = useState(false);
  const [chain, setChain] = useState<{ intact: boolean; firstBroken: number } | null>(null);
  const [forbidden, setForbidden] = useState(false);
  const [invalid, setInvalid] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const failed = (e: unknown) => {
    const err = e instanceof ApiError ? e : new ApiError(null);
    if (err.status === 403) setForbidden(true);
    else if (err.status === 400) setInvalid(true);
    else setError(err);
  };

  const run = (q: AuditQuery) => {
    setBusy(true);
    setList(null);
    setOpen(null);
    setForbidden(false);
    setInvalid(false);
    setError(null);
    auditRecords(q)
      .then(setList)
      .catch(failed)
      .finally(() => setBusy(false));
  };

  const search = (event: FormEvent) => {
    event.preventDefault();
    const limit = Number.parseInt(form.limit, 10);
    run({ ...form, from: instant(form.from), to: instant(form.to), limit: Number.isFinite(limit) && limit > 0 ? limit : 200 });
  };

  const verify = () => {
    setBusy(true);
    setChain(null);
    setForbidden(false);
    setError(null);
    verifyAudit()
      .then(setChain)
      .catch(failed)
      .finally(() => setBusy(false));
  };

  const save = () => {
    if (!list) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(list, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "ostrog-audit.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  const text = (key: "actor" | "onBehalfOf" | "object" | "action" | "requestId", label: Key) => (
    <label>
      <span>{t(label)}</span>
      <input type="text" value={form[key]} maxLength={300} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
    </label>
  );
  const when = (v: string) => (Number.isNaN(Date.parse(v)) ? v : new Date(v).toLocaleString(lang));

  return (
    <section aria-labelledby="page-title" className="results">
      <h1 id="page-title">{t("audit.title")}</h1>
      <p>{t("audit.intro")}</p>
      <form className="filter-form" aria-label={t("audit.search")} onSubmit={search}>
        {text("actor", "audit.actor")}
        {text("onBehalfOf", "audit.onBehalfOf")}
        {text("object", "desc.object")}
        {text("action", "audit.action")}
        <label>
          <span>{t("audit.decision")}</span>
          <select value={form.decision} onChange={(e) => setForm({ ...form, decision: e.target.value })}>
            <option value="">{t("audit.any")}</option>
            <option value="allow">allow</option>
            <option value="deny">deny</option>
          </select>
        </label>
        {text("requestId", "audit.requestId")}
        <label>
          <span>{t("audit.from")}</span>
          <input type="datetime-local" value={form.from} onChange={(e) => setForm({ ...form, from: e.target.value })} />
        </label>
        <label>
          <span>{t("audit.to")}</span>
          <input type="datetime-local" value={form.to} onChange={(e) => setForm({ ...form, to: e.target.value })} />
        </label>
        <label>
          <span>{t("audit.limit")}</span>
          <input type="number" min={1} max={10000} value={form.limit} onChange={(e) => setForm({ ...form, limit: e.target.value })} />
        </label>
        <div className="form-actions">
          <button type="submit" disabled={busy}>
            {t("audit.search")}
          </button>
          <button type="button" disabled={busy} onClick={verify}>
            {t("audit.verify")}
          </button>
        </div>
      </form>
      {busy && (
        <p role="status" className="loading">
          {t("audit.reading")}
        </p>
      )}
      {forbidden && <p role="alert">{t("audit.forbidden")}</p>}
      {invalid && <p role="alert">{t("audit.invalid")}</p>}
      {error && onError(error)}
      {chain && (chain.intact ? <p role="status">{t("audit.intact")}</p> : <p role="alert">{t("audit.broken", { seq: chain.firstBroken })}</p>)}
      {open && (
        <div role="region" aria-label={t("audit.record", { seq: open.seq })}>
          <h2>{t("audit.record", { seq: open.seq })}</h2>
          <dl className="facts">
            <dt>{t("audit.time")}</dt>
            <dd>{open.time}</dd>
            <dt>{t("audit.actor")}</dt>
            <dd>{open.actor}</dd>
            {open.onBehalfOf && (
              <>
                <dt>{t("audit.onBehalfOf")}</dt>
                <dd>{open.onBehalfOf}</dd>
              </>
            )}
            <dt>{t("audit.action")}</dt>
            <dd>{open.action}</dd>
            {open.object && (
              <>
                <dt>{t("desc.object")}</dt>
                <dd>{open.object}</dd>
              </>
            )}
            {open.decision && (
              <>
                <dt>{t("audit.decision")}</dt>
                <dd>{open.decision}</dd>
              </>
            )}
            {open.policies.length > 0 && (
              <>
                <dt>{t("explain.policies")}</dt>
                <dd>{open.policies.join(", ")}</dd>
              </>
            )}
            {open.requestId && (
              <>
                <dt>{t("audit.requestId")}</dt>
                <dd>{open.requestId}</dd>
              </>
            )}
            <dt>{t("audit.hash")}</dt>
            <dd>
              <code>{open.hash}</code>
            </dd>
            <dt>{t("audit.prevHash")}</dt>
            <dd>
              <code>{open.prevHash}</code>
            </dd>
          </dl>
          {open.details && <pre>{open.details}</pre>}
          <div className="actions">
            {open.requestId && (
              <button type="button" disabled={busy} onClick={() => run({ ...EMPTY, requestId: open.requestId, limit: 10000 })}>
                {t("audit.sameRequest")}
              </button>
            )}
            <button type="button" onClick={() => setOpen(null)}>
              {t("audit.close")}
            </button>
          </div>
        </div>
      )}
      {list !== null &&
        (list.length === 0 ? (
          <p className="empty">{t("audit.empty")}</p>
        ) : (
          <>
            <p className="total">
              {t("audit.count", { n: list.length })}{" "}
              <button type="button" onClick={save}>
                {t("audit.export")}
              </button>
            </p>
            <table>
              <thead>
                <tr>
                  <th scope="col">{t("audit.seq")}</th>
                  <th scope="col">{t("audit.time")}</th>
                  <th scope="col">{t("audit.actor")}</th>
                  <th scope="col">{t("audit.action")}</th>
                  <th scope="col">{t("desc.object")}</th>
                  <th scope="col">{t("audit.decision")}</th>
                  <th scope="col">{t("explain.policies")}</th>
                  <th scope="col">{t("audit.more")}</th>
                </tr>
              </thead>
              <tbody>
                {list.map((r) => (
                  <tr key={r.seq}>
                    <th scope="row">{r.seq}</th>
                    <td>{when(r.time)}</td>
                    <td>
                      {r.actor}
                      {r.onBehalfOf && (
                        <>
                          <br />
                          {t("audit.for", { user: r.onBehalfOf })}
                        </>
                      )}
                    </td>
                    <td>{r.action}</td>
                    <td>{r.object}</td>
                    <td>{r.decision && <span className={r.decision === "deny" ? "badge danger" : r.decision === "allow" ? "badge ok" : "badge"}>{r.decision}</span>}</td>
                    <td>{r.policies.join(", ")}</td>
                    <td>
                      <button type="button" onClick={() => setOpen(r)}>
                        {t("audit.open", { seq: r.seq })}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        ))}
    </section>
  );
}
