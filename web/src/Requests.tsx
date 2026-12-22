// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { ApiError, type ChangeRequest, type ObjectPage, decideRequest, fileRequest, objectRequests } from "./api";
import type { Key } from "./i18n";

type T = (key: Key, vars?: Record<string, string | number>) => string;
type Note = "filed" | "invalid" | "refused" | "approved" | "rejected" | "withdrawn" | "stale" | "needsReason" | "passed" | "ruled";

const ALERTS: Note[] = ["invalid", "refused", "stale", "needsReason", "ruled"];

export function fieldName(field: string, t: T): string {
  if (field === "data_class") return t("history.field.data_class");
  if (field === "file_delete") return t("requests.field.delete");
  if (field.startsWith("column:")) return t("history.field.column", { name: field.slice(7) });
  return field.startsWith("tag:") ? t("history.field.tag", { key: field.slice(4) }) : t("history.field.description");
}

/**
 * Change requests on one object. A person who may see the object but not edit it proposes
 * a change, and a change the rules make wait is listed here too. The service says for
 * each request whether this person may decide or withdraw it, and checks again when they
 * do. `stamp` changes when something was saved on the page.
 */
export function Requests({ page, csrf, stamp, lang, t, onDone, onError }: { page: ObjectPage; csrf: string; stamp: number; lang: string; t: T; onDone: () => void; onError: (e: ApiError) => void }) {
  const [list, setList] = useState<ChangeRequest[] | null>(null);
  const [field, setField] = useState("description");
  const [value, setValue] = useState("");
  const [reason, setReason] = useState("");
  const [why, setWhy] = useState<Record<number, string>>({});
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<Note | null>(null);
  const mayFile = page.actions.some((a) => a.action === "request_change" && a.allowed);
  const name = page.name;

  const load = useCallback(() => {
    objectRequests(name)
      .then(setList)
      .catch((e: unknown) => onError(e instanceof ApiError ? e : new ApiError(null)));
  }, [name, onError]);
  // stamp is not read here: it is the signal to read the requests again.
  useEffect(() => {
    void stamp;
    load();
  }, [load, stamp]);

  const failed = (e: unknown) => {
    const error = e instanceof ApiError ? e : new ApiError(null);
    if (error.status === 400) setNote("invalid");
    else if (error.status === 403 || error.status === 404) {
      setNote("refused");
      load();
      onDone(); // the answer on the page was stale: load the allowed actions again
    } else onError(error);
  };

  const file = (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setNote(null);
    fileRequest(csrf, name, field, value, reason)
      .then(() => {
        setNote("filed");
        setValue("");
        setReason("");
        load();
      })
      .catch(failed)
      .finally(() => setBusy(false));
  };

  const decide = (r: ChangeRequest, decision: "approve" | "reject" | "withdraw") => {
    const text = (why[r.id] ?? "").trim();
    if (decision === "reject" && text === "") {
      setNote("needsReason");
      return;
    }
    setBusy(true);
    setNote(null);
    decideRequest(csrf, r.id, decision, text)
      .then((result) => {
        setNote(result !== "done" ? result : decision === "approve" ? "approved" : decision === "reject" ? "rejected" : "withdrawn");
        load();
        if (decision === "approve" || result === "stale") onDone();
      })
      .catch(failed)
      .finally(() => setBusy(false));
  };

  const shown = (v: string | null) => (v === null ? t("requests.nothing") : `«${v}»`);
  const tagKeys = Object.keys(page.tagDictionary).sort();
  const tagKey = field.startsWith("tag:") ? field.slice(4) : null;

  return (
    <section aria-labelledby="requests-title" className="results">
      <h2 id="requests-title">{t("requests.title")}</h2>
      {mayFile && (
        <form className="stack-form" aria-label={t("requests.new")} onSubmit={file}>
          <label>
            <span>{t("requests.field")}</span>
            <select
              value={field}
              onChange={(e) => {
                setField(e.target.value);
                setValue("");
              }}
            >
              <option value="description">{t("history.field.description")}</option>
              {page.columns.map((c) => (
                <option key={"column:" + c.name} value={"column:" + c.name}>
                  {t("history.field.column", { name: c.name })}
                </option>
              ))}
              {tagKeys.map((k) => (
                <option key={k} value={"tag:" + k}>
                  {t("history.field.tag", { key: k })}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>{t("requests.value")}</span>
            {tagKey === null ? (
              <textarea value={value} maxLength={4000} rows={3} onChange={(e) => setValue(e.target.value)} />
            ) : (
              <select value={value} onChange={(e) => setValue(e.target.value)}>
                <option value="">{t("edit.noTag")}</option>
                {(page.tagDictionary[tagKey] ?? []).map((v) => (
                  <option key={v} value={v}>
                    {v}
                  </option>
                ))}
              </select>
            )}
          </label>
          <label>
            <span>{t("requests.reason")}</span>
            <input type="text" value={reason} maxLength={500} required onChange={(e) => setReason(e.target.value)} />
          </label>
          <button type="submit" disabled={busy}>
            {t("requests.file")}
          </button>
        </form>
      )}
      {note !== null && <p role={ALERTS.includes(note) ? "alert" : "status"}>{t(`requests.note.${note}`)}</p>}
      {list === null ? (
        <p role="status" className="loading">
          {t("requests.loading")}
        </p>
      ) : list.length === 0 ? (
        <p className="empty">{t("requests.empty")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th scope="col">{t("requests.number")}</th>
              <th scope="col">{t("requests.proposal")}</th>
              <th scope="col">{t("requests.reason")}</th>
              <th scope="col">{t("requests.who")}</th>
              <th scope="col">{t("requests.state")}</th>
            </tr>
          </thead>
          <tbody>
            {list.map((r) => {
              const open = r.status === "open";
              const moved = open && r.current !== r.base;
              return (
                <tr key={r.id}>
                  <th scope="row">{r.id}</th>
                  <td>
                    {r.field === "file_delete" ? fieldName(r.field, t) : `${fieldName(r.field, t)}: ${shown(r.base)} → ${shown(r.value)}`}
                    {moved && <p className="warn">{t("requests.moved", { current: shown(r.current) })}</p>}
                  </td>
                  <td>{r.reason}</td>
                  <td>
                    {r.requester}
                    <br />
                    {Number.isNaN(Date.parse(r.created)) ? r.created : new Date(r.created).toLocaleString(lang)}
                  </td>
                  <td>
                    {t(`requests.status.${open ? "open" : r.status === "approved" ? "approved" : r.status === "rejected" ? "rejected" : "withdrawn"}`)}
                    {open && <p>{t("requests.waits", { who: t(r.approver === "security" ? "rules.approver.security" : "rules.approver.owner") + (r.assignee ? ` (${r.assignee})` : "") })}</p>}
                    {!open && r.decidedBy && <p>{r.decidedBy}</p>}
                    {r.decisionReason && <p>{r.decisionReason}</p>}
                    {r.mayWithdraw && (
                      <button type="button" disabled={busy} onClick={() => decide(r, "withdraw")}>
                        {t("requests.withdraw")}
                      </button>
                    )}
                    {r.mayDecide && (
                      <div className="stack-form">
                        <button type="button" className="primary" disabled={busy || moved} onClick={() => decide(r, "approve")}>
                          {t("requests.approve")}
                        </button>
                        <label>
                          <span>{t("requests.rejectReason", { id: r.id })}</span>
                          <input type="text" maxLength={500} value={why[r.id] ?? ""} onChange={(e) => setWhy({ ...why, [r.id]: e.target.value })} />
                        </label>
                        <button type="button" className="danger" disabled={busy} onClick={() => decide(r, "reject")}>
                          {t("requests.reject")}
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
