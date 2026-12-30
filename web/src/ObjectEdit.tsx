// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { ApiError, type FieldChange, type ObjectPage, type ObjectVersion, compareVersions, editObject, objectVersions } from "./api";
import type { Key } from "./i18n";

type T = (key: Key, vars?: Record<string, string | number>) => string;
type Saved = "saved" | "same" | "refused" | "invalid" | "waiting" | "partly" | "ruled";

/** Says, before a save, what the change rules will do with it. */
export function RuleHint({ action, what, t }: { action: { outcome: string; approver: string } | undefined; what: "description" | "tags" | "class"; t: T }) {
  if (!action || (action.outcome !== "wait" && action.outcome !== "refuse")) return null;
  if (action.outcome === "refuse") return <p className="hint">{t(`rules.refuse.${what}`)}</p>;
  return <p className="hint">{t(`rules.wait.${what}`, { who: t(action.approver === "security" ? "rules.approver.security" : "rules.approver.owner") })}</p>;
}

/** Description and tags: offered only when the service allows it, and checked again on save. */
export function EditForm({ page, csrf, t, onDone, onError }: { page: ObjectPage; csrf: string; t: T; onDone: () => void; onError: (e: ApiError) => void }) {
  const [text, setText] = useState(page.comment);
  const [tags, setTags] = useState<Record<string, string>>(page.tags);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState<Saved | null>(null);
  const action = page.actions.find((a) => a.action === "edit_description");
  if (!action) return null;
  const keys = Object.keys(page.tagDictionary).sort();

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setSaved(null);
    editObject(csrf, page.name, { description: text, tags })
      .then((result) => {
        setSaved(result === "changed" ? "saved" : result);
        if (result !== "same") onDone();
      })
      .catch((e: unknown) => {
        const error = e instanceof ApiError ? e : new ApiError(null);
        if (error.status === 403) {
          setSaved("refused");
          onDone(); // the answer on the page was stale: load the allowed actions again
        } else if (error.status === 400) {
          setSaved("invalid");
        } else {
          onError(error);
        }
      })
      .finally(() => setBusy(false));
  };

  return (
    <section aria-labelledby="edit-title" className="card">
      <h2 id="edit-title">{t("edit.title")}</h2>
      {action.allowed ? (
        <form className="stack-form" onSubmit={submit}>
          <label>
            <span>{t("edit.description")}</span>
            <textarea value={text} maxLength={4000} rows={3} onChange={(e) => setText(e.target.value)} />
          </label>
          {keys.map((key) => (
            <label key={key}>
              <span>{t("history.field.tag", { key })}</span>
              <select
                value={tags[key] ?? ""}
                onChange={(e) => {
                  const next = { ...tags };
                  if (e.target.value === "") delete next[key];
                  else next[key] = e.target.value;
                  setTags(next);
                }}
              >
                <option value="">{t("edit.noTag")}</option>
                {page.tagDictionary[key].map((v) => (
                  <option key={v} value={v}>
                    {v}
                  </option>
                ))}
              </select>
            </label>
          ))}
          <RuleHint action={action} what="description" t={t} />
          <RuleHint action={page.actions.find((a) => a.action === "change_tags")} what="tags" t={t} />
          <button type="submit" disabled={busy}>
            {t("edit.save")}
          </button>
        </form>
      ) : (
        <p>{t("edit.needs_modify")}</p>
      )}
      {saved === "saved" && <p role="status">{t("edit.saved")}</p>}
      {saved === "same" && <p role="status">{t("edit.same")}</p>}
      {saved === "refused" && <p role="alert">{t("edit.refused")}</p>}
      {saved === "invalid" && <p role="alert">{t("edit.invalid")}</p>}
      {saved === "waiting" && <p role="status">{t("rules.saved.waiting")}</p>}
      {saved === "partly" && <p role="status">{t("rules.saved.partly")}</p>}
      {saved === "ruled" && <p role="alert">{t("rules.saved.ruled")}</p>}
    </section>
  );
}

function fieldName(field: string, t: T): string {
  if (field === "description") return t("history.field.description");
  if (field === "data_class") return t("history.field.data_class");
  if (field.startsWith("tag:")) return t("history.field.tag", { key: field.slice(4) });
  if (field.startsWith("column:")) return t("history.field.column", { name: field.slice(7) });
  return field;
}

export function changeText(c: FieldChange, t: T): string {
  const field = fieldName(c.field, t);
  if (c.old === null) return t("history.added", { field, new: c.new ?? "" });
  if (c.new === null) return t("history.removed", { field, old: c.old });
  return t("history.changed", { field, old: c.old, new: c.new });
}

function Changes({ changes, t }: { changes: FieldChange[]; t: T }) {
  return (
    <ul className="changes">
      {changes.map((c) => (
        <li key={c.field}>{changeText(c, t)}</li>
      ))}
    </ul>
  );
}

/** The object's versions and a comparison of any two. `stamp` changes when the object does. */
export function History({ name, stamp, lang, t, onError }: { name: string; stamp: string; lang: string; t: T; onError: (e: ApiError) => void }) {
  const [versions, setVersions] = useState<ObjectVersion[] | null>(null);
  const [from, setFrom] = useState("1.0");
  const [to, setTo] = useState("1.0");
  const [diff, setDiff] = useState<FieldChange[] | null>(null);

  const load = useCallback(() => {
    objectVersions(name)
      .then((list) => {
        setVersions(list);
        setFrom("1.0");
        setTo(list.length ? list[list.length - 1].number : "1.0");
        setDiff(null);
      })
      .catch((e: unknown) => onError(e instanceof ApiError ? e : new ApiError(null)));
  }, [name, onError]);
  // stamp is not read here: it is the signal to read the history again.
  useEffect(() => {
    void stamp;
    load();
  }, [load, stamp]);

  const compare = (event: FormEvent) => {
    event.preventDefault();
    compareVersions(name, from, to)
      .then(setDiff)
      .catch((e: unknown) => onError(e instanceof ApiError ? e : new ApiError(null)));
  };

  return (
    <section aria-labelledby="history-title" className="results">
      <h2 id="history-title">{t("history.title")}</h2>
      {versions === null ? (
        <p role="status">{t("history.loading")}</p>
      ) : versions.length === 0 ? (
        <p className="empty">{t("history.empty")}</p>
      ) : (
        <>
          <table>
            <thead>
              <tr>
                <th scope="col">{t("history.version")}</th>
                <th scope="col">{t("history.when")}</th>
                <th scope="col">{t("history.who")}</th>
                <th scope="col">{t("history.what")}</th>
              </tr>
            </thead>
            <tbody>
              {[...versions].reverse().map((v) => (
                <tr key={v.number}>
                  <th scope="row">{v.number}</th>
                  <td>{Number.isNaN(Date.parse(v.time)) ? v.time : new Date(v.time).toLocaleString(lang)}</td>
                  <td>{v.actor}</td>
                  <td>
                    <Changes changes={v.changes} t={t} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <form className="inline-form" aria-label={t("history.compare")} onSubmit={compare}>
            <label>
              <span>{t("history.from")}</span>
              <select value={from} onChange={(e) => setFrom(e.target.value)}>
                {["1.0", ...versions.map((v) => v.number)].map((n) => (
                  <option key={n}>{n}</option>
                ))}
              </select>
            </label>
            <label>
              <span>{t("history.to")}</span>
              <select value={to} onChange={(e) => setTo(e.target.value)}>
                {["1.0", ...versions.map((v) => v.number)].map((n) => (
                  <option key={n}>{n}</option>
                ))}
              </select>
            </label>
            <button type="submit">{t("history.show")}</button>
          </form>
          {diff !== null && (diff.length === 0 ? <p role="status">{t("history.noDifference")}</p> : <Changes changes={diff} t={t} />)}
        </>
      )}
    </section>
  );
}
