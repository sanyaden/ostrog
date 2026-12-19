// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type MouseEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { ApiError, type ObjectPage, changeClass, deleteFile, fileAddress, objectPage } from "./api";
import type { Key } from "./i18n";
import { EditForm, History, RuleHint } from "./ObjectEdit";
import { Requests } from "./Requests";

type T = (key: Key, vars?: Record<string, string | number>) => string;

function tagText(tags: Record<string, string>): string {
  return Object.entries(tags)
    .map(([k, v]) => `${k}=${v}`)
    .sort()
    .join(", ");
}

type Outcome = "applied" | "review" | "refused" | "invalid" | "waiting" | "ruled";

/** The class change: offered only when the service allows it, and checked again on save. */
function ClassChange({ page, csrf, t, outcome, setOutcome, onDone, onError }: { page: ObjectPage; csrf: string; t: T; outcome: Outcome | null; setOutcome: (o: Outcome | null) => void; onDone: () => void; onError: (e: ApiError) => void }) {
  const [next, setNext] = useState(page.dataClass);
  const [busy, setBusy] = useState(false);
  const action = page.actions.find((a) => a.action === "change_class");
  if (!action) return null;

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setOutcome(null);
    changeClass(csrf, page.name, next)
      .then((result) => {
        setOutcome(result);
        onDone();
      })
      .catch((e: unknown) => {
        const error = e instanceof ApiError ? e : new ApiError(null);
        if (error.status === 403) {
          setOutcome("refused");
          onDone(); // the answer on the page was stale: load the allowed actions again
        } else if (error.status === 400) {
          setOutcome("invalid");
        } else {
          onError(error);
        }
      })
      .finally(() => setBusy(false));
  };

  return (
    <section aria-labelledby="actions-title">
      <h2 id="actions-title">{t("object.actions")}</h2>
      {action.allowed ? (
        <form className="inline-form" onSubmit={submit}>
          <label>
            <span>{t("object.class.label")}</span>
            <select value={next} onChange={(e) => setNext(e.target.value)}>
              {page.classes.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </label>
          <button type="submit" disabled={busy || next === page.dataClass}>
            {t("object.class.change")}
          </button>
          {page.maxClass && <span className="hint">{t("object.class.max", { max: page.maxClass })}</span>}
          <RuleHint action={action} what="class" t={t} />
        </form>
      ) : (
        <p>{t(action.reason === "not_a_person" ? "object.class.not_a_person" : "object.class.needs_modify")}</p>
      )}
      {outcome === "applied" && <p role="status">{t("object.class.applied")}</p>}
      {outcome === "review" && <p role="status">{t("object.class.review")}</p>}
      {outcome === "refused" && <p role="alert">{t("object.class.refused")}</p>}
      {outcome === "invalid" && <p role="alert">{t("object.class.invalid")}</p>}
      {outcome === "waiting" && <p role="status">{t("rules.saved.waiting")}</p>}
      {outcome === "ruled" && <p role="alert">{t("rules.saved.ruled")}</p>}
    </section>
  );
}

/** Deleting an uploaded file takes two presses: the second one says what will happen. */
function DeleteFile({ name, csrf, lang, t, onDeleted, onRefused, onError }: { name: string; csrf: string; lang: string; t: T; onDeleted: (until: string) => void; onRefused: () => void; onError: (e: ApiError) => void }) {
  const [asked, setAsked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState(false);
  const confirm = () => {
    setBusy(true);
    deleteFile(csrf, name)
      .then((until) => onDeleted(Number.isNaN(Date.parse(until)) ? until : new Date(until).toLocaleString(lang)))
      .catch((e: unknown) => {
        const error = e instanceof ApiError ? e : new ApiError(null);
        if (error.status === 403 || error.status === 404) {
          setRefused(true);
          setAsked(false);
          onRefused(); // the answer on the page was stale: load the allowed actions again
        } else onError(error);
      })
      .finally(() => setBusy(false));
  };
  return (
    <div>
      {!asked ? (
        <button type="button" onClick={() => setAsked(true)}>
          {t("file.delete")}
        </button>
      ) : (
        <>
          <p>{t("file.deleteAsk")}</p>
          <button type="button" disabled={busy} onClick={confirm}>
            {t("file.deleteConfirm")}
          </button>{" "}
          <button type="button" disabled={busy} onClick={() => setAsked(false)}>
            {t("file.deleteCancel")}
          </button>
        </>
      )}
      {refused && <p role="alert">{t("file.deleteRefused")}</p>}
    </div>
  );
}

export function ObjectPageView({ name, csrf, lang, t, back, onBack, onError }: { name: string; csrf: string; lang: string; t: T; back: string; onBack: (e: MouseEvent<HTMLAnchorElement>) => void; onError: (error: ApiError) => ReactNode }) {
  const [page, setPage] = useState<ObjectPage | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  // Counts the saves on this page: the list of requests reads again after each.
  const [saves, setSaves] = useState(0);
  // Set once the file on this page was deleted: until when it can be restored.
  const [deletedUntil, setDeletedUntil] = useState<string | null>(null);

  const load = useCallback(() => {
    setError(null);
    objectPage(name)
      .then(setPage)
      .catch((e: unknown) => {
        setPage(null);
        setError(e instanceof ApiError ? e : new ApiError(null));
      })
      .finally(() => setLoading(false));
  }, [name]);
  useEffect(() => {
    setLoading(true);
    setPage(null);
    setOutcome(null);
    setDeletedUntil(null);
    load();
  }, [load]);
  const saved = () => {
    setSaves((n) => n + 1);
    load();
  };

  return (
    <section aria-labelledby="page-title">
      <p>
        <a href={back} onClick={onBack}>
          {t("object.back")}
        </a>
      </p>
      <h1 id="page-title">{name}</h1>
      {loading && <p role="status">{t("object.loading")}</p>}
      {error &&
        (error.status === 404 ? (
          <div className="error" role="alert">
            <p>{t("object.missing")}</p>
          </div>
        ) : (
          onError(error)
        ))}
      {deletedUntil !== null && <p role="status">{t("file.deleted", { until: deletedUntil })}</p>}
      {page && deletedUntil === null && (
        <>
          <dl className="facts">
            <dt>{t("catalog.type")}</dt>
            <dd>{page.type || t("catalog.none")}</dd>
            <dt>{t("catalog.class")}</dt>
            <dd>{page.dataClass}</dd>
            <dt>{t("catalog.owner")}</dt>
            <dd>{page.owner || t("catalog.none")}</dd>
            <dt>{t("catalog.tags")}</dt>
            <dd>{tagText(page.tags) || t("catalog.none")}</dd>
            <dt>{t("catalog.description")}</dt>
            <dd>{page.comment || t("catalog.none")}</dd>
            <dt>{t("object.reading")}</dt>
            <dd className={page.readable ? "ok" : "warn"}>{page.readable ? (page.rowFiltered ? t("object.filtered") : t("object.readable")) : t("object.notReadable")}</dd>
          </dl>
          {page.file && (
            <section aria-labelledby="file-title">
              <h2 id="file-title">{t("file.title")}</h2>
              <dl className="facts">
                <dt>{t("file.name")}</dt>
                <dd>{page.file.fileName}</dd>
                <dt>{t("file.size")}</dt>
                <dd>{t("file.bytes", { n: page.file.size })}</dd>
                <dt>SHA-256</dt>
                <dd>{page.file.sha256}</dd>
                <dt>{t("file.added")}</dt>
                <dd>
                  {page.file.owner}, {Number.isNaN(Date.parse(page.file.created)) ? page.file.created : new Date(page.file.created).toLocaleString(lang)}
                </dd>
              </dl>
              {page.actions.some((a) => a.action === "download" && a.allowed) ? (
                <p>
                  <a href={fileAddress(page.name)} download>
                    {t("file.download")}
                  </a>
                </p>
              ) : (
                <p>{t("file.noDownload")}</p>
              )}
              {page.actions.some((a) => a.action === "delete" && a.allowed) && (
                <DeleteFile name={page.name} csrf={csrf} lang={lang} t={t} onDeleted={setDeletedUntil} onRefused={load} onError={setError} />
              )}
            </section>
          )}
          <section aria-labelledby="columns-title" className="results">
            <h2 id="columns-title">{t("object.columns")}</h2>
            {page.columns.length === 0 ? (
              <p>{t("object.noColumns")}</p>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th scope="col">{t("object.column")}</th>
                    <th scope="col">{t("catalog.type")}</th>
                    <th scope="col">{t("catalog.tags")}</th>
                    <th scope="col">{t("catalog.description")}</th>
                  </tr>
                </thead>
                <tbody>
                  {page.columns.map((c) => (
                    <tr key={c.name}>
                      <th scope="row">{c.name}</th>
                      <td>{c.masked ? t("object.masked") : c.type}</td>
                      <td>{tagText(c.tags)}</td>
                      <td>{c.comment}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
          <EditForm key={page.comment + "|" + JSON.stringify(page.tags)} page={page} csrf={csrf} t={t} onDone={saved} onError={setError} />
          <ClassChange key={page.dataClass} page={page} csrf={csrf} t={t} outcome={outcome} setOutcome={setOutcome} onDone={saved} onError={setError} />
          <Requests page={page} csrf={csrf} stamp={saves} lang={lang} t={t} onDone={load} onError={setError} />
          {page.actions.some((a) => a.action === "see_history" && a.allowed) && (
            <History name={page.name} stamp={page.dataClass + "|" + page.comment + "|" + JSON.stringify(page.tags)} lang={lang} t={t} onError={setError} />
          )}
        </>
      )}
    </section>
  );
}
