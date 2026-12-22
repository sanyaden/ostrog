// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type KeyboardEvent, type MouseEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { ApiError, type ObjectPage, changeClass, deleteFile, fileAddress, objectPage } from "./api";
import { Tags } from "./Bits";
import { Icon } from "./Icon";
import type { Key } from "./i18n";
import { EditForm, History, RuleHint } from "./ObjectEdit";
import { Requests } from "./Requests";

type T = (key: Key, vars?: Record<string, string | number>) => string;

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
function DeleteFile({ name, csrf, lang, t, waits, onDeleted, onWaiting, onRefused, onError }: { name: string; csrf: string; lang: string; t: T; waits: boolean; onDeleted: (until: string) => void; onWaiting: () => void; onRefused: () => void; onError: (e: ApiError) => void }) {
  const [asked, setAsked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState(false);
  const [waiting, setWaiting] = useState(false);
  const confirm = () => {
    setBusy(true);
    deleteFile(csrf, name)
      .then((until) => {
        if (until === null) {
          // The file stays: the deletion went to security as a request.
          setWaiting(true);
          setAsked(false);
          onWaiting();
        } else onDeleted(Number.isNaN(Date.parse(until)) ? until : new Date(until).toLocaleString(lang));
      })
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
        <button type="button" className="danger" onClick={() => setAsked(true)}>
          {t("file.delete")}
        </button>
      ) : (
        <div className="confirm">
          <p>{t(waits ? "file.deleteAskWaits" : "file.deleteAsk")}</p>
          <div className="actions">
            <button type="button" className="danger solid" disabled={busy} onClick={confirm}>
              {t(waits ? "file.deleteConfirmWaits" : "file.deleteConfirm")}
            </button>
            <button type="button" disabled={busy} onClick={() => setAsked(false)}>
              {t("file.deleteCancel")}
            </button>
          </div>
        </div>
      )}
      {refused && <p role="alert">{t("file.deleteRefused")}</p>}
      {waiting && <p role="status">{t("file.deleteWaiting")}</p>}
    </div>
  );
}

const TABS = ["overview", "edit", "requests", "history"] as const;
type Tab = (typeof TABS)[number];

export function ObjectPageView({ name, csrf, lang, t, back, onBack, onError }: { name: string; csrf: string; lang: string; t: T; back: string; onBack: (e: MouseEvent<HTMLAnchorElement>) => void; onError: (error: ApiError) => ReactNode }) {
  const [page, setPage] = useState<ObjectPage | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  // Counts the saves on this page: the list of requests reads again after each.
  const [saves, setSaves] = useState(0);
  // Set once the file on this page was deleted: until when it can be restored.
  const [deletedUntil, setDeletedUntil] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("overview");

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
    setTab("overview");
    load();
  }, [load]);
  const saved = () => {
    setSaves((n) => n + 1);
    load();
  };

  const mayEdit = page?.actions.some((a) => a.action === "edit_description" || a.action === "change_class") ?? false;
  const mayHistory = page?.actions.some((a) => a.action === "see_history" && a.allowed) ?? false;
  const tabs = TABS.filter((name) => (name === "edit" ? mayEdit : name === "history" ? mayHistory : true));
  const shown = tabs.includes(tab) ? tab : "overview";
  const label = (name: Tab) => t(name === "overview" ? "object.tab.overview" : name === "edit" ? "object.tab.edit" : name === "requests" ? "requests.title" : "history.title");
  // Arrow keys move between the tabs, as the pattern for tabs asks.
  const onKey = (event: KeyboardEvent<HTMLDivElement>) => {
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (step === 0) return;
    event.preventDefault();
    const next = tabs[(tabs.indexOf(shown) + step + tabs.length) % tabs.length] ?? "overview";
    setTab(next);
    document.getElementById("tab-" + next)?.focus();
  };

  return (
    <section aria-labelledby="page-title">
      <p className="crumbs">
        <a href={back} onClick={onBack}>
          <Icon name="back" size={14} />
          {t("object.back")}
        </a>
      </p>
      <div className="object-head">
        <span className="object-icon" aria-hidden="true">
          <Icon name="table" size={20} />
        </span>
        <h1 id="page-title">{name}</h1>
      </div>
      {loading && (
        <p role="status" className="loading">
          {t("object.loading")}
        </p>
      )}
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
          <div className="tabs" role="tablist" aria-label={t("object.tabs")} onKeyDown={onKey}>
            {tabs.map((name) => (
              <button key={name} type="button" role="tab" id={"tab-" + name} aria-selected={shown === name} aria-controls="tab-panel" tabIndex={shown === name ? 0 : -1} onClick={() => setTab(name)}>
                {label(name)}
              </button>
            ))}
          </div>
          <div role="tabpanel" id="tab-panel" aria-labelledby={"tab-" + shown}>
            {shown === "overview" && (
              <>
                <dl className="facts">
                  <dt>{t("catalog.type")}</dt>
                  <dd>{page.type || t("catalog.none")}</dd>
                  <dt>{t("catalog.class")}</dt>
                  <dd>{page.dataClass && <span className="badge class">{page.dataClass}</span>}</dd>
                  <dt>{t("catalog.owner")}</dt>
                  <dd>{page.owner || t("catalog.none")}</dd>
                  <dt>{t("catalog.tags")}</dt>
                  <dd>{Object.keys(page.tags).length > 0 ? <Tags tags={page.tags} /> : t("catalog.none")}</dd>
                  <dt>{t("catalog.description")}</dt>
                  <dd>{page.comment || t("catalog.none")}</dd>
                  <dt>{t("object.reading")}</dt>
                  <dd>
                    <span className={page.readable ? "badge ok wrap" : "badge warn wrap"}>{page.readable ? (page.rowFiltered ? t("object.filtered") : t("object.readable")) : t("object.notReadable")}</span>
                  </dd>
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
                      <dd>
                        <code>{page.file.sha256}</code>
                      </dd>
                      <dt>{t("file.added")}</dt>
                      <dd>
                        {page.file.owner}, {Number.isNaN(Date.parse(page.file.created)) ? page.file.created : new Date(page.file.created).toLocaleString(lang)}
                      </dd>
                    </dl>
                    {page.actions.some((a) => a.action === "download" && a.allowed) ? (
                      <p>
                        <a className="button" href={fileAddress(page.name)} download>
                          {t("file.download")}
                        </a>
                      </p>
                    ) : (
                      <p className="hint">{t("file.noDownload")}</p>
                    )}
                    {page.actions.some((a) => a.action === "delete" && a.allowed) && (
                      <DeleteFile
                        name={page.name}
                        csrf={csrf}
                        lang={lang}
                        t={t}
                        waits={page.actions.some((a) => a.action === "delete" && a.outcome === "wait")}
                        onDeleted={setDeletedUntil}
                        onWaiting={() => setSaves((n) => n + 1)}
                        onRefused={load}
                        onError={setError}
                      />
                    )}
                  </section>
                )}
                <section aria-labelledby="columns-title" className="results">
                  <h2 id="columns-title">{t("object.columns")}</h2>
                  {page.columns.length === 0 ? (
                    <p className="empty">{t("object.noColumns")}</p>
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
                            <td>{c.masked ? <span className="badge warn">{t("object.masked")}</span> : c.type && <code>{c.type}</code>}</td>
                            <td>
                              <Tags tags={c.tags} />
                            </td>
                            <td>{c.comment}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </section>
              </>
            )}
            {shown === "edit" && (
              <>
                <EditForm key={page.comment + "|" + JSON.stringify(page.tags)} page={page} csrf={csrf} t={t} onDone={saved} onError={setError} />
                <ClassChange key={page.dataClass} page={page} csrf={csrf} t={t} outcome={outcome} setOutcome={setOutcome} onDone={saved} onError={setError} />
              </>
            )}
            {shown === "requests" && <Requests page={page} csrf={csrf} stamp={saves} lang={lang} t={t} onDone={load} onError={setError} />}
            {shown === "history" && <History name={page.name} stamp={page.dataClass + "|" + page.comment + "|" + JSON.stringify(page.tags)} lang={lang} t={t} onError={setError} />}
          </div>
        </>
      )}
    </section>
  );
}
