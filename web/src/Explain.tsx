// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type ReactNode, useState } from "react";
import { ApiError, type Explanation, explainAccess } from "./api";
import type { Key } from "./i18n";

type T = (key: Key, vars?: Record<string, string | number>) => string;

/**
 * Why a principal is allowed or denied an object: the decision the policy service would
 * give, with row filters, column masks and the policies behind it. Nothing is asked
 * until the person presses the button, and no data is read for the answer.
 */
export function ExplainPage({ csrf, me, t, onError }: { csrf: string; me: string; t: T; onError: (error: ApiError) => ReactNode }) {
  const [object, setObject] = useState(() => new URLSearchParams(window.location.search).get("object") ?? "");
  const [principal, setPrincipal] = useState("");
  const [onBehalfOf, setOnBehalfOf] = useState("");
  const [columns, setColumns] = useState("");
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<Explanation | null>(null);
  const [note, setNote] = useState<"unseen" | "forbidden" | "invalid" | null>(null);
  const [error, setError] = useState<ApiError | null>(null);

  const ask = (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setAnswer(null);
    setNote(null);
    setError(null);
    const cols = columns
      .split(",")
      .map((c) => c.trim())
      .filter((c) => c !== "");
    explainAccess(csrf, { object: object.trim(), principal: principal.trim(), onBehalfOf: onBehalfOf.trim(), columns: cols })
      .then(setAnswer)
      .catch((e: unknown) => {
        const err = e instanceof ApiError ? e : new ApiError(null);
        if (err.status === 404) setNote("unseen");
        else if (err.status === 403) setNote("forbidden");
        else if (err.status === 400) setNote("invalid");
        else setError(err);
      })
      .finally(() => setBusy(false));
  };

  const masked = answer ? Object.keys(answer.masks).sort() : [];

  return (
    <section aria-labelledby="page-title" className="results">
      <h1 id="page-title">{t("explain.title")}</h1>
      <p>{t("explain.intro")}</p>
      <form className="stack-form" aria-label={t("explain.title")} onSubmit={ask}>
        <label>
          <span>{t("explain.object")}</span>
          <input type="text" value={object} maxLength={300} required placeholder="catalog.schema.object" onChange={(e) => setObject(e.target.value)} />
        </label>
        <label>
          <span>{t("explain.principal", { me })}</span>
          <input type="text" value={principal} maxLength={300} placeholder="user:… / sp:…" onChange={(e) => setPrincipal(e.target.value)} />
        </label>
        <label>
          <span>{t("explain.onBehalfOf")}</span>
          <input type="text" value={onBehalfOf} maxLength={300} placeholder="user:…" onChange={(e) => setOnBehalfOf(e.target.value)} />
        </label>
        <label>
          <span>{t("explain.columns")}</span>
          <input type="text" value={columns} maxLength={4000} onChange={(e) => setColumns(e.target.value)} />
        </label>
        <button type="submit" disabled={busy}>
          {t("explain.ask")}
        </button>
      </form>
      {busy && (
        <p role="status" className="loading">
          {t("explain.asking")}
        </p>
      )}
      {note && <p role="alert">{t(`explain.note.${note}`)}</p>}
      {error && onError(error)}
      {answer && (
        <div role="region" aria-label={t("explain.answer")}>
          <h2>{t("explain.answer")}</h2>
          <dl className="facts">
            <dt>{t("explain.who")}</dt>
            <dd>{answer.onBehalfOf ? t("explain.pair", { agent: answer.principal, user: answer.onBehalfOf }) : answer.principal}</dd>
            <dt>{t("desc.object")}</dt>
            <dd>{answer.object}</dd>
            <dt>{t("explain.decision")}</dt>
            <dd>
              <span className={answer.allow ? "badge ok" : "badge danger"}>{answer.allow ? t("explain.allow") : t("explain.deny")}</span>
            </dd>
            {answer.reason && (
              <>
                <dt>{t("explain.reason")}</dt>
                <dd>{answer.reason}</dd>
              </>
            )}
            {answer.policies.length > 0 && (
              <>
                <dt>{t("explain.policies")}</dt>
                <dd>{answer.policies.join(", ")}</dd>
              </>
            )}
          </dl>
          {answer.allow && answer.rowFilters.length === 0 && masked.length === 0 && <p>{t("explain.whole")}</p>}
          {answer.rowFilters.length > 0 && (
            <>
              <h3>{t("explain.rowFilters")}</h3>
              <ul>
                {answer.rowFilters.map((f) => (
                  <li key={f}>
                    <code>{f}</code>
                  </li>
                ))}
              </ul>
            </>
          )}
          {masked.length > 0 && (
            <table>
              <caption>{t("explain.masks")}</caption>
              <thead>
                <tr>
                  <th scope="col">{t("explain.column")}</th>
                  <th scope="col">{t("explain.shown")}</th>
                </tr>
              </thead>
              <tbody>
                {masked.map((c) => (
                  <tr key={c}>
                    <th scope="row">{c}</th>
                    <td>
                      <code>{answer.masks[c]}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {answer.matched.length > 0 && (
            <>
              <h3>{t("explain.matched")}</h3>
              <ul>
                {answer.matched.map((m) => (
                  <li key={m}>{m}</li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </section>
  );
}
