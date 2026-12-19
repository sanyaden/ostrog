// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type ReactNode, useState } from "react";
import { ApiError, type ImportResult, descriptionsAddress, importDescriptions } from "./api";
import type { Key } from "./i18n";

type T = (key: Key, vars?: Record<string, string | number>) => string;

const OUTCOMES = ["would_change", "would_wait", "changed", "waiting", "same", "refused"] as const;
const REASONS = ["not_found", "needs_modify", "no_column", "too_long", "rule", "repeated", "no_object"] as const;

function known<V extends string>(list: readonly V[], v: string): V | null {
  return (list as readonly string[]).includes(v) ? (v as V) : null;
}

/**
 * Descriptions of a schema as a CSV file: download it, edit it elsewhere, and bring it
 * back. An import is first a trial run that writes nothing; the real one is offered only
 * for the file the trial run was shown for.
 */
export function DescriptionsPage({ csrf, t, onError }: { csrf: string; t: T; onError: (error: ApiError) => ReactNode }) {
  const [schema, setSchema] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<ImportResult | null>(null);
  const [tried, setTried] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<"tooLarge" | "format" | "stopped" | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const schemaOk = /^[^.\s/]+\.[^.\s/]+$/.test(schema.trim());

  const run = (apply: boolean) => {
    if (!file) return;
    setBusy(true);
    setNote(null);
    setError(null);
    file
      .text()
      .then((text) => importDescriptions(csrf, text, apply))
      .then((answer) => {
        setResult(answer.result);
        setTried(apply ? null : file);
        if (answer.stopped) setNote("stopped");
      })
      .catch((e: unknown) => {
        const err = e instanceof ApiError ? e : new ApiError(null);
        setResult(null);
        setTried(null);
        if (err.status === 413) setNote("tooLarge");
        else if (err.status === 400) setNote("format");
        else setError(err);
      })
      .finally(() => setBusy(false));
  };
  const trial = (event: FormEvent) => {
    event.preventDefault();
    run(false);
  };

  return (
    <section aria-labelledby="page-title">
      <h1 id="page-title">{t("desc.title")}</h1>
      <p>{t("desc.intro")}</p>
      <section aria-labelledby="export-title">
        <h2 id="export-title">{t("desc.export")}</h2>
        <div className="inline-form">
          <label>
            <span>{t("desc.schema")}</span>
            <input type="text" value={schema} placeholder="catalog.schema" onChange={(e) => setSchema(e.target.value)} />
          </label>
          {schemaOk ? (
            <a href={descriptionsAddress(schema.trim())} download>
              {t("desc.download")}
            </a>
          ) : (
            <span className="hint">{t("desc.schemaHint")}</span>
          )}
        </div>
      </section>
      <section aria-labelledby="import-title" className="results">
        <h2 id="import-title">{t("desc.import")}</h2>
        <p>{t("desc.importIntro")}</p>
        <form className="inline-form" onSubmit={trial}>
          <label>
            <span>{t("desc.file")}</span>
            <input
              type="file"
              accept=".csv,text/csv"
              onChange={(e) => {
                setFile(e.target.files?.[0] ?? null);
                setResult(null);
                setTried(null);
                setNote(null);
              }}
            />
          </label>
          <button type="submit" disabled={busy || !file}>
            {t("desc.trial")}
          </button>
          <button type="button" disabled={busy || !file || tried !== file} onClick={() => run(true)}>
            {t("desc.apply")}
          </button>
        </form>
        {note === "tooLarge" && <p role="alert">{t("desc.note.tooLarge")}</p>}
        {note === "format" && <p role="alert">{t("desc.note.format")}</p>}
        {note === "stopped" && <p role="alert">{t("desc.note.stopped")}</p>}
        {error && onError(error)}
        {result && (
          <>
            <p role="status">
              {t(result.trial ? "desc.summary.trial" : "desc.summary.real", {
                rows: result.rows.length,
                change: (result.counts.would_change ?? 0) + (result.counts.changed ?? 0),
                wait: (result.counts.would_wait ?? 0) + (result.counts.waiting ?? 0),
                same: result.counts.same ?? 0,
                refused: result.counts.refused ?? 0,
              })}
            </p>
            {result.ignored.length > 0 && <p>{t("desc.ignored", { columns: result.ignored.join(", ") })}</p>}
            {result.rows.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th scope="col">{t("desc.line")}</th>
                    <th scope="col">{t("desc.object")}</th>
                    <th scope="col">{t("object.column")}</th>
                    <th scope="col">{t("desc.outcome")}</th>
                  </tr>
                </thead>
                <tbody>
                  {result.rows.map((r) => {
                    const outcome = known(OUTCOMES, r.outcome);
                    const reason = known(REASONS, r.reason);
                    return (
                      <tr key={r.line}>
                        <th scope="row">{r.line}</th>
                        <td>{r.object}</td>
                        <td>{r.column}</td>
                        <td className={r.outcome === "refused" ? "warn" : undefined}>
                          {outcome ? t(`desc.outcome.${outcome}`) : r.outcome}
                          {r.approver && `: ${t(r.approver === "security" ? "rules.approver.security" : "rules.approver.owner")}`}
                          {r.reason && `: ${reason ? t(`desc.reason.${reason}`) : r.reason}`}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </>
        )}
      </section>
    </section>
  );
}
