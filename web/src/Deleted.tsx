// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type MouseEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { ApiError, type DeletedFile, deletedFiles, restoreFile } from "./api";
import type { Key } from "./i18n";

type T = (key: Key, vars?: Record<string, string | number>) => string;

function when(text: string, lang: string): string {
  return Number.isNaN(Date.parse(text)) ? text : new Date(text).toLocaleString(lang);
}

/** Deleted files this person may still restore: their own, and those they manage. */
export function DeletedPage({ csrf, lang, t, objectAddress, onOpen, onError }: { csrf: string; lang: string; t: T; objectAddress: (name: string) => string; onOpen: (e: MouseEvent<HTMLAnchorElement>, name: string) => void; onError: (error: ApiError) => ReactNode }) {
  const [list, setList] = useState<DeletedFile[] | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [restored, setRestored] = useState<string | null>(null);
  const [note, setNote] = useState<"gone" | "refused" | null>(null);

  const load = useCallback(() => {
    deletedFiles()
      .then(setList)
      .catch((e: unknown) => setError(e instanceof ApiError ? e : new ApiError(null)));
  }, []);
  useEffect(load, [load]);

  const restore = (object: string) => {
    setBusy(true);
    setNote(null);
    setRestored(null);
    setError(null);
    restoreFile(csrf, object)
      .then(() => setRestored(object))
      .catch((e: unknown) => {
        const err = e instanceof ApiError ? e : new ApiError(null);
        if (err.status === 410) setNote("gone");
        else if (err.status === 404 || err.status === 403) setNote("refused");
        else setError(err);
      })
      .finally(() => {
        setBusy(false);
        load();
      });
  };

  return (
    <section aria-labelledby="page-title" className="results">
      <h1 id="page-title">{t("deleted.title")}</h1>
      <p>{t("deleted.intro")}</p>
      {restored && (
        <p role="status">
          {t("deleted.restored")}{" "}
          <a href={objectAddress(restored)} onClick={(e) => onOpen(e, restored)}>
            {restored}
          </a>
        </p>
      )}
      {note && <p role="alert">{t(`deleted.note.${note}`)}</p>}
      {error && onError(error)}
      {list === null ? (
        !error && (
        <p role="status" className="loading">
          {t("deleted.loading")}
        </p>
      )
      ) : list.length === 0 ? (
        <p className="empty">{t("deleted.empty")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th scope="col">{t("desc.object")}</th>
              <th scope="col">{t("file.name")}</th>
              <th scope="col">{t("deleted.by")}</th>
              <th scope="col">{t("deleted.until")}</th>
              <th scope="col">{t("deleted.action")}</th>
            </tr>
          </thead>
          <tbody>
            {list.map((f) => (
              <tr key={f.object}>
                <th scope="row">{f.object}</th>
                <td>{f.fileName}</td>
                <td>
                  {f.deletedBy}, {when(f.deleted, lang)}
                </td>
                <td>{when(f.purgeAfter, lang)}</td>
                <td>
                  <button type="button" disabled={busy} onClick={() => restore(f.object)}>
                    {t("deleted.restore")}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
