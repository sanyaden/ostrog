// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useState } from "react";
import { ApiError, type FilePreview, fileAddress, previewFile } from "./api";
import type { T } from "./Bits";

/**
 * The beginning of a file, asked for with a button: looking inside a file is a read of the
 * data and is recorded as one, so a page never does it by itself.
 */
export function Preview({ object, t, auto = false }: { object: string; t: T; auto?: boolean }) {
  const [view, setView] = useState<FilePreview | null>(null);
  const [status, setStatus] = useState<number | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [asked, setAsked] = useState(false);
  const load = useCallback(() => {
    setAsked(true);
    setBusy(true);
    setStatus(undefined);
    previewFile(object)
      .then(setView)
      .catch((e: unknown) => setStatus(e instanceof ApiError ? e.status : null))
      .finally(() => setBusy(false));
  }, [object]);
  useEffect(() => {
    if (auto) load();
  }, [auto, load]);
  return (
    <div className="preview">
      {!asked && !auto && (
        <button type="button" onClick={load}>
          {t("preview.show")}
        </button>
      )}
      {busy && (
        <p role="status" className="loading">
          {t("preview.loading")}
        </p>
      )}
      {status !== undefined && <p role="alert">{status === 403 ? t("file.noDownload") : status === null ? t("error.unreachable") : t("error.status", { status })}</p>}
      {view?.kind === "none" && <p className="empty">{t("preview.none")}</p>}
      {view?.kind === "image" && <img className="shown" src={fileAddress(object) + "/view"} alt={object} />}
      {view?.kind === "pdf" && <iframe className="shown pdf" src={fileAddress(object) + "/view"} title={object} />}
      {view?.kind === "text" && <pre>{view.text}</pre>}
      {view?.kind === "table" && (
        <div className="table-wrap">
          <table className="dense">
            <thead>
              <tr>
                {view.columns.map((c, i) => (
                  <th key={i} scope="col">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {view.rows.map((r, i) => (
                <tr key={i}>
                  {r.map((v, k) => (
                    <td key={k}>{v}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {view?.truncated && <p className="hint">{t("preview.truncated")}</p>}
    </div>
  );
}
