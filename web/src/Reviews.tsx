// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type MouseEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { ApiError, type ChangeRequest, decideRequest, reviewQueue } from "./api";
import type { Key } from "./i18n";
import { fieldName } from "./Requests";

type T = (key: Key, vars?: Record<string, string | number>) => string;
type Note = "approved" | "rejected" | "stale" | "needsReason" | "refused" | "ruled";

const ALERTS: Note[] = ["stale", "needsReason", "refused", "ruled"];

/**
 * What waits for the security role: lowerings of a data class and the changes the rules
 * send there. The service lists it only for that role and checks every decision again.
 */
export function ReviewsPage({ csrf, lang, t, objectAddress, onOpen, onError }: { csrf: string; lang: string; t: T; objectAddress: (name: string) => string; onOpen: (e: MouseEvent<HTMLAnchorElement>, name: string) => void; onError: (error: ApiError) => ReactNode }) {
  const [list, setList] = useState<ChangeRequest[] | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [why, setWhy] = useState<Record<number, string>>({});
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<Note | null>(null);

  const load = useCallback(() => {
    reviewQueue()
      .then((l) => {
        setList(l);
        setError(null);
      })
      .catch((e: unknown) => {
        setList(null);
        setError(e instanceof ApiError ? e : new ApiError(null));
      });
  }, []);
  useEffect(load, [load]);

  const decide = (r: ChangeRequest, decision: "approve" | "reject") => {
    const text = (why[r.id] ?? "").trim();
    if (decision === "reject" && text === "") {
      setNote("needsReason");
      return;
    }
    setBusy(true);
    setNote(null);
    decideRequest(csrf, r.id, decision, text)
      .then((result) => {
        setNote(result === "done" ? (decision === "approve" ? "approved" : "rejected") : result === "ruled" ? "ruled" : "stale");
        load();
      })
      .catch((e: unknown) => {
        const err = e instanceof ApiError ? e : new ApiError(null);
        if (err.status === 403 || err.status === 404) {
          setNote("refused");
          load();
        } else setError(err);
      })
      .finally(() => setBusy(false));
  };

  const shown = (v: string | null) => (v === null ? t("requests.nothing") : `«${v}»`);

  return (
    <section aria-labelledby="page-title" className="results">
      <h1 id="page-title">{t("reviews.title")}</h1>
      <p>{t("reviews.intro")}</p>
      {note !== null && <p role={ALERTS.includes(note) ? "alert" : "status"}>{t(`reviews.note.${note}`)}</p>}
      {error && (error.status === 403 ? <p role="alert">{t("reviews.forbidden")}</p> : onError(error))}
      {list === null ? (
        !error && (
        <p role="status" className="loading">
          {t("reviews.loading")}
        </p>
      )
      ) : list.length === 0 ? (
        <p className="empty">{t("reviews.empty")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th scope="col">{t("requests.number")}</th>
              <th scope="col">{t("desc.object")}</th>
              <th scope="col">{t("requests.proposal")}</th>
              <th scope="col">{t("requests.who")}</th>
              <th scope="col">{t("reviews.decision")}</th>
            </tr>
          </thead>
          <tbody>
            {list.map((r) => {
              const moved = r.current !== r.base;
              return (
                <tr key={r.id}>
                  <th scope="row">{r.id}</th>
                  <td>
                    <a href={objectAddress(r.object)} onClick={(e) => onOpen(e, r.object)}>
                      {r.object}
                    </a>
                  </td>
                  <td>
                    {r.field === "file_delete" ? fieldName(r.field, t) : `${fieldName(r.field, t)}: ${shown(r.current)} → ${shown(r.value)}`}
                    {moved && <p className="warn">{t("requests.moved", { current: shown(r.current) })}</p>}
                    {r.reason && <p>{r.reason}</p>}
                  </td>
                  <td>
                    {r.requester}
                    <br />
                    {Number.isNaN(Date.parse(r.created)) ? r.created : new Date(r.created).toLocaleString(lang)}
                  </td>
                  <td>
                    {r.mayDecide ? (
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
                    ) : (
                      t("reviews.another")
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
