// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, useEffect, useState } from "react";
import { ApiError, type RestorePeriod, resetRestorePeriod, restorePeriod, setRestorePeriod } from "./api";
import type { Key } from "./i18n";

type T = (key: Key, vars?: Record<string, string | number>) => string;

/** A period in words: whole days where it is whole days, hours otherwise. */
function words(seconds: number, t: T): string {
  return seconds % 86400 === 0 ? t("ops.restore.days", { n: seconds / 86400 }) : t("ops.restore.hours", { n: Math.round(seconds / 3600) });
}

/**
 * How long a deleted file can be restored: an operator reads the period in force and
 * where it comes from, stores another one, or removes the stored one. The service checks
 * the role and the limits again and records the change before it makes it. When uploads
 * are off the service has no such setting and nothing is shown.
 */
export function RestorePeriodSetting({ csrf, lang, t }: { csrf: string; lang: string; t: T }) {
  const [period, setPeriod] = useState<RestorePeriod | null>(null);
  const [days, setDays] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<"saved" | "reset" | "range" | "refused" | "failed" | null>(null);

  const show = (p: RestorePeriod) => {
    setPeriod(p);
    setDays(String(p.settingDays ?? Math.max(p.minDays, Math.min(p.maxDays, Math.round(p.seconds / 86400)))));
  };
  useEffect(() => {
    let live = true;
    restorePeriod()
      .then((p) => live && p && show(p))
      .catch(() => live && setNote("failed"));
    return () => {
      live = false;
    };
  }, []);

  const failed = (e: unknown) => {
    const status = e instanceof ApiError ? e.status : null;
    setNote(status === 400 ? "range" : status === 403 ? "refused" : "failed");
  };
  const save = (event: FormEvent) => {
    event.preventDefault();
    const n = Number(days);
    if (!period || !Number.isInteger(n) || n < period.minDays || n > period.maxDays) {
      setNote("range");
      return;
    }
    setBusy(true);
    setNote(null);
    setRestorePeriod(csrf, n)
      .then((p) => {
        show(p);
        setNote("saved");
      })
      .catch(failed)
      .finally(() => setBusy(false));
  };
  const reset = () => {
    setBusy(true);
    setNote(null);
    resetRestorePeriod(csrf)
      .then((p) => {
        show(p);
        setNote("reset");
      })
      .catch(failed)
      .finally(() => setBusy(false));
  };

  if (period === null) return note === "failed" ? <p role="alert">{t("ops.restore.note.failed")}</p> : null;
  const changed = period.changed && !Number.isNaN(Date.parse(period.changed)) ? new Date(period.changed).toLocaleString(lang) : period.changed;
  return (
    <>
      <h2>{t("ops.restore.title")}</h2>
      <p>{t("ops.restore.intro")}</p>
      <dl className="facts">
        <dt>{t("ops.restore.inForce")}</dt>
        <dd>
          {words(period.seconds, t)} ({t(`ops.restore.source.${period.source}`)})
        </dd>
        {period.source === "setting" && period.changedBy && (
          <>
            <dt>{t("ops.restore.changed")}</dt>
            <dd>
              {period.changedBy}
              {changed && `, ${changed}`}
            </dd>
          </>
        )}
        {period.source === "setting" && period.configuredSeconds > 0 && (
          <>
            <dt>{t("ops.restore.configured")}</dt>
            <dd>{words(period.configuredSeconds, t)}</dd>
          </>
        )}
      </dl>
      <form className="stack-form" aria-label={t("ops.restore.title")} onSubmit={save}>
        <label>
          <span>{t("ops.restore.days.label", { min: period.minDays, max: period.maxDays })}</span>
          <input type="number" inputMode="numeric" min={period.minDays} max={period.maxDays} step={1} required value={days} onChange={(e) => setDays(e.target.value)} />
        </label>
        <div className="actions">
          <button type="submit" disabled={busy}>
            {t("ops.restore.save")}
          </button>
          {period.source === "setting" && (
            <button type="button" disabled={busy} onClick={reset}>
              {t("ops.restore.reset")}
            </button>
          )}
        </div>
      </form>
      {note && <p role={note === "saved" || note === "reset" ? "status" : "alert"}>{t(`ops.restore.note.${note}`, { min: period.minDays, max: period.maxDays })}</p>}
    </>
  );
}
