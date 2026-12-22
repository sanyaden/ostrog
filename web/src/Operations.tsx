// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { type ActionResult, ApiError, type OperatorAction, type PoliciesInForce, operatorAction, policiesInForce, validatePolicies } from "./api";
import type { Key } from "./i18n";
import { RestorePeriodSetting } from "./RestorePeriod";

type T = (key: Key, vars?: Record<string, string | number>) => string;

const ACTIONS: OperatorAction[] = ["policies", "rules", "sync", "discover"];

/**
 * Policies in force and the operator actions. Policies are read here and never edited:
 * they live in files. A member of the operators group reloads them, syncs identities and
 * runs discovery under their own sign-in, and the service checks every call again.
 */
export function OperationsPage({ csrf, operator, lang, t, onError }: { csrf: string; operator: boolean; lang: string; t: T; onError: (error: ApiError) => ReactNode }) {
  const [set, setSet] = useState<PoliciesInForce | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [forbidden, setForbidden] = useState(false);
  const [busy, setBusy] = useState(false);
  const [ran, setRan] = useState<{ action: OperatorAction; result: ActionResult } | null>(null);
  const [draft, setDraft] = useState("");
  const [checked, setChecked] = useState<{ valid: boolean; error: string; version: string; policies: number } | null>(null);

  const failed = (e: unknown) => {
    const err = e instanceof ApiError ? e : new ApiError(null);
    if (err.status === 403) setForbidden(true);
    else setError(err);
  };
  const load = useCallback(() => {
    policiesInForce()
      .then((s) => {
        setSet(s);
        setError(null);
      })
      .catch((e: unknown) => {
        setSet(null);
        const err = e instanceof ApiError ? e : new ApiError(null);
        if (err.status === 403) setForbidden(true);
        else setError(err);
      });
  }, []);
  useEffect(load, [load]);

  const run = (action: OperatorAction) => {
    setBusy(true);
    setRan(null);
    setForbidden(false);
    setError(null);
    operatorAction(csrf, action)
      .then((result) => {
        setRan({ action, result });
        load();
      })
      .catch(failed)
      .finally(() => setBusy(false));
  };

  const check = (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setChecked(null);
    setForbidden(false);
    setError(null);
    validatePolicies(csrf, draft)
      .then(setChecked)
      .catch(failed)
      .finally(() => setBusy(false));
  };

  return (
    <section aria-labelledby="page-title" className="results">
      <h1 id="page-title">{t("ops.title")}</h1>
      <p>{t("ops.intro")}</p>
      {forbidden && <p role="alert">{t("ops.forbidden")}</p>}
      {error && onError(error)}
      {set === null ? (
        !error && !forbidden && (
          <p role="status" className="loading">
            {t("ops.loading")}
          </p>
        )
      ) : (
        <>
          <dl className="facts">
            <dt>{t("ops.version")}</dt>
            <dd>{set.version}</dd>
            {set.changeRules && (
              <>
                <dt>{t("ops.rulesVersion")}</dt>
                <dd>{set.changeRules}</dd>
              </>
            )}
          </dl>
          <table>
            <caption>{t("ops.policies", { n: set.policies.length })}</caption>
            <thead>
              <tr>
                <th scope="col">{t("ops.policy")}</th>
                <th scope="col">{t("ops.effect")}</th>
                <th scope="col">{t("ops.about")}</th>
              </tr>
            </thead>
            <tbody>
              {set.policies.map((p) => (
                <tr key={p.id}>
                  <th scope="row">{p.id}</th>
                  <td>
                    <span className={p.effect === "deny" ? "badge danger" : p.effect === "allow" ? "badge ok" : "badge"}>{p.effect}</span>
                  </td>
                  <td>
                    {p.description}
                    {p.rowFilter && (
                      <p>
                        {t("explain.rowFilters")}: <code>{p.rowFilter}</code>
                      </p>
                    )}
                    {p.mask && (
                      <p>
                        {t("explain.masks")}: <code>{p.mask}</code>
                      </p>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {operator && (
        <>
          <h2>{t("ops.actions")}</h2>
          <p>{t("ops.actionsIntro")}</p>
          <div className="actions">
            {ACTIONS.map((a) => (
              <button key={a} type="button" disabled={busy} onClick={() => run(a)}>
                {t(`ops.action.${a}`)}
              </button>
            ))}
          </div>
          {busy && <p role="status">{t("ops.running")}</p>}
          {ran && (
            <div role={ran.result.done ? "status" : "alert"}>
              <p>{t(ran.result.done ? "ops.done" : "ops.notDone", { action: t(`ops.action.${ran.action}`) })}</p>
              {ran.result.error && <p>{ran.result.error}</p>}
              {ran.result.active && <p>{t("ops.stays", { version: ran.result.active })}</p>}
              {Object.keys(ran.result.facts).length > 0 && (
                <dl className="facts">
                  {Object.entries(ran.result.facts).map(([k, v]) => (
                    <div key={k}>
                      <dt>{k}</dt>
                      <dd>{v}</dd>
                    </div>
                  ))}
                </dl>
              )}
            </div>
          )}
          <RestorePeriodSetting csrf={csrf} lang={lang} t={t} />
          <h2>{t("ops.validate")}</h2>
          <form className="stack-form" aria-label={t("ops.validate")} onSubmit={check}>
            <label>
              <span>{t("ops.draft")}</span>
              <textarea value={draft} rows={8} required onChange={(e) => setDraft(e.target.value)} />
            </label>
            <button type="submit" disabled={busy}>
              {t("ops.check")}
            </button>
          </form>
          {checked &&
            (checked.valid ? (
              <p role="status">{t("ops.valid", { version: checked.version, n: checked.policies })}</p>
            ) : (
              <div role="alert">
                <p>{t("ops.invalid")}</p>
                <p>{checked.error}</p>
              </div>
            ))}
        </>
      )}
    </section>
  );
}
