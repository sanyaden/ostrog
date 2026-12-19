// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type MouseEvent, useCallback, useEffect, useState } from "react";
import { ApiError, type ServiceState, type Session, serviceState, session, signInAddress, signOut } from "./api";
import { type Key, type Lang, initialLang, saveLang, translate } from "./i18n";
import { Logo } from "./Logo";

export const BASE = "/ui/";

function currentPath(): string {
  const p = window.location.pathname;
  return p.startsWith(BASE) ? p.slice(BASE.length).replace(/\/+$/, "") : "";
}

type T = (key: Key, vars?: Record<string, string | number>) => string;

function ErrorBox({ error, t }: { error: ApiError; t: T }) {
  return (
    <div className="error" role="alert">
      <strong>{t("error.title")}</strong>
      <p>{error.status === null ? t("error.unreachable") : t("error.status", { status: error.status })}</p>
    </div>
  );
}

function StatePage({ t }: { t: T }) {
  const [state, setState] = useState<ServiceState | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(() => {
    setLoading(true);
    setError(null);
    serviceState()
      .then(setState)
      .catch((e: unknown) => {
        setState(null);
        setError(e instanceof ApiError ? e : new ApiError(null));
      })
      .finally(() => setLoading(false));
  }, []);
  useEffect(load, [load]);

  return (
    <section aria-labelledby="page-title">
      <div className="page-head">
        <h1 id="page-title">{t("state.title")}</h1>
        <button type="button" onClick={load} disabled={loading}>
          {t("state.refresh")}
        </button>
      </div>
      {loading && <p role="status">{t("state.loading")}</p>}
      {error && <ErrorBox error={error} t={t} />}
      {state && !loading && (
        <dl className="facts">
          <dt>{t("state.live")}</dt>
          <dd className={state.ready ? "ok" : "warn"}>{state.ready ? t("state.ready") : t("state.notReady")}</dd>
          {state.policies !== undefined && (
            <>
              <dt>{t("state.policies")}</dt>
              <dd>{state.policies}</dd>
            </>
          )}
          {state.objects !== undefined && (
            <>
              <dt>{t("state.objects")}</dt>
              <dd>{state.objects}</dd>
            </>
          )}
          {state.audit !== undefined && (
            <>
              <dt>{t("state.audit")}</dt>
              <dd>{state.audit}</dd>
            </>
          )}
        </dl>
      )}
    </section>
  );
}

const REFUSED = "sign-in-refused";
const REASONS = ["state", "provider", "token", "person"] as const;

function RefusedPage({ t }: { t: T }) {
  const given = new URLSearchParams(window.location.search).get("reason");
  const reason = REASONS.find((r) => r === given);
  return (
    <section aria-labelledby="page-title">
      <h1 id="page-title">{t("refused.title")}</h1>
      <div className="error" role="alert">
        <p>{t(reason ? `refused.${reason}` : "refused.other")}</p>
      </div>
      <p>
        <a href={signInAddress(BASE)}>{t("refused.retry")}</a>
      </p>
    </section>
  );
}

/** Who is signed in, with the way in or out. Nothing is shown when sign-in is not offered. */
function Account({ t }: { t: T }) {
  const [ses, setSes] = useState<Session | null>(null);
  const [failed, setFailed] = useState<"unknown" | "signOutFailed" | null>(null);

  const load = useCallback(() => {
    session()
      .then((s) => {
        setSes(s);
        setFailed(null);
      })
      .catch(() => setFailed("unknown"));
  }, []);
  useEffect(load, [load]);

  if (failed === "unknown") return <span role="status">{t("session.unknown")}</span>;
  if (!ses || !ses.signIn) return null;
  if (!ses.user || !ses.csrf) {
    return (
      <a className="account-action" href={signInAddress(window.location.pathname)}>
        {t("session.signIn")}
      </a>
    );
  }
  const csrf = ses.csrf;
  return (
    <span className="account">
      <span className="account-who" title={ses.groups.length ? t("session.groups", { groups: ses.groups.join(", ") }) : t("session.noGroups")}>
        {ses.user}
      </span>
      <span className="account-groups">{ses.groups.length ? t("session.groups", { groups: ses.groups.join(", ") }) : t("session.noGroups")}</span>
      <button
        type="button"
        onClick={() => {
          signOut(csrf)
            .then(load)
            .catch(() => setFailed("signOutFailed"));
        }}
      >
        {t("session.signOut")}
      </button>
      {failed === "signOutFailed" && <span role="alert">{t("session.signOutFailed")}</span>}
    </span>
  );
}

export function App() {
  const [lang, setLang] = useState<Lang>(initialLang);
  const [path, setPath] = useState(currentPath);
  const t: T = useCallback((key, vars) => translate(lang, key, vars), [lang]);

  useEffect(() => {
    const onPop = () => setPath(currentPath());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  useEffect(() => {
    document.documentElement.lang = lang;
    saveLang(lang);
  }, [lang]);

  const go = (event: MouseEvent<HTMLAnchorElement>, to: string) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
    event.preventDefault();
    window.history.pushState(null, "", BASE + to);
    setPath(to);
  };

  return (
    <div className="shell">
      <header className="top">
        <a className="wordmark" href={BASE} onClick={(e) => go(e, "")}>
          <Logo />
          <span>Ostrog</span>
        </a>
        <Account t={t} />
        <label>
          <span className="visually-hidden">{t("lang.label")}</span>
          <select value={lang} onChange={(e) => setLang(e.target.value === "en" ? "en" : "uk")}>
            <option value="uk">Українська</option>
            <option value="en">English</option>
          </select>
        </label>
      </header>
      <main className="main">
        {path === "" ? (
          <StatePage t={t} />
        ) : path === REFUSED ? (
          <RefusedPage t={t} />
        ) : (
          <section aria-labelledby="page-title">
            <h1 id="page-title">{t("notfound.title")}</h1>
            <p>
              <a href={BASE} onClick={(e) => go(e, "")}>
                {t("notfound.back")}
              </a>
            </p>
          </section>
        )}
      </main>
    </div>
  );
}
