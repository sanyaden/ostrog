// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type MouseEvent, useCallback, useEffect, useState } from "react";
import { ApiError, type ServiceState, serviceState } from "./api";
import { type Key, type Lang, initialLang, saveLang, translate } from "./i18n";
import { Logo } from "./Logo";

export const BASE = "/ui/";

interface Section {
  path: string;
  label: Key;
}

// The sections of the first version. Only "state" talks to the API today.
export const SECTIONS: Section[] = [
  { path: "", label: "nav.search" },
  { path: "add", label: "nav.add" },
  { path: "tags", label: "nav.tags" },
  { path: "reviews", label: "nav.reviews" },
  { path: "access", label: "nav.access" },
  { path: "audit", label: "nav.audit" },
  { path: "state", label: "nav.state" },
];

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

function StubPage({ title, t }: { title: string; t: T }) {
  return (
    <section aria-labelledby="page-title">
      <h1 id="page-title">{title}</h1>
      <div className="stub">
        <strong>{t("stub.title")}</strong>
        <p>{t("stub.body")}</p>
      </div>
    </section>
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

  const section = SECTIONS.find((s) => s.path === path);
  return (
    <div className="shell">
      <header className="top">
        <a className="wordmark" href={BASE} onClick={(e) => go(e, "")}>
          <Logo />
          <span>Ostrog</span>
        </a>
        <div className="top-right">
          <span className="muted">{t("signin.pending")}</span>
          <label>
            <span className="visually-hidden">{t("lang.label")}</span>
            <select value={lang} onChange={(e) => setLang(e.target.value === "en" ? "en" : "uk")}>
              <option value="uk">Українська</option>
              <option value="en">English</option>
            </select>
          </label>
        </div>
      </header>
      <nav className="side" aria-label={t("nav.label")}>
        <ul>
          {SECTIONS.map((s) => (
            <li key={s.path}>
              <a href={BASE + s.path} aria-current={s.path === path ? "page" : undefined} onClick={(e) => go(e, s.path)}>
                {t(s.label)}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <main className="main">
        {section === undefined ? (
          <section aria-labelledby="page-title">
            <h1 id="page-title">{t("notfound.title")}</h1>
          </section>
        ) : section.path === "state" ? (
          <StatePage t={t} />
        ) : (
          <StubPage title={t(section.label)} t={t} />
        )}
      </main>
    </div>
  );
}
