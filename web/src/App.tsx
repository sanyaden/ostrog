// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type MouseEvent, useCallback, useEffect, useState } from "react";
import { ApiError, type ServiceState, type Session, serviceState, session, signInAddress, signOut, uploadConfig } from "./api";
import { CatalogPageView } from "./Catalog";
import { DescriptionsPage } from "./Descriptions";
import { UploadPage } from "./Upload";
import { DeletedPage } from "./Deleted";
import { ReviewsPage } from "./Reviews";
import { ExplainPage } from "./Explain";
import { AuditPage } from "./Audit";
import { OperationsPage } from "./Operations";
import { ObjectPageView } from "./ObjectPage";
import { type Key, type Lang, initialLang, saveLang, translate } from "./i18n";
import { Logo } from "./Logo";
import { Icon, type IconName } from "./Icon";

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
      {loading && (
        <p role="status" className="loading">
          {t("state.loading")}
        </p>
      )}
      {error && <ErrorBox error={error} t={t} />}
      {state && !loading && (
        <dl className="stats">
          <div className="stat">
            <dt>{t("state.live")}</dt>
            <dd>
              <span className={state.ready ? "badge ok" : "badge warn"}>{state.ready ? t("state.ready") : t("state.notReady")}</span>
            </dd>
          </div>
          {state.policies !== undefined && (
            <div className="stat">
              <dt>{t("state.policies")}</dt>
              <dd>{state.policies}</dd>
            </div>
          )}
          {state.objects !== undefined && (
            <div className="stat">
              <dt>{t("state.objects")}</dt>
              <dd>{state.objects}</dd>
            </div>
          )}
          {state.audit !== undefined && (
            <div className="stat">
              <dt>{t("state.audit")}</dt>
              <dd>{state.audit}</dd>
            </div>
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

/** The letter shown in the round mark beside the name: the first one after a prefix such as "user:". */
export function initial(user: string): string {
  const name = user.includes(":") ? user.slice(user.indexOf(":") + 1) : user;
  return (Array.from(name.trim())[0] ?? "?").toUpperCase();
}

type SessionState = { ses: Session | null; failed: boolean; reload: () => void };

/** Who is signed in, with the way in or out. Nothing is shown when sign-in is not offered. */
function Account({ state, t }: { state: SessionState; t: T }) {
  const [signOutFailed, setSignOutFailed] = useState(false);
  const { ses } = state;
  if (state.failed) return <span role="status">{t("session.unknown")}</span>;
  if (!ses || !ses.signIn) return null;
  if (!ses.user || !ses.csrf) {
    return (
      <a className="button primary" href={signInAddress(window.location.pathname + window.location.search)}>
        {t("session.signIn")}
      </a>
    );
  }
  const csrf = ses.csrf;
  const groups = ses.groups.length ? t("session.groups", { groups: ses.groups.join(", ") }) : t("session.noGroups");
  return (
    <span className="account">
      <span className="avatar" aria-hidden="true">
        {initial(ses.user)}
      </span>
      <span className="account-id">
        <span className="account-who">{ses.user}</span>
        <span className="account-groups">{groups}</span>
      </span>
      <button
        type="button"
        onClick={() => {
          signOut(csrf)
            .then(() => {
              setSignOutFailed(false);
              state.reload();
            })
            .catch(() => setSignOutFailed(true));
        }}
      >
        {t("session.signOut")}
      </button>
      {signOutFailed && <span role="alert">{t("session.signOutFailed")}</span>}
    </span>
  );
}

const CATALOG = "catalog";
const DESCRIPTIONS = "descriptions";
const UPLOAD = "upload";
const DELETED = "deleted";
const REVIEWS = "reviews";
const EXPLAIN = "access";
const AUDIT = "audit";
const OPS = "operations";

function safeDecode(part: string): string | null {
  try {
    return decodeURIComponent(part);
  } catch {
    return null;
  }
}

export function App() {
  const [lang, setLang] = useState<Lang>(initialLang);
  const [path, setPath] = useState(currentPath);
  const t: T = useCallback((key, vars) => translate(lang, key, vars), [lang]);

  const [ses, setSes] = useState<Session | null>(null);
  const [sesFailed, setSesFailed] = useState(false);
  const loadSession = useCallback(() => {
    session()
      .then((s) => {
        setSes(s);
        setSesFailed(false);
      })
      .catch(() => setSesFailed(true));
  }, []);
  useEffect(loadSession, [loadSession]);
  const signedIn = Boolean(ses?.signIn && ses.user);
  // The upload screen is offered only where the server takes uploads.
  const [uploads, setUploads] = useState(false);
  useEffect(() => {
    if (!signedIn) return;
    uploadConfig()
      .then((c) => setUploads(c.enabled))
      .catch(() => setUploads(false));
  }, [signedIn]);

  useEffect(() => {
    const onPop = () => setPath(currentPath());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  useEffect(() => {
    document.documentElement.lang = lang;
    saveLang(lang);
  }, [lang]);

  const objectName = path.startsWith(CATALOG + "/") && !path.slice(CATALOG.length + 1).includes("/") ? safeDecode(path.slice(CATALOG.length + 1)) : null;

  const go = (event: MouseEvent<HTMLAnchorElement>, to: string) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
    event.preventDefault();
    window.history.pushState(null, "", BASE + to);
    setPath(to);
  };

  const link = (to: string, label: Key, icon: IconName) => (
    <a href={BASE + to} aria-current={path === to ? "page" : undefined} onClick={(e) => go(e, to)}>
      <Icon name={icon} />
      <span>{t(label)}</span>
    </a>
  );

  return (
    <div className="shell">
      <aside className="side">
        <a className="wordmark" href={BASE} onClick={(e) => go(e, "")}>
          <Logo />
          <span>Ostrog</span>
        </a>
        {signedIn && (
          <nav aria-label={t("nav.label")}>
            <div className="nav-group">
              <span className="nav-title">{t("nav.group.data")}</span>
              {link(CATALOG, "nav.catalog", "catalog")}
              {link(DESCRIPTIONS, "nav.descriptions", "descriptions")}
              {uploads && link(UPLOAD, "nav.upload", "upload")}
              {uploads && link(DELETED, "nav.deleted", "deleted")}
            </div>
            <div className="nav-group">
              <span className="nav-title">{t("nav.group.governance")}</span>
              {link(EXPLAIN, "nav.explain", "access")}
              {ses?.security && link(REVIEWS, "nav.reviews", "reviews")}
              {ses?.security && link(AUDIT, "nav.audit", "audit")}
            </div>
            <div className="nav-group">
              <span className="nav-title">{t("nav.group.system")}</span>
              {(ses?.operator || ses?.security) && link(OPS, "nav.ops", "operations")}
              {link("", "nav.state", "state")}
            </div>
          </nav>
        )}
      </aside>
      <div className="body">
        <header className="top">
          <Account state={{ ses, failed: sesFailed, reload: loadSession }} t={t} />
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
          ) : path === CATALOG && signedIn ? (
            <CatalogPageView
              t={t}
              onError={(error) => <ErrorBox error={error} t={t} />}
              objectAddress={(name) => BASE + CATALOG + "/" + encodeURIComponent(name)}
              onOpen={(e, name) => go(e, CATALOG + "/" + encodeURIComponent(name))}
            />
          ) : objectName !== null && signedIn && ses?.csrf ? (
            <ObjectPageView
              name={objectName}
              csrf={ses.csrf}
              lang={lang}
              t={t}
              back={BASE + CATALOG}
              onBack={(e) => go(e, CATALOG)}
              onError={(error) => <ErrorBox error={error} t={t} />}
            />
          ) : path === DESCRIPTIONS && signedIn && ses?.csrf ? (
            <DescriptionsPage csrf={ses.csrf} t={t} onError={(error) => <ErrorBox error={error} t={t} />} />
          ) : path === UPLOAD && signedIn && ses?.csrf ? (
            <UploadPage
              csrf={ses.csrf}
              t={t}
              objectAddress={(name) => BASE + CATALOG + "/" + encodeURIComponent(name)}
              onOpen={(e, name) => go(e, CATALOG + "/" + encodeURIComponent(name))}
              onError={(error) => <ErrorBox error={error} t={t} />}
            />
          ) : path === DELETED && signedIn && ses?.csrf ? (
            <DeletedPage
              csrf={ses.csrf}
              lang={lang}
              t={t}
              objectAddress={(name) => BASE + CATALOG + "/" + encodeURIComponent(name)}
              onOpen={(e, name) => go(e, CATALOG + "/" + encodeURIComponent(name))}
              onError={(error) => <ErrorBox error={error} t={t} />}
            />
          ) : path === REVIEWS && signedIn && ses?.csrf ? (
            <ReviewsPage
              csrf={ses.csrf}
              lang={lang}
              t={t}
              objectAddress={(name) => BASE + CATALOG + "/" + encodeURIComponent(name)}
              onOpen={(e, name) => go(e, CATALOG + "/" + encodeURIComponent(name))}
              onError={(error) => <ErrorBox error={error} t={t} />}
            />
          ) : path === EXPLAIN && signedIn && ses?.csrf && ses.user ? (
            <ExplainPage csrf={ses.csrf} me={ses.user} t={t} onError={(error) => <ErrorBox error={error} t={t} />} />
          ) : path === AUDIT && signedIn ? (
            <AuditPage lang={lang} t={t} onError={(error) => <ErrorBox error={error} t={t} />} />
          ) : path === OPS && signedIn && ses?.csrf ? (
            <OperationsPage csrf={ses.csrf} operator={ses.operator} lang={lang} t={t} onError={(error) => <ErrorBox error={error} t={t} />} />
          ) : (path === CATALOG || path === DESCRIPTIONS || path === UPLOAD || path === DELETED || path === REVIEWS || path === EXPLAIN || path === AUDIT || path === OPS || objectName !== null) && ses?.signIn ? (
            <section aria-labelledby="page-title">
              <h1 id="page-title">{t(path === DESCRIPTIONS ? "desc.title" : path === UPLOAD ? "upload.title" : path === DELETED ? "deleted.title" : path === REVIEWS ? "reviews.title" : path === EXPLAIN ? "explain.title" : path === AUDIT ? "audit.title" : path === OPS ? "ops.title" : "catalog.title")}</h1>
              <p>{t(path === DESCRIPTIONS ? "desc.signIn" : path === UPLOAD ? "upload.signIn" : path === DELETED ? "deleted.signIn" : path === REVIEWS ? "reviews.signIn" : path === EXPLAIN ? "explain.signIn" : path === AUDIT ? "audit.signIn" : path === OPS ? "ops.signIn" : "catalog.signIn")}</p>
              <p>
                <a href={signInAddress(BASE + path)}>{t("session.signIn")}</a>
              </p>
            </section>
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
    </div>
  );
}
