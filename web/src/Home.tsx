// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type MouseEvent, type ReactNode, useEffect, useState } from "react";
import { ApiError, type CatalogPage, type CatalogQuery, type Count, homePage, searchCatalog } from "./api";
import { ClassBadge, KindTile, type T, ago, kindName } from "./Bits";
import { fieldName } from "./Requests";
import { SearchBox } from "./SearchBox";
import { changeText } from "./ObjectEdit";

const ALL: CatalogQuery = { q: "", types: [], classes: [], tags: [], owners: [], schemas: [], formats: [], offset: 0 };

type Go = (event: MouseEvent<HTMLAnchorElement>, to: string) => void;

function Shares({ list, name }: { list: Count[]; name: (c: Count) => ReactNode }) {
  const most = Math.max(1, ...list.map((c) => c.count));
  return (
    <ul className="shares">
      {list.map((c) => (
        <li key={c.value}>
          <span>{name(c)}</span>
          <meter min={0} max={most} value={c.count} aria-hidden="true" />
          <strong>{c.count}</strong>
        </li>
      ))}
    </ul>
  );
}

/** Where a signed-in person starts: search, their data, what waits for them, what changed. */
export function HomePage({ user, lang, base, t, go, onSearch, onError }: { user: string; lang: string; base: string; t: T; go: Go; onSearch: (text: string) => void; onError: (error: ApiError) => ReactNode }) {
  const [all, setAll] = useState<CatalogPage | null>(null);
  const [mine, setMine] = useState<CatalogPage | null>(null);
  const [home, setHome] = useState<Awaited<ReturnType<typeof homePage>> | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const ref = user.includes(":") ? user : "user:" + user;

  useEffect(() => {
    let current = true;
    const failed = (e: unknown) => current && setError(e instanceof ApiError ? e : new ApiError(null));
    searchCatalog(ALL).then((p) => current && setAll(p)).catch(failed);
    searchCatalog({ ...ALL, owners: [ref] }).then((p) => current && setMine(p)).catch(failed);
    homePage().then((h) => current && setHome(h)).catch(failed);
    return () => {
      current = false;
    };
  }, [ref]);

  const link = (to: string, text: ReactNode, className?: string) => (
    <a className={className} href={base + to} onClick={(e) => go(e, to)}>
      {text}
    </a>
  );
  const object = (name: string) => link("catalog/" + encodeURIComponent(name), name);

  return (
    <section aria-labelledby="page-title" className="home">
      <div className="hero">
        <h1 id="page-title">{t("home.hello", { user: ref.slice(ref.indexOf(":") + 1) })}</h1>
        <p>{t("home.what")}</p>
        <SearchBox big text="" t={t} onSearch={onSearch} />
        {all && all.types.length > 0 && (
          <div className="kinds">
            {all.types.map((c) => (
              <span key={c.value}>{link("catalog?type=" + encodeURIComponent(c.value), <><KindTile type={c.value} size={28} /> <span>{kindName(c.value, t)}</span> <strong>{c.count}</strong></>)}</span>
            ))}
          </div>
        )}
      </div>
      {error && onError(error)}
      <div className="home-grid">
        <div className="home-col">
        <section className="card" aria-labelledby="home-mine">
          <div className="card-head">
            <h2 id="home-mine">{t("home.mine")}</h2>
            {mine && mine.total > 0 && link("catalog?owner=" + encodeURIComponent(ref), t("home.all", { n: mine.total }))}
          </div>
          {mine?.total === 0 && <p className="muted">{t("home.mineNone")}</p>}
          <ul className="rows">
            {mine?.items.slice(0, 6).map((i) => (
              <li key={i.name}>
                <KindTile type={i.type} format={i.format} size={28} />
                <span className="grow">
                  {object(i.name)}
                  {i.comment && <span className="sub one-line">{i.comment}</span>}
                </span>
                <ClassBadge name={i.dataClass} />
              </li>
            ))}
          </ul>
        </section>
        <section className="card" aria-labelledby="home-classes">
          <div className="card-head">
            <h2 id="home-classes">{t("home.classes")}</h2>
          </div>
          {all && <Shares list={all.classes} name={(c) => link("catalog?class=" + encodeURIComponent(c.value), <ClassBadge name={c.value} />)} />}
          {all && all.schemas.length > 0 && (
            <>
              <h3>{t("schemas.title")}</h3>
              <Shares list={all.schemas.slice(0, 6)} name={(c) => link("schemas/" + encodeURIComponent(c.value), c.value)} />
            </>
          )}
        </section>
        </div>
        <div className="home-col">
        <section className="card" aria-labelledby="home-waiting">
          <div className="card-head">
            <h2 id="home-waiting">{t("home.waiting")}</h2>
            {home && home.waiting.length > 0 && <span className="count hot">{home.waiting.filter((r) => r.mayDecide).length}</span>}
          </div>
          {home?.waiting.length === 0 && <p className="muted">{t("home.waitingNone")}</p>}
          <ul className="rows">
            {home?.waiting.slice(0, 6).map((r) => (
              <li key={r.id}>
                <span className="grow">
                  {object(r.object)}
                  <span className="sub">
                    {fieldName(r.field, t)}, {r.requester}, {ago(r.created, lang)}
                  </span>
                </span>
                <span className={r.mayDecide ? "badge warn" : "badge"}>{t(r.mayDecide ? "home.decide" : "home.asked")}</span>
              </li>
            ))}
          </ul>
        </section>
        <section className="card" aria-labelledby="home-changes">
          <div className="card-head">
            <h2 id="home-changes">{t("home.changes")}</h2>
          </div>
          {home?.changes.length === 0 && <p className="muted">{t("home.changesNone")}</p>}
          <ul className="rows">
            {home?.changes.map((c) => (
              <li key={c.object + c.number}>
                <span className="grow">
                  {object(c.object)}
                  <span className="sub one-line">{c.changes.map((x) => changeText(x, t)).join("; ")}</span>
                </span>
                <span className="sub nowrap">
                  {c.actor}
                  <br />
                  {ago(c.time, lang)}
                </span>
              </li>
            ))}
          </ul>
        </section>
        </div>
      </div>
    </section>
  );
}
