// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type MouseEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { ApiError, CATALOG_PAGE, type CatalogItem, type CatalogPage, type CatalogQuery, type Count, type ObjectPage, catalogParams, fileAddress, objectPage, searchCatalog } from "./api";
import { ClassBadge, KindTile, Tags, Who, formatName, kindName } from "./Bits";
import { Icon } from "./Icon";
import type { Key } from "./i18n";

type T = (key: Key, vars?: Record<string, string | number>) => string;

/** The query lives in the address, so a search can be bookmarked and the back button works. */
export function queryFromAddress(search: string): CatalogQuery {
  const p = new URLSearchParams(search);
  const offset = Number.parseInt(p.get("offset") ?? "0", 10);
  return {
    q: p.get("q") ?? "",
    types: p.getAll("type"),
    classes: p.getAll("class"),
    tags: p.getAll("tag"),
    owners: p.getAll("owner"),
    schemas: p.getAll("schema"),
    formats: p.getAll("format"),
    offset: Number.isFinite(offset) && offset > 0 ? offset : 0,
  };
}

type FilterName = "types" | "classes" | "tags" | "owners" | "schemas" | "formats";

function Filter({ title, name, values, picked, onToggle, label, t }: { title: string; name: FilterName; values: Count[]; picked: string[]; onToggle: (name: FilterName, value: string) => void; label?: (value: string) => string; t: T }) {
  // A picked value stays listed even when nothing matches it any more, so it can be unpicked.
  const listed = [...values, ...picked.filter((v) => !values.some((c) => c.value === v)).map((value) => ({ value, count: 0 }))];
  if (listed.length === 0) return null;
  return (
    <fieldset className="filter">
      <legend className="visually-hidden">{title}</legend>
      <span className="filter-title" aria-hidden="true">
        {title}
      </span>
      {listed.map((c) => (
        <label key={c.value}>
          <input type="checkbox" checked={picked.includes(c.value)} onChange={() => onToggle(name, c.value)} />
          <span>{c.value === "" ? t("catalog.none") : label ? label(c.value) : c.value}</span>
          <span className="count">{c.count}</span>
        </label>
      ))}
    </fieldset>
  );
}

/** Catalogs and their schemas, with how many of the found objects each holds. */
function Tree({ schemas, picked, onPick, t }: { schemas: Count[]; picked: string[]; onPick: (schemas: string[]) => void; t: T }) {
  const all = [...schemas, ...picked.filter((p) => !schemas.some((s) => s.value === p)).map((value) => ({ value, count: 0 }))].sort((a, b) => a.value.localeCompare(b.value));
  const catalogs = [...new Set(all.map((s) => s.value.split(".")[0]))];
  if (catalogs.length === 0) return null;
  const item = (key: string, label: string, n: number, on: boolean, level: number, pick: string[]) => (
    <button key={key} type="button" className={"folder level-" + level} aria-pressed={on} title={key} onClick={() => onPick(on ? [] : pick)}>
      <Icon name={level === 1 ? "catalog" : "schema"} size={16} />
      <span>{label}</span>
      <span className="count">{n}</span>
    </button>
  );
  return (
    <div className="filter">
      <span className="filter-title">{t("catalog.tree")}</span>
      {catalogs.map((c) => {
        const own = all.filter((s) => s.value.startsWith(c + "."));
        const names = own.map((s) => s.value);
        return (
          <div key={c}>
            {item(c, c, own.reduce((n, s) => n + s.count, 0), names.length > 1 && names.every((n) => picked.includes(n)), 1, names)}
            {own.map((s) => item(s.value, s.value.slice(c.length + 1), s.count, picked.length === 1 && picked[0] === s.value, 2, [s.value]))}
          </div>
        );
      })}
    </div>
  );
}

function Card({ item, open, t, address, onOpen, onLook }: { item: CatalogItem; open: boolean; t: T; address: string; onOpen: (e: MouseEvent<HTMLAnchorElement>) => void; onLook: () => void }) {
  const cut = item.name.lastIndexOf(".") + 1;
  return (
    <article className={open ? "asset open" : "asset"} aria-label={item.name} onClick={(e) => !(e.target as HTMLElement).closest("a, button") && onLook()}>
      <KindTile type={item.type} format={item.format} />
      <div className="asset-body">
        <h2>
          <a href={address} onClick={onOpen}>
            <span className="path">{item.name.slice(0, cut)}</span>
            {item.name.slice(cut)}
          </a>
        </h2>
        <p className={item.comment ? "asset-text" : "asset-text muted"}>{item.comment || t("catalog.noText")}</p>
        <div className="asset-meta">
          <span>{item.format ? formatName(item.format, t) : kindName(item.type, t)}</span>
          <ClassBadge name={item.dataClass} />
          <Who name={item.owner} t={t} />
          <Tags tags={item.tags} />
        </div>
      </div>
      <div className="asset-side">
        <span className={item.readable ? "badge ok" : "badge warn"}>{item.readable ? t("catalog.readable") : t("catalog.notReadable")}</span>
        <button type="button" aria-pressed={open} aria-label={t("catalog.lookAt", { name: item.name })} onClick={onLook}>
          {t("catalog.look")}
        </button>
      </div>
    </article>
  );
}

/** What an object is, beside the list, without leaving it. */
function Look({ name, t, address, onOpen, onClose, onError }: { name: string; t: T; address: string; onOpen: (e: MouseEvent<HTMLAnchorElement>) => void; onClose: () => void; onError: (error: ApiError) => ReactNode }) {
  const [page, setPage] = useState<ObjectPage | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  useEffect(() => {
    let current = true;
    objectPage(name)
      .then((p) => current && setPage(p))
      .catch((e: unknown) => current && setError(e instanceof ApiError ? e : new ApiError(null)));
    const onKey = (e: globalThis.KeyboardEvent) => e.key === "Escape" && onClose();
    document.addEventListener("keydown", onKey);
    return () => {
      current = false;
      document.removeEventListener("keydown", onKey);
    };
  }, [name, onClose]);
  return (
    <aside className="look" aria-label={t("catalog.lookAt", { name })}>
      <div className="card-head">
        <span className="muted">{t("catalog.look")}</span>
        <button type="button" className="icon-only" aria-label={t("files.closePreview")} onClick={onClose}>
          <Icon name="close" size={14} />
        </button>
      </div>
      {error && onError(error)}
      {!page && !error && (
        <p role="status" className="loading">
          {t("object.loading")}
        </p>
      )}
      {page && (
        <>
          <div className="look-head">
            <KindTile type={page.type} format={page.format} />
            <div>
              <h2>{page.name.slice(page.name.lastIndexOf(".") + 1)}</h2>
              <span className="sub">{page.name}</span>
            </div>
          </div>
          <p className={page.comment ? "" : "muted"}>{page.comment || t("catalog.noText")}</p>
          <dl className="rail">
            <dt>{t("catalog.type")}</dt>
            <dd>{kindName(page.type, t)}</dd>
            <dt>{t("catalog.class")}</dt>
            <dd>
              <ClassBadge name={page.dataClass} />
            </dd>
            <dt>{t("catalog.owner")}</dt>
            <dd>
              <Who name={page.owner} t={t} />
            </dd>
            {Object.keys(page.tags).length > 0 && (
              <>
                <dt>{t("catalog.tags")}</dt>
                <dd>
                  <Tags tags={page.tags} />
                </dd>
              </>
            )}
            {page.file && (
              <>
                <dt>{t("file.name")}</dt>
                <dd>{page.file.fileName}</dd>
              </>
            )}
          </dl>
          {page.columns.length > 0 && (
            <>
              <h3>{t("object.columnsN", { n: page.columns.length })}</h3>
              <ul className="cols">
                {page.columns.slice(0, 12).map((c) => (
                  <li key={c.name}>
                    <span>{c.name}</span>
                    {c.masked ? <span className="badge warn">{t("object.masked")}</span> : <code>{c.type}</code>}
                  </li>
                ))}
              </ul>
            </>
          )}
          <div className="actions">
            <a className="button primary" href={address} onClick={onOpen}>
              {t("catalog.openPage")}
            </a>
            {page.actions.some((a) => a.action === "download" && a.allowed) && (
              <a className="button" href={fileAddress(page.name)} download>
                {t("files.download")}
              </a>
            )}
          </div>
        </>
      )}
    </aside>
  );
}

export function CatalogPageView({ t, onError, objectAddress, onOpen }: { t: T; onError: (error: ApiError) => ReactNode; objectAddress: (name: string) => string; onOpen: (event: MouseEvent<HTMLAnchorElement>, name: string) => void }) {
  const [query, setQuery] = useState<CatalogQuery>(() => queryFromAddress(window.location.search));
  const [page, setPage] = useState<CatalogPage | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [look, setLook] = useState<string | null>(null);
  const close = useCallback(() => setLook(null), []);

  useEffect(() => {
    // The search in the top bar changes the address and says so with the same event.
    const onPop = () => setQuery(queryFromAddress(window.location.search));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    let current = true;
    setLoading(true);
    setError(null);
    setLook(null);
    searchCatalog(query)
      .then((p) => {
        if (current) setPage(p);
      })
      .catch((e: unknown) => {
        if (!current) return;
        setPage(null);
        setError(e instanceof ApiError ? e : new ApiError(null));
      })
      .finally(() => {
        if (current) setLoading(false);
      });
    return () => {
      current = false;
    };
  }, [query]);

  const go = useCallback((next: CatalogQuery) => {
    const params = catalogParams(next).toString();
    window.history.pushState(null, "", window.location.pathname + (params ? "?" + params : ""));
    setQuery(next);
  }, []);

  const toggle = (name: FilterName, value: string) => {
    const now = query[name];
    go({ ...query, [name]: now.includes(value) ? now.filter((v) => v !== value) : [...now, value], offset: 0 });
  };
  const filtered = query.types.length + query.classes.length + query.tags.length + query.owners.length + query.schemas.length + query.formats.length > 0;

  return (
    <section aria-labelledby="page-title">
      <div className="page-head">
        <h1 id="page-title">{query.q ? t("catalog.titleFor", { q: query.q }) : t("catalog.title")}</h1>
        {page && <span className="total">{t("catalog.total", { total: page.total })}</span>}
      </div>
      {loading && !page && (
        <p role="status" className="loading">
          {t("catalog.loading")}
        </p>
      )}
      {error && onError(error)}
      {page && (
        <div className={look ? "catalog with-look" : "catalog"} aria-busy={loading}>
          <aside className="filters" aria-label={t("catalog.filters")}>
            <Tree schemas={page.schemas} picked={query.schemas} onPick={(schemas) => go({ ...query, schemas, offset: 0 })} t={t} />
            <Filter title={t("catalog.type")} name="types" values={page.types} picked={query.types} onToggle={toggle} label={(v) => kindName(v, t)} t={t} />
            {page.formats.length > 0 && <Filter title={t("files.kind")} name="formats" values={page.formats} picked={query.formats} onToggle={toggle} label={(v) => formatName(v, t)} t={t} />}
            <Filter title={t("catalog.class")} name="classes" values={page.classes} picked={query.classes} onToggle={toggle} t={t} />
            <Filter title={t("catalog.tag")} name="tags" values={page.tags} picked={query.tags} onToggle={toggle} t={t} />
            <Filter title={t("catalog.owner")} name="owners" values={page.owners} picked={query.owners} onToggle={toggle} t={t} />
            {filtered && (
              <button type="button" onClick={() => go({ ...query, types: [], classes: [], tags: [], owners: [], schemas: [], formats: [], offset: 0 })}>
                {t("catalog.reset")}
              </button>
            )}
          </aside>
          <div className="results">
            {page.total === 0 ? (
              <p className="empty">{t("catalog.empty")}</p>
            ) : (
              <>
                {page.items.map((item) => (
                  <Card key={item.name} item={item} open={look === item.name} t={t} address={objectAddress(item.name)} onOpen={(e) => onOpen(e, item.name)} onLook={() => setLook(look === item.name ? null : item.name)} />
                ))}
                {page.total > page.items.length && (
                  <p className="pager">
                    <button type="button" disabled={page.offset === 0} onClick={() => go({ ...query, offset: Math.max(0, page.offset - CATALOG_PAGE) })}>
                      {t("catalog.prev")}
                    </button>
                    <span>{t("catalog.range", { from: page.offset + 1, to: page.offset + page.items.length, total: page.total })}</span>
                    <button type="button" disabled={page.offset + page.items.length >= page.total} onClick={() => go({ ...query, offset: page.offset + CATALOG_PAGE })}>
                      {t("catalog.next")}
                    </button>
                  </p>
                )}
              </>
            )}
          </div>
          {look && <Look key={look} name={look} t={t} address={objectAddress(look)} onOpen={(e) => onOpen(e, look)} onClose={close} onError={onError} />}
        </div>
      )}
    </section>
  );
}
