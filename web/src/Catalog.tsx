// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type MouseEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { ApiError, CATALOG_PAGE, type CatalogPage, type CatalogQuery, type Count, catalogParams, searchCatalog } from "./api";
import { Tags } from "./Bits";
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
    offset: Number.isFinite(offset) && offset > 0 ? offset : 0,
  };
}

type FilterName = "types" | "classes" | "tags" | "owners";

function Filter({ title, name, values, picked, onToggle, t }: { title: string; name: FilterName; values: Count[]; picked: string[]; onToggle: (name: FilterName, value: string) => void; t: T }) {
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
          <span>{c.value === "" ? t("catalog.none") : c.value}</span>
          <span className="count">{c.count}</span>
        </label>
      ))}
    </fieldset>
  );
}

export function CatalogPageView({ t, onError, objectAddress, onOpen }: { t: T; onError: (error: ApiError) => ReactNode; objectAddress: (name: string) => string; onOpen: (event: MouseEvent<HTMLAnchorElement>, name: string) => void }) {
  const [query, setQuery] = useState<CatalogQuery>(() => queryFromAddress(window.location.search));
  const [text, setText] = useState(query.q);
  const [page, setPage] = useState<CatalogPage | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const onPop = () => {
      const q = queryFromAddress(window.location.search);
      setQuery(q);
      setText(q.q);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    let current = true;
    setLoading(true);
    setError(null);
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
  const submit = (event: FormEvent) => {
    event.preventDefault();
    go({ ...query, q: text.trim(), offset: 0 });
  };
  const filtered = query.types.length + query.classes.length + query.tags.length + query.owners.length > 0;

  return (
    <section aria-labelledby="page-title">
      <h1 id="page-title">{t("catalog.title")}</h1>
      <form className="search" role="search" onSubmit={submit}>
        <label>
          <span className="visually-hidden">{t("catalog.search")}</span>
          <Icon name="search" />
          <input type="search" value={text} maxLength={200} placeholder={t("catalog.search")} onChange={(e) => setText(e.target.value)} />
        </label>
        <button type="submit">{t("catalog.find")}</button>
      </form>
      {loading && (
        <p role="status" className="loading">
          {t("catalog.loading")}
        </p>
      )}
      {error && onError(error)}
      {page && (
        <div className="catalog">
          <aside className="filters" aria-label={t("catalog.filters")}>
            <Filter title={t("catalog.type")} name="types" values={page.types} picked={query.types} onToggle={toggle} t={t} />
            <Filter title={t("catalog.class")} name="classes" values={page.classes} picked={query.classes} onToggle={toggle} t={t} />
            <Filter title={t("catalog.tag")} name="tags" values={page.tags} picked={query.tags} onToggle={toggle} t={t} />
            <Filter title={t("catalog.owner")} name="owners" values={page.owners} picked={query.owners} onToggle={toggle} t={t} />
            {filtered && (
              <button type="button" onClick={() => go({ ...query, types: [], classes: [], tags: [], owners: [], offset: 0 })}>
                {t("catalog.reset")}
              </button>
            )}
          </aside>
          <div className="results">
            <p className="total">{t("catalog.total", { total: page.total })}</p>
            {page.total === 0 ? (
              <p className="empty">{t("catalog.empty")}</p>
            ) : (
              <>
                <table>
                  <thead>
                    <tr>
                      <th scope="col">{t("catalog.name")}</th>
                      <th scope="col">{t("catalog.type")}</th>
                      <th scope="col">{t("catalog.class")}</th>
                      <th scope="col">{t("catalog.owner")}</th>
                      <th scope="col">{t("catalog.tags")}</th>
                      <th scope="col">{t("catalog.description")}</th>
                      <th scope="col">{t("catalog.access")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((item) => (
                      <tr key={item.name}>
                        <th scope="row">
                          <a href={objectAddress(item.name)} onClick={(e) => onOpen(e, item.name)}>
                            {item.name}
                          </a>
                        </th>
                        <td>{item.type || t("catalog.none")}</td>
                        <td>{item.dataClass && <span className="badge class">{item.dataClass}</span>}</td>
                        <td>{item.owner || t("catalog.none")}</td>
                        <td>
                          <Tags tags={item.tags} />
                        </td>
                        <td>{item.comment}</td>
                        <td>
                          <span className={item.readable ? "badge ok" : "badge warn"}>{item.readable ? t("catalog.readable") : t("catalog.notReadable")}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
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
        </div>
      )}
    </section>
  );
}
