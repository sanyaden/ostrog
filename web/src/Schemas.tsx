// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type MouseEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { AccessPanel } from "./Access";
import { ApiError, type CatalogPage, type Schema, type SchemaList, changeSchema, createSchema, listSchemas, searchCatalog, unsorted } from "./api";
import { ClassBadge, KindTile, type T, Who, kindName } from "./Bits";
import { Icon } from "./Icon";

type Go = (event: MouseEvent<HTMLAnchorElement>, to: string) => void;
type Note = "invalid" | "refused" | "exists" | "catalog" | "unavailable";
const NOTES: Record<number, Note> = { 400: "invalid", 403: "refused", 409: "exists", 502: "catalog", 503: "unavailable" };
const asError = (e: unknown) => (e instanceof ApiError ? e : new ApiError(null));

function ClassPick({ classes, max, value, disabled, label, onChange }: { classes: string[]; max: string; value: string; disabled?: boolean; label: string; onChange: (c: string) => void }) {
  const upTo = max ? classes.slice(0, classes.indexOf(max) + 1) : classes;
  return (
    <select aria-label={label} value={value} disabled={disabled} required onChange={(e) => onChange(e.target.value)}>
      <option value="" disabled>
        {label}
      </option>
      {upTo.map((c) => (
        <option key={c} value={c}>
          {c}
        </option>
      ))}
    </select>
  );
}

/** Where the objects come from, when it is not Unity Catalog. */
function Source({ of }: { of: string }) {
  return of === "trino" ? <span className="badge">Trino</span> : of === "s3" ? <span className="badge">S3</span> : null;
}

function NewSchema({ list, csrf, t, onMade }: { list: SchemaList; csrf: string; t: T; onMade: (name: string) => void }) {
  const [catalog, setCatalog] = useState(list.createIn[0] ?? "");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [dataClass, setDataClass] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<Note | null>(null);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setNote(null);
    createSchema(csrf, { catalog, name: name.trim(), description: description.trim(), dataClass })
      .then((s) => onMade(s.name))
      .catch((e: unknown) => setNote(NOTES[asError(e).status ?? 503] ?? "unavailable"))
      .finally(() => setBusy(false));
  };
  return (
    <form className="stack-form wide" aria-label={t("schemas.new")} onSubmit={submit}>
      <div className="fields">
        <label>
          <span>{t("schemas.catalog")}</span>
          <select value={catalog} onChange={(e) => setCatalog(e.target.value)}>
            {list.createIn.map((c) => (
              <option key={c}>{c}</option>
            ))}
          </select>
        </label>
        <label>
          <span>{t("schemas.name")}</span>
          <input type="text" required value={name} maxLength={100} pattern="[a-z0-9_][a-z0-9_\-]*" placeholder="marketing" onChange={(e) => setName(e.target.value)} />
        </label>
        <label>
          <span>{t("schemas.class")}</span>
          <ClassPick classes={list.classes} max="" value={dataClass} label={t("schemas.pickClass")} onChange={setDataClass} />
        </label>
      </div>
      <label>
        <span>{t("catalog.description")}</span>
        <input type="text" value={description} maxLength={1000} onChange={(e) => setDescription(e.target.value)} />
      </label>
      <p className="hint">{t("schemas.newHint")}</p>
      {note && <p role="alert">{t(`schemas.note.${note}`)}</p>}
      <button type="submit" disabled={busy || dataClass === ""}>
        {t("schemas.make")}
      </button>
    </form>
  );
}

/** Every schema the person may know of, empty ones included, by catalog. */
export function SchemasPage({ csrf, base, t, go, onGo, onError }: { csrf: string; base: string; t: T; go: Go; onGo: (to: string) => void; onError: (error: ApiError) => ReactNode }) {
  const [list, setList] = useState<SchemaList | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [adding, setAdding] = useState(false);
  const [text, setText] = useState("");
  useEffect(() => {
    listSchemas()
      .then(setList)
      .catch((e: unknown) => setError(asError(e)));
  }, []);
  const q = text.trim().toLowerCase();
  const found = (list?.schemas ?? []).filter((s) => (s.name + " " + s.description).toLowerCase().includes(q));
  const catalogs = [...new Set(found.map((s) => s.name.split(".")[0]))];
  const waiting = (list?.schemas ?? []).reduce((n, s) => n + s.unsorted, 0);
  return (
    <section aria-labelledby="page-title">
      <div className="page-head">
        <h1 id="page-title">{t("schemas.title")}</h1>
        {list && list.createIn.length > 0 && (
          <button type="button" className="primary" aria-expanded={adding} onClick={() => setAdding(!adding)}>
            <Icon name={adding ? "close" : "schema"} size={16} />
            {t(adding ? "file.deleteCancel" : "schemas.new")}
          </button>
        )}
      </div>
      {error && onError(error)}
      {!list && !error && (
        <p role="status" className="loading">
          {t("schemas.loading")}
        </p>
      )}
      {list && adding && <NewSchema list={list} csrf={csrf} t={t} onMade={(name) => onGo("schemas/" + encodeURIComponent(name))} />}
      {list && waiting > 0 && (
        <p className="notice">
          <Icon name="inbox" size={16} />
          <span>{t("schemas.waiting", { n: waiting })}</span>
          <a href={base + "unsorted"} onClick={(e) => go(e, "unsorted")}>
            {t("nav.unsorted")}
          </a>
        </p>
      )}
      {list && (
        <div className="toolbar">
          <input type="search" aria-label={t("schemas.search")} placeholder={t("schemas.search")} value={text} onChange={(e) => setText(e.target.value)} />
          <span className="total">{t("schemas.total", { n: found.length })}</span>
        </div>
      )}
      {catalogs.map((c) => (
        <section key={c} aria-label={c}>
          <h2 className="kind">
            <Icon name="catalog" size={16} /> {c}
          </h2>
          <div className="grid wide">
            {found
              .filter((s) => s.name.split(".")[0] === c)
              .map((s) => (
                <article key={s.name} className="card" aria-label={s.name}>
                  <div className="card-head">
                    <h3>
                      <a href={base + "schemas/" + encodeURIComponent(s.name)} onClick={(e) => go(e, "schemas/" + encodeURIComponent(s.name))}>
                        {s.name.slice(c.length + 1)}
                      </a>
                    </h3>
                    {s.dataClass ? <ClassBadge name={s.dataClass} /> : <span className="badge warn">{t("schemas.noClass")}</span>}
                  </div>
                  <p className={s.description ? "asset-text" : "asset-text muted"}>{s.description || t("catalog.noText")}</p>
                  <div className="asset-meta">
                    {Object.entries(s.objects).map(([k, n]) => (
                      <span key={k} className="kind" title={kindName(k, t)}>
                        <KindTile type={k} size={28} /> {n}
                      </span>
                    ))}
                    {s.total === 0 && <span className="muted">{t("schemas.empty")}</span>}
                    {s.unsorted > 0 && <span className="badge warn">{t("schemas.unsortedN", { n: s.unsorted })}</span>}
                  </div>
                </article>
              ))}
          </div>
        </section>
      ))}
      {list && found.length === 0 && <p className="empty">{t("schemas.none")}</p>}
    </section>
  );
}

/** One schema: what it is for, what it holds, and who may do what in it. */
export function SchemaPage({ name, csrf, base, t, go, onError }: { name: string; csrf: string; base: string; t: T; go: Go; onError: (error: ApiError) => ReactNode }) {
  const [all, setAll] = useState<SchemaList | null>(null);
  const [held, setHeld] = useState<CatalogPage | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [text, setText] = useState<string | null>(null);
  const [picked, setPicked] = useState("");
  const [note, setNote] = useState<Note | "saved" | null>(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => {
    listSchemas()
      .then(setAll)
      .catch((e: unknown) => setError(asError(e)));
    searchCatalog({ q: "", types: [], classes: [], tags: [], owners: [], schemas: [name], formats: [], offset: 0 })
      .then(setHeld)
      .catch((e: unknown) => setError(asError(e)));
  }, [name]);
  useEffect(load, [load]);
  const s: Schema | undefined = all?.schemas.find((x) => x.name === name);
  const save = (change: { description?: string; dataClass?: string }) => {
    setBusy(true);
    setNote(null);
    changeSchema(csrf, name, change)
      .then(() => {
        setNote("saved");
        setText(null);
        setPicked("");
        load();
      })
      .catch((e: unknown) => setNote(NOTES[asError(e).status ?? 503] ?? "unavailable"))
      .finally(() => setBusy(false));
  };
  const link = (to: string, label: ReactNode, className?: string) => (
    <a className={className} href={base + to} onClick={(e) => go(e, to)}>
      {label}
    </a>
  );
  return (
    <section aria-labelledby="page-title">
      <nav className="crumbs" aria-label={t("object.crumbs")}>
        {link("schemas", t("schemas.title"))}
        <span className="muted">{name.split(".")[0]}</span>
      </nav>
      <header className="object-head">
        <span className="tile tile-52 kind-volume" aria-hidden="true">
          <Icon name="schema" size={26} />
        </span>
        <div className="grow">
          <h1 id="page-title">{name}</h1>
          {s && (
            <div className="asset-meta">
              {s.dataClass ? <ClassBadge name={s.dataClass} /> : <span className="badge warn">{t("schemas.noClass")}</span>}
              <Who name={s.owner} t={t} />
              <span className="muted">{t("catalog.total", { total: s.total })}</span>
              <Source of={s.source} />
            </div>
          )}
        </div>
        {s && (
          <div className="actions">
            {s.mayAddFiles && link("files?schema=" + encodeURIComponent(name), t("nav.upload"), "button")}
            {link("catalog?schema=" + encodeURIComponent(name), t("schemas.inCatalog"), "button")}
          </div>
        )}
      </header>
      {error && onError(error)}
      {all && !s && <p role="alert">{t("schemas.missing")}</p>}
      {note && <p role={note === "saved" ? "status" : "alert"}>{t(note === "saved" ? "rights.saved" : `schemas.note.${note}`)}</p>}
      {s && all && (
        <div className="two">
          <div className="main-col">
            <section className="card" aria-labelledby="schema-text">
              <div className="card-head">
                <h2 id="schema-text">{t("catalog.description")}</h2>
                {s.mayDescribe && text === null && (
                  <button type="button" onClick={() => setText(s.description)}>
                    {t("object.edit")}
                  </button>
                )}
              </div>
              {text === null ? (
                <p className={s.description ? "prose" : "muted"}>{s.description || t("catalog.noText")}</p>
              ) : (
                <form
                  className="stack-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    save({ description: text.trim() });
                  }}
                >
                  <textarea aria-label={t("catalog.description")} rows={3} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)} />
                  <div className="actions">
                    <button type="submit" disabled={busy}>
                      {t("edit.save")}
                    </button>
                    <button type="button" onClick={() => setText(null)}>
                      {t("file.deleteCancel")}
                    </button>
                  </div>
                </form>
              )}
            </section>
            <section className="card" aria-labelledby="schema-objects">
              <div className="card-head">
                <h2 id="schema-objects">{t("schemas.objects")}</h2>
              </div>
              {held?.total === 0 && <p className="muted">{t("schemas.empty")}</p>}
              <ul className="rows">
                {held?.items.map((i) => (
                  <li key={i.name}>
                    <KindTile type={i.type} format={i.format} size={28} />
                    <span className="grow">
                      {link("catalog/" + encodeURIComponent(i.name), i.name.slice(name.length + 1))}
                      {i.comment && <span className="sub one-line">{i.comment}</span>}
                    </span>
                    <ClassBadge name={i.dataClass} />
                  </li>
                ))}
              </ul>
              {held && held.total > held.items.length && link("catalog?schema=" + encodeURIComponent(name), t("home.all", { n: held.total }))}
            </section>
            <AccessPanel name={name} csrf={csrf} t={t} onError={onError} />
          </div>
          <aside className="card rail-card" aria-label={t("object.facts")}>
            <dl className="rail">
              <dt>{t("schemas.class")}</dt>
              <dd>
                {s.dataClass ? <ClassBadge name={s.dataClass} /> : <span className="muted">{t("schemas.closed")}</span>}
                {s.maxClass && <span className="sub">{t("object.class.max", { max: s.maxClass })}</span>}
              </dd>
            </dl>
            {s.mayClassify && (
              <form
                className="one-field"
                onSubmit={(e) => {
                  e.preventDefault();
                  save({ dataClass: picked });
                }}
              >
                <ClassPick classes={all.classes} max={s.maxClass} value={picked} label={t("schemas.pickClass")} disabled={busy} onChange={setPicked} />
                <button type="submit" disabled={busy || picked === "" || picked === s.dataClass}>
                  {t("schemas.setClass")}
                </button>
              </form>
            )}
            <p className="hint">{t("schemas.classHint")}</p>
          </aside>
        </div>
      )}
    </section>
  );
}

/** What the discovery found and left closed. A class for the schema opens it. */
export function UnsortedPage({ csrf, base, t, go, onError }: { csrf: string; base: string; t: T; go: Go; onError: (error: ApiError) => ReactNode }) {
  const [list, setList] = useState<Awaited<ReturnType<typeof unsorted>> | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [pick, setPick] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [note, setNote] = useState<Note | null>(null);
  const load = useCallback(() => {
    unsorted()
      .then(setList)
      .catch((e: unknown) => setError(asError(e)));
  }, []);
  useEffect(load, [load]);
  const open = (schema: string) => {
    setBusy(schema);
    setDone(null);
    setNote(null);
    changeSchema(csrf, schema, { dataClass: pick[schema] })
      .then(() => {
        setDone(schema);
        load();
      })
      .catch((e: unknown) => setNote(NOTES[asError(e).status ?? 503] ?? "unavailable"))
      .finally(() => setBusy(null));
  };
  return (
    <section aria-labelledby="page-title">
      <h1 id="page-title">{t("nav.unsorted")}</h1>
      <p>{t("unsorted.intro")}</p>
      {error && onError(error)}
      {done && (
        <p role="status">
          {t("unsorted.done")}{" "}
          <a href={base + "schemas/" + encodeURIComponent(done)} onClick={(e) => go(e, "schemas/" + encodeURIComponent(done))}>
            {done}
          </a>
        </p>
      )}
      {note && <p role="alert">{t(`schemas.note.${note}`)}</p>}
      {list?.groups.length === 0 && <p className="empty">{t("unsorted.empty")}</p>}
      {list && !list.mayClassify && list.groups.length > 0 && <p className="hint">{t("unsorted.security")}</p>}
      <div className="main-col">
        {list?.groups.map((g) => (
          <section key={g.schema} className="card" aria-label={g.schema}>
            <div className="card-head">
              <h2>
                {g.schema} <span className="count">{g.objects.length}</span> <Source of={g.source} />
              </h2>
              {list.mayClassify && (
                <form
                  className="one-field"
                  onSubmit={(e) => {
                    e.preventDefault();
                    open(g.schema);
                  }}
                >
                  <ClassPick classes={list.classes} max={g.maxClass} value={pick[g.schema] ?? ""} label={t("schemas.pickClass")} disabled={busy !== null} onChange={(c) => setPick({ ...pick, [g.schema]: c })} />
                  <button type="submit" disabled={busy !== null || !pick[g.schema]}>
                    {t(busy === g.schema ? "unsorted.opening" : "unsorted.open")}
                  </button>
                </form>
              )}
            </div>
            <div className="asset-meta">
              {g.objects.slice(0, 24).map((o) => (
                <span key={o.name} className="kind" title={o.comment || kindName(o.type, t)}>
                  <KindTile type={o.type} format={o.format} size={28} /> {o.title || o.name.slice(g.schema.length + 1)}
                </span>
              ))}
              {g.objects.length > 24 && <span className="muted">+{g.objects.length - 24}</span>}
            </div>
          </section>
        ))}
      </div>
    </section>
  );
}
