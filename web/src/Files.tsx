// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type MouseEvent, type ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, type ListedFile, type UploadConfig, deleteFile, fileAddress, listFiles, uploadConfig } from "./api";
import { ClassBadge, KindTile, type T, Who, bytes, extension, formatName, when } from "./Bits";
import { FileTools } from "./FileTools";
import { Icon } from "./Icon";
import { Preview } from "./Preview";
import { Uploader } from "./Upload";

type Sort = "fileName" | "size" | "created";

function schemaOf(object: string): string {
  return object.slice(0, object.lastIndexOf("."));
}

function tally(values: string[]): [string, number][] {
  const m = new Map<string, number>();
  for (const v of values) m.set(v, (m.get(v) ?? 0) + 1);
  return [...m].sort((a, b) => a[0].localeCompare(b[0]));
}

/** A folder and everything below it. */
function inside(folder: string, picked: string): boolean {
  return picked === "" || folder === picked || folder.startsWith(picked + "/");
}

/** Every folder of a schema with the ones above it: "a/b" gives "a" and "a/b". */
function foldersOf(files: ListedFile[]): [string, number][] {
  const m = new Map<string, number>();
  for (const f of files) {
    const parts = f.folder === "" ? [] : f.folder.split("/");
    parts.forEach((_, i) => {
      const k = parts.slice(0, i + 1).join("/");
      m.set(k, (m.get(k) ?? 0) + 1);
    });
  }
  return [...m].sort((a, b) => a[0].localeCompare(b[0]));
}

/** How many files are drawn at once; the rest follow on request. */
const STEP = 200;

const GRID_KEY = "ostrog.files.grid";

/** Every uploaded file the person may see: by schema and type, with what they may do to each. */
export function FilesPage({ csrf, lang, uploading, t, objectAddress, onOpen, onGo, onError }: { csrf: string; lang: string; uploading: boolean; t: T; objectAddress: (name: string) => string; onOpen: (e: MouseEvent<HTMLAnchorElement>, name: string) => void; onGo: (name: string) => void; onError: (error: ApiError) => ReactNode }) {
  const [config, setConfig] = useState<UploadConfig | null>(null);
  const [files, setFiles] = useState<ListedFile[] | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [adding, setAdding] = useState(uploading);
  const [schema, setSchema] = useState(() => new URLSearchParams(window.location.search).get("schema") ?? "");
  const [folder, setFolder] = useState("");
  const [kind, setKind] = useState("");
  const [grid, setGrid] = useState(() => {
    try {
      return window.localStorage.getItem(GRID_KEY) === "1";
    } catch {
      return false;
    }
  });
  const show = (on: boolean) => {
    setGrid(on);
    try {
      window.localStorage.setItem(GRID_KEY, on ? "1" : "0");
    } catch {
      // Without storage the choice lasts as long as the page.
    }
  };
  const [text, setText] = useState("");
  const [sort, setSort] = useState<{ by: Sort; down: boolean }>({ by: "created", down: true });
  const [picked, setPicked] = useState<string[]>([]);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<{ deleted: number; waiting: number; failed: string[] } | null>(null);

  const load = useCallback(() => {
    listFiles()
      .then((list) => {
        setFiles(list);
        setPicked((now) => now.filter((o) => list.some((f) => f.object === o)));
      })
      .catch((e: unknown) => setError(e instanceof ApiError ? e : new ApiError(null)));
  }, []);
  useEffect(() => {
    uploadConfig()
      .then((c) => {
        setConfig(c);
        if (c.enabled) load();
      })
      .catch((e: unknown) => setError(e instanceof ApiError ? e : new ApiError(null)));
  }, [load]);

  const list = useMemo(() => {
    const q = text.trim().toLowerCase();
    const out = (files ?? []).filter((f) => (schema === "" || schemaOf(f.object) === schema) && inside(f.folder, folder) && (kind === "" || f.kind === kind) && (q === "" || (f.fileName + " " + f.object + " " + f.folder + " " + f.description).toLowerCase().includes(q)));
    out.sort((a, b) => (sort.by === "size" ? a.size - b.size : a[sort.by].localeCompare(b[sort.by], lang)) * (sort.down ? -1 : 1));
    return out;
  }, [files, schema, folder, kind, text, sort, lang]);

  const [upTo, setUpTo] = useState(STEP);
  useEffect(() => setUpTo(STEP), [schema, folder, kind, text]);
  const drawn = list.slice(0, upTo);
  const shown = (files ?? []).find((f) => f.object === open) ?? null;
  const place = (files ?? []).filter((f) => (schema === "" || schemaOf(f.object) === schema) && inside(f.folder, folder));
  const chosen = (files ?? []).filter((f) => picked.includes(f.object) && f.mayDelete);
  const removable = list.filter((f) => f.mayDelete);
  const remove = async () => {
    setBusy(true);
    const done = { deleted: 0, waiting: 0, failed: [] as string[] };
    for (const f of chosen) {
      try {
        if ((await deleteFile(csrf, f.object)) === null) done.waiting++;
        else done.deleted++;
      } catch {
        done.failed.push(f.fileName);
      }
    }
    setBusy(false);
    setAsking(false);
    setPicked([]);
    setOpen(null);
    setOutcome(done);
    load();
  };

  const head = (by: Sort, label: string) => (
    <th scope="col" aria-sort={sort.by === by ? (sort.down ? "descending" : "ascending") : undefined}>
      <button type="button" className="sort" onClick={() => setSort({ by, down: sort.by === by ? !sort.down : by !== "fileName" })}>
        {label}
        {sort.by === by && <span aria-hidden="true">{sort.down ? " ↓" : " ↑"}</span>}
      </button>
    </th>
  );
  const item = (inSchema: string, path: string, label: string, n: number, level: number) => (
    <button
      key={inSchema + ":" + path}
      type="button"
      className={"folder level-" + level}
      aria-pressed={schema === inSchema && folder === path}
      title={path || inSchema}
      onClick={() => {
        setSchema(inSchema);
        setFolder(path);
      }}
    >
      <Icon name={inSchema === "" ? "files" : path === "" ? "catalog" : "schema"} size={16} />
      <span>{label}</span>
      <span className="count">{n}</span>
    </button>
  );
  const tick = (f: ListedFile) =>
    f.mayDelete && <input type="checkbox" aria-label={t("files.pick", { file: f.fileName })} checked={picked.includes(f.object)} onChange={(e) => setPicked((now) => (e.target.checked ? [...now, f.object] : now.filter((o) => o !== f.object)))} />;
  const look = (f: ListedFile) => (
    <button type="button" aria-label={t("files.previewOf", { file: f.fileName })} aria-pressed={open === f.object} onClick={() => setOpen(open === f.object ? null : f.object)}>
      {t("files.preview")}
    </button>
  );

  return (
    <section aria-labelledby="page-title">
      <div className="page-head">
        <h1 id="page-title">{t("files.title")}</h1>
        {config?.enabled && (
          <button type="button" className="primary" aria-expanded={adding} onClick={() => setAdding(!adding)}>
            <Icon name={adding ? "close" : "upload"} size={16} />
            {t(adding ? "files.closeUpload" : "nav.upload")}
          </button>
        )}
      </div>
      {config && !config.enabled && <p>{t("upload.off")}</p>}
      {config?.enabled && adding && <Uploader key={schema + ":" + folder} csrf={csrf} config={config} schema={schema} folder={folder} folders={foldersOf(place).map(([f]) => f)} lang={lang} t={t} onAdded={load} onOpen={onGo} />}
      {error && onError(error)}
      {files === null && !error && config?.enabled !== false && (
        <p role="status" className="loading">
          {t("files.loading")}
        </p>
      )}
      {outcome && (
        <p role={outcome.failed.length > 0 ? "alert" : "status"}>
          {t("files.removed", { n: outcome.deleted })} {outcome.waiting > 0 && t("files.removedWaiting", { n: outcome.waiting })} {outcome.failed.length > 0 && t("files.removedFailed", { names: outcome.failed.join(", ") })}
        </p>
      )}
      {files && (
        <div className={shown ? "catalog with-look" : "catalog"}>
          <aside className="filters" aria-label={t("files.folders")}>
            <div className="filter">
              <span className="filter-title">{t("files.folders")}</span>
              {item("", "", t("files.all"), files.length, 1)}
              {tally(files.map((f) => schemaOf(f.object))).map(([s, n]) => (
                <div key={s}>
                  {item(s, "", s, n, 1)}
                  {foldersOf(files.filter((f) => schemaOf(f.object) === s)).map(([p, m]) => item(s, p, p.slice(p.lastIndexOf("/") + 1), m, Math.min(4, 1 + p.split("/").length)))}
                </div>
              ))}
            </div>
          </aside>
          <div className="results">
            <div className="chips" role="group" aria-label={t("files.kind")}>
              <button type="button" aria-pressed={kind === ""} onClick={() => setKind("")}>
                {t("files.anyKind")}
              </button>
              {tally(place.map((f) => f.kind)).map(([k, n]) => (
                <button key={k} type="button" aria-pressed={kind === k} onClick={() => setKind(kind === k ? "" : k)}>
                  {formatName(k, t)} {n}
                </button>
              ))}
            </div>
            <div className="toolbar">
              <input type="search" aria-label={t("files.search")} placeholder={t("files.search")} value={text} onChange={(e) => setText(e.target.value)} />
              <span className="total">{t("files.total", { n: list.length, size: bytes(list.reduce((s, f) => s + f.size, 0), lang) })}</span>
              {chosen.length > 0 && !asking && (
                <button type="button" className="danger" onClick={() => setAsking(true)}>
                  {t("files.removePicked", { n: chosen.length })}
                </button>
              )}
              <div className="switch" role="group" aria-label={t("files.view")}>
                <button type="button" aria-pressed={!grid} aria-label={t("files.asList")} onClick={() => show(false)}>
                  <Icon name="list" size={16} />
                </button>
                <button type="button" aria-pressed={grid} aria-label={t("files.asGrid")} onClick={() => show(true)}>
                  <Icon name="grid" size={16} />
                </button>
              </div>
            </div>
            {asking && chosen.length > 0 && (
              <div className="confirm">
                <p>{t("files.removeAsk", { n: chosen.length })}</p>
                {chosen.some((f) => f.deleteWaits) && <p>{t("files.removeAskWaits", { n: chosen.filter((f) => f.deleteWaits).length })}</p>}
                <div className="actions">
                  <button type="button" className="danger solid" disabled={busy} onClick={remove}>
                    {t("file.deleteConfirm")}
                  </button>
                  <button type="button" disabled={busy} onClick={() => setAsking(false)}>
                    {t("file.deleteCancel")}
                  </button>
                </div>
              </div>
            )}
            {list.length === 0 ? (
              <p className="empty">{t(files.length === 0 ? "files.empty" : "files.noMatch")}</p>
            ) : grid ? (
              <div className="grid">
                {drawn.map((f) => (
                  <article key={f.object} className={open === f.object ? "file-card open" : "file-card"} aria-label={f.fileName}>
                    {tick(f)}
                    <KindTile type="file" format={f.kind} size={52} />
                    <a href={objectAddress(f.object)} onClick={(e) => onOpen(e, f.object)}>
                      {f.fileName}
                    </a>
                    <span className="sub">
                      {extension(f.fileName).toUpperCase()}, {bytes(f.size, lang)}
                    </span>
                    <ClassBadge name={f.dataClass} />
                    {look(f)}
                  </article>
                ))}
              </div>
            ) : (
              <table className="files">
                <thead>
                  <tr>
                    <th scope="col" className="narrow">
                      {removable.length > 0 && <input type="checkbox" aria-label={t("files.pickAll")} checked={removable.every((f) => picked.includes(f.object))} onChange={(e) => setPicked(e.target.checked ? removable.map((f) => f.object) : [])} />}
                    </th>
                    {head("fileName", t("file.name"))}
                    <th scope="col">{t("catalog.class")}</th>
                    {!shown && head("size", t("file.size"))}
                    {!shown && <th scope="col">{t("catalog.owner")}</th>}
                    {!shown && head("created", t("files.added"))}
                    <th scope="col">{t("deleted.action")}</th>
                  </tr>
                </thead>
                <tbody>
                  {drawn.map((f) => (
                    <tr key={f.object}>
                      <td className="narrow">{tick(f)}</td>
                      <th scope="row">
                        <span className="file-name">
                          <KindTile type="file" format={f.kind} size={28} />
                          <span>
                            <a href={objectAddress(f.object)} onClick={(e) => onOpen(e, f.object)}>
                              {f.fileName}
                            </a>{" "}
                            {f.source && <span className="badge">S3</span>}
                            <span className="sub">{f.description || (f.folder ? f.folder + "/" : f.object)}</span>
                          </span>
                        </span>
                      </th>
                      <td>
                        <ClassBadge name={f.dataClass} />
                      </td>
                      {!shown && <td className="nowrap">{bytes(f.size, lang)}</td>}
                      {!shown && (
                        <td>
                          <Who name={f.ownedBy} t={t} />
                        </td>
                      )}
                      {!shown && <td>{when(f.created, lang)}</td>}
                      <td>
                        <span className="row-actions">
                          {look(f)}
                          {f.readable && !shown && (
                            <a className="button" href={fileAddress(f.object)} download aria-label={t("files.downloadOf", { file: f.fileName })}>
                              {t("files.download")}
                            </a>
                          )}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {list.length > drawn.length && (
              <p className="pager">
                <button type="button" onClick={() => setUpTo(upTo + STEP)}>
                  {t("files.more", { n: list.length - drawn.length })}
                </button>
              </p>
            )}
          </div>
          {shown && (
            <aside className="look" aria-label={t("files.previewOf", { file: shown.fileName })}>
              <div className="card-head">
                <span className="look-head">
                  <KindTile type="file" format={shown.kind} />
                  <span>
                    <h2>{shown.fileName}</h2>
                    <span className="sub">{shown.object}</span>
                  </span>
                </span>
                <button type="button" className="icon-only" aria-label={t("files.closePreview")} onClick={() => setOpen(null)}>
                  <Icon name="close" size={14} />
                </button>
              </div>
              {shown.readable ? <Preview key={shown.object + shown.version} object={shown.object} t={t} auto /> : <p className="empty">{t("file.noDownload")}</p>}
              <dl className="rail">
                <dt>{t("catalog.class")}</dt>
                <dd>
                  <ClassBadge name={shown.dataClass} />
                </dd>
                <dt>{t("catalog.owner")}</dt>
                <dd>
                  <Who name={shown.ownedBy} t={t} />
                </dd>
                {shown.source && (
                  <>
                    <dt>{t("files.source")}</dt>
                    <dd>
                      <span className="badge">S3</span> {shown.source}
                      <span className="sub">{t("files.sourceHint")}</span>
                    </dd>
                  </>
                )}
              </dl>
              {shown.readable && (
                <p>
                  <a className="button primary" href={fileAddress(shown.object)} download aria-label={t("files.downloadOf", { file: shown.fileName })}>
                    {t("files.download")}
                  </a>
                </p>
              )}
              {!shown.source && <FileTools key={shown.object} object={shown.object} folder={shown.folder} version={shown.version} mayEdit={shown.mayEdit} readable={shown.readable} csrf={csrf} lang={lang} t={t} onDone={load} />}
            </aside>
          )}
        </div>
      )}
    </section>
  );
}
