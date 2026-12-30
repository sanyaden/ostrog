// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type DragEvent, type FormEvent, useRef, useState } from "react";
import { ApiError, type UploadConfig, uploadFile } from "./api";
import { type T, bytes } from "./Bits";
import { Icon } from "./Icon";

type State = "waiting" | "sending" | "done" | "forbidden" | "tooLarge" | "exists" | "invalid" | "failed";
interface Item {
  id: number;
  file: File;
  name: string;
  state: State;
  /** Where the service put it. */
  object: string;
  status: number | null;
}

const NOTES: Record<number, State> = { 403: "forbidden", 413: "tooLarge", 409: "exists", 400: "invalid" };

/** Adds files to a schema, one request each, so one refused file does not hold back the others. */
export function Uploader({ csrf, config, schema: initial, folder: initialFolder = "", folders = [], lang, t, onAdded, onOpen }: { csrf: string; config: UploadConfig; schema: string; folder?: string; folders?: string[]; lang: string; t: T; onAdded: () => void; onOpen: (object: string) => void }) {
  const [schema, setSchema] = useState(config.schemas.includes(initial) ? initial : (config.schemas[0] ?? ""));
  const [dataClass, setDataClass] = useState("");
  const [description, setDescription] = useState("");
  const [folder, setFolder] = useState(initialFolder);
  const [items, setItems] = useState<Item[]>([]);
  const [busy, setBusy] = useState(false);
  const [over, setOver] = useState(false);
  const next = useRef(1);

  const add = (files: FileList | File[] | null) => {
    if (!files) return;
    const added = Array.from(files, (file): Item => ({ id: next.current++, file, name: "", state: "waiting", object: "", status: null }));
    setItems((now) => [...now.filter((i) => i.state !== "done"), ...added]);
  };
  const drop = (event: DragEvent) => {
    event.preventDefault();
    setOver(false);
    if (!busy) add(event.dataTransfer.files);
  };
  const change = (id: number, what: Partial<Item>) => setItems((now) => now.map((i) => (i.id === id ? { ...i, ...what } : i)));
  const pending = items.filter((i) => i.state !== "done");

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    let any = false;
    for (const item of pending) {
      change(item.id, { state: "sending" });
      try {
        const f = await uploadFile(csrf, { schema, name: item.name.trim(), dataClass, description: description.trim(), folder: folder.trim() }, item.file);
        change(item.id, { state: "done", object: f.object });
        any = true;
      } catch (e: unknown) {
        const status = e instanceof ApiError ? e.status : null;
        change(item.id, { state: (status !== null && NOTES[status]) || "failed", status });
      }
    }
    setBusy(false);
    if (any) onAdded();
  };

  if (config.schemas.length === 0) return <p className="empty">{t("upload.noSchema")}</p>;
  return (
    <form className="stack-form wide" aria-label={t("upload.title")} onSubmit={submit}>
      <label className={over ? "drop over" : "drop"} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={drop}>
        <span>{t("upload.file")}</span>
        <Icon name="upload" size={24} />
        <span className="hint">{t("upload.intro", { types: config.extensions.join(", "), mb: Math.floor(config.maxBytes / (1024 * 1024)) || 1 })}</span>
        <input type="file" multiple disabled={busy} onChange={(e) => { add(e.target.files); e.target.value = ""; }} />
      </label>
      <div className="fields">
        <label>
          <span>{t("desc.schema")}</span>
          <select value={schema} disabled={busy} onChange={(e) => setSchema(e.target.value)}>
            {config.schemas.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>{t("files.folder")}</span>
          <input type="text" list="upload-folders" value={folder} disabled={busy} maxLength={300} placeholder={t("files.folderHint")} onChange={(e) => setFolder(e.target.value)} />
          <datalist id="upload-folders">
            {folders.map((f) => (
              <option key={f} value={f} />
            ))}
          </datalist>
        </label>
        <label>
          <span>{t("upload.class")}</span>
          <select value={dataClass} disabled={busy} onChange={(e) => setDataClass(e.target.value)}>
            <option value="">{t("upload.classDefault")}</option>
            {config.classes.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>{t("edit.description")}</span>
          <input type="text" value={description} disabled={busy} maxLength={1000} onChange={(e) => setDescription(e.target.value)} />
        </label>
      </div>
      {items.length > 0 && (
        <ul className="queue" aria-label={t("upload.queue")}>
          {items.map((i) => (
            <li key={i.id}>
              <span className="queue-name">
                {i.file.name} <span className="hint">{bytes(i.file.size, lang)}</span>
              </span>
              {i.state === "done" ? (
                <span role="status">
                  {t("upload.done")}{" "}
                  <button type="button" className="link" onClick={() => onOpen(i.object)}>
                    {i.object}
                  </button>
                </span>
              ) : (
                <>
                  <input type="text" aria-label={t("upload.nameOf", { file: i.file.name })} placeholder={t("upload.name")} value={i.name} maxLength={100} disabled={busy} onChange={(e) => change(i.id, { name: e.target.value })} />
                  <button type="button" className="icon-only" aria-label={t("upload.drop", { file: i.file.name })} disabled={busy} onClick={() => setItems((now) => now.filter((x) => x.id !== i.id))}>
                    <Icon name="close" size={14} />
                  </button>
                </>
              )}
              {i.state === "sending" && <span className="hint">{t("upload.sending")}</span>}
              {(i.state === "forbidden" || i.state === "tooLarge" || i.state === "exists" || i.state === "invalid") && <p role="alert">{t(`upload.note.${i.state}`)}</p>}
              {i.state === "failed" && <p role="alert">{i.status === null ? t("error.unreachable") : t("error.status", { status: i.status })}</p>}
            </li>
          ))}
        </ul>
      )}
      <button type="submit" disabled={busy || pending.length === 0}>
        {pending.length > 1 ? t("upload.sendMany", { n: pending.length }) : t("upload.send")}
      </button>
    </form>
  );
}
