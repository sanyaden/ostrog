// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type MouseEvent, type ReactNode, useEffect, useState } from "react";
import { ApiError, type UploadConfig, type UploadedFile, uploadConfig, uploadFile } from "./api";
import type { Key } from "./i18n";

type T = (key: Key, vars?: Record<string, string | number>) => string;
type Note = "forbidden" | "tooLarge" | "exists" | "invalid";

/** Adds a file to a schema. The service decides whether this person may, and with which class. */
export function UploadPage({ csrf, t, objectAddress, onOpen, onError }: { csrf: string; t: T; objectAddress: (name: string) => string; onOpen: (e: MouseEvent<HTMLAnchorElement>, name: string) => void; onError: (error: ApiError) => ReactNode }) {
  const [config, setConfig] = useState<UploadConfig | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [schema, setSchema] = useState("");
  const [name, setName] = useState("");
  const [dataClass, setDataClass] = useState("");
  const [description, setDescription] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<Note | null>(null);
  const [done, setDone] = useState<UploadedFile | null>(null);

  useEffect(() => {
    uploadConfig()
      .then(setConfig)
      .catch((e: unknown) => setError(e instanceof ApiError ? e : new ApiError(null)));
  }, []);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!file) return;
    setBusy(true);
    setNote(null);
    setDone(null);
    setError(null);
    uploadFile(csrf, { schema: schema.trim(), name: name.trim(), dataClass, description }, file)
      .then(setDone)
      .catch((e: unknown) => {
        const err = e instanceof ApiError ? e : new ApiError(null);
        if (err.status === 403) setNote("forbidden");
        else if (err.status === 413) setNote("tooLarge");
        else if (err.status === 409) setNote("exists");
        else if (err.status === 400) setNote("invalid");
        else setError(err);
      })
      .finally(() => setBusy(false));
  };

  return (
    <section aria-labelledby="page-title">
      <h1 id="page-title">{t("upload.title")}</h1>
      {config === null && !error && (
        <p role="status" className="loading">
          {t("upload.loading")}
        </p>
      )}
      {config && !config.enabled && <p>{t("upload.off")}</p>}
      {config?.enabled && (
        <>
          <p>{t("upload.intro", { types: config.extensions.join(", "), mb: Math.floor(config.maxBytes / (1024 * 1024)) || 1 })}</p>
          <form className="stack-form" onSubmit={submit}>
            <label>
              <span>{t("desc.schema")}</span>
              <input type="text" value={schema} required placeholder="catalog.schema" onChange={(e) => setSchema(e.target.value)} />
            </label>
            <label>
              <span>{t("upload.file")}</span>
              <input type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </label>
            <label>
              <span>{t("upload.name")}</span>
              <input type="text" value={name} maxLength={100} onChange={(e) => setName(e.target.value)} />
            </label>
            <label>
              <span>{t("upload.class")}</span>
              <select value={dataClass} onChange={(e) => setDataClass(e.target.value)}>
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
              <textarea value={description} maxLength={1000} rows={2} onChange={(e) => setDescription(e.target.value)} />
            </label>
            <button type="submit" disabled={busy || !file}>
              {t("upload.send")}
            </button>
          </form>
        </>
      )}
      {note && <p role="alert">{t(`upload.note.${note}`)}</p>}
      {error && onError(error)}
      {done && (
        <p role="status">
          {t("upload.done")}{" "}
          <a href={objectAddress(done.object)} onClick={(e) => onOpen(e, done.object)}>
            {done.object}
          </a>
        </p>
      )}
    </section>
  );
}
