// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { ApiError, type FileContents, fileAddress, fileContents, moveFile, replaceFile } from "./api";
import { type T, bytes, when } from "./Bits";

type Note = "moved" | "replaced" | "same" | "refused" | "invalid" | "tooLarge" | "changed" | "failed";
const NOTES: Record<number, Note> = { 400: "invalid", 403: "refused", 409: "changed", 413: "tooLarge" };

/** Moves a file, gives it new contents, and lists the earlier ones. */
export function FileTools({ object, folder, version, mayEdit, readable, csrf, lang, t, onDone }: { object: string; folder: string; version: number; mayEdit: boolean; readable: boolean; csrf: string; lang: string; t: T; onDone: () => void }) {
  const [to, setTo] = useState(folder);
  const [list, setList] = useState<FileContents[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [note, setNote] = useState<Note | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    fileContents(object)
      .then((l) => {
        setList(l);
        setFailed(false);
      })
      .catch(() => setFailed(true));
  }, [object]);
  useEffect(load, [load, version]);
  useEffect(() => setTo(folder), [folder]);

  const run = (work: Promise<Note>) => {
    setBusy(true);
    setNote(null);
    work
      .then((n) => {
        setNote(n);
        onDone();
        load();
      })
      .catch((e: unknown) => setNote((e instanceof ApiError && e.status !== null && NOTES[e.status]) || "failed"))
      .finally(() => setBusy(false));
  };
  const move = (event: FormEvent) => {
    event.preventDefault();
    run(moveFile(csrf, object, to.trim()).then((): Note => "moved"));
  };

  return (
    <div className="file-tools">
      {mayEdit && (
        <>
          <form className="one-field" onSubmit={move}>
            <label>
              <span>{t("files.folder")}</span>
              <input type="text" value={to} maxLength={300} placeholder={t("files.folderHint")} onChange={(e) => setTo(e.target.value)} />
            </label>
            <button type="submit" disabled={busy || to.trim() === folder}>
              {t("files.move")}
            </button>
          </form>
          <label className="button">
            {t("files.replace")}
            <input
              type="file"
              className="visually-hidden"
              disabled={busy}
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = "";
                if (file) run(replaceFile(csrf, object, file).then((n): Note => (n === version ? "same" : "replaced")));
              }}
            />
          </label>
        </>
      )}
      {note && <p role={note === "moved" || note === "replaced" || note === "same" ? "status" : "alert"}>{t(`files.note.${note}`)}</p>}
      <h3>{t("files.contents")}</h3>
      {failed && <p role="alert">{t("files.note.failed")}</p>}
      <ul className="rows">
        {list?.map((c) => (
          <li key={c.version}>
            <span className="badge">{t("files.version", { n: c.version })}</span>
            <span className="grow">
              {c.fileName}
              <span className="sub">
                {bytes(c.size, lang)}, {c.by}, {when(c.created, lang)}
              </span>
            </span>
            {c.current ? (
              <span className="badge ok">{t("files.current")}</span>
            ) : (
              readable && (
                <a href={fileAddress(object) + "?version=" + c.version} download aria-label={t("files.downloadVersion", { n: c.version })}>
                  {t("files.download")}
                </a>
              )
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
