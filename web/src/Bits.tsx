// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { Icon, type IconName } from "./Icon";
import type { Key } from "./i18n";

export type T = (key: Key, vars?: Record<string, string | number>) => string;

const KINDS = ["table", "view", "volume", "function", "model", "file"] as const;

/** The icon and the name of an object's type. A type this interface does not know is shown as it is. */
export function kindIcon(type: string): IconName {
  return KINDS.find((k) => k === type) ?? "catalog";
}
export function kindName(type: string, t: T): string {
  const known = KINDS.find((k) => k === type);
  return known ? t(`type.${known}`) : type || t("catalog.none");
}

const FORMATS = ["data", "document", "image", "audio", "video", "archive", "code"] as const;

export function formatName(format: string, t: T): string {
  return t(`format.${FORMATS.find((f) => f === format) ?? "other"}`);
}

/** An object's type as a coloured tile; a file shows its kind. The name is said beside it. */
export function KindTile({ type, format = "", size = 36 }: { type: string; format?: string; size?: 28 | 36 | 52 }) {
  const kind = FORMATS.find((f) => f === format);
  return (
    <span className={`tile tile-${size} ${kind ? "format-" + kind : "kind-" + (KINDS.find((k) => k === type) ?? "other")}`} aria-hidden="true">
      <Icon name={kind ?? kindIcon(type)} size={Math.round(size * 0.5)} />
    </span>
  );
}

const CLASSES = ["public", "internal", "confidential", "personal", "restricted"] as const;

/** A data class. The classes of the default ladder have their own colours, from calm to loud. */
export function ClassBadge({ name }: { name: string }) {
  if (!name) return null;
  return <span className={`badge class class-${CLASSES.find((c) => c === name) ?? "other"}`}>{name}</span>;
}

/** The letter in a round mark: the first one of the name, after a prefix such as "user:". */
export function Who({ name, t }: { name: string; t: T }) {
  if (!name) return <span className="muted">{t("catalog.none")}</span>;
  const id = name.slice(name.indexOf(":") + 1);
  return (
    <span className="who">
      <span className="mark" aria-hidden="true">
        {(Array.from(id)[0] ?? "?").toUpperCase()}
      </span>
      <span>{name}</span>
    </span>
  );
}

/** How long ago, for lists where the order matters more than the minute. */
export function ago(text: string, lang: string): string {
  const at = Date.parse(text);
  if (Number.isNaN(at)) return text;
  const minutes = Math.round((at - Date.now()) / 60000);
  const f = new Intl.RelativeTimeFormat(lang, { numeric: "auto" });
  if (Math.abs(minutes) < 60) return f.format(minutes, "minute");
  if (Math.abs(minutes) < 60 * 24) return f.format(Math.round(minutes / 60), "hour");
  return f.format(Math.round(minutes / 60 / 24), "day");
}

/** A size people read: 1.5 MB, not 1572864. */
export function bytes(n: number, lang: string): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return n.toLocaleString(lang, { maximumFractionDigits: i === 0 ? 0 : 1 }) + " " + units[i];
}

export function when(text: string, lang: string): string {
  return Number.isNaN(Date.parse(text)) ? text : new Date(text).toLocaleString(lang, { dateStyle: "medium", timeStyle: "short" });
}

export function extension(fileName: string): string {
  const dot = fileName.lastIndexOf(".");
  return dot > 0 ? fileName.slice(dot + 1).toLowerCase() : "";
}

/** Hands text to the browser as a file to save. */
export function saveAs(name: string, type: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

/** Tags as small labels, in a fixed order, each reading "key=value". Nothing is drawn without tags. */
export function Tags({ tags }: { tags: Record<string, string> }) {
  const list = Object.entries(tags)
    .map(([k, v]) => `${k}=${v}`)
    .sort();
  if (list.length === 0) return null;
  return (
    <span className="tags">
      {list.map((tag) => (
        <span key={tag} className="badge tag">
          {tag}
        </span>
      ))}
    </span>
  );
}
