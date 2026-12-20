// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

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
