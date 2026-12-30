// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, useState } from "react";
import type { T } from "./Bits";
import { Icon } from "./Icon";

/** The catalog search: large on the first page, in the top bar everywhere else. */
export function SearchBox({ text: given, big = false, t, onSearch }: { text: string; big?: boolean; t: T; onSearch: (text: string) => void }) {
  const [text, setText] = useState(given);
  // Follow the address when it changes, and only then: an effect would also run once after
  // the box appears, and wipe what a quick person has typed by that time.
  const [followed, setFollowed] = useState(given);
  if (followed !== given) {
    setFollowed(given);
    setText(given);
  }
  const submit = (event: FormEvent) => {
    event.preventDefault();
    onSearch(text.trim());
  };
  return (
    <form className={big ? "search big" : "search"} role="search" onSubmit={submit}>
      <label>
        <span className="visually-hidden">{t("catalog.search")}</span>
        <Icon name="search" />
        <input type="search" value={text} maxLength={200} placeholder={t("catalog.search")} onChange={(e) => setText(e.target.value)} />
      </label>
      <button type="submit">{t("catalog.find")}</button>
    </form>
  );
}
