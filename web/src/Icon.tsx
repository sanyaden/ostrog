// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

/** Line drawings for the navigation and the page heads. Each is Ostrog's own, on a 24 by 24 grid. */
const PATHS = {
  catalog: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6",
  descriptions: "M6 3h9l4 4v14H6zM14 3v5h5M9 12h7M9 16h7",
  upload: "M12 16V4M7 9l5-5 5 5M4 20h16",
  deleted: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6",
  access: "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
  reviews: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM8 12l3 3 5-6",
  audit: "M5 4h14v16H5zM9 9h6M9 13h6M9 17h3",
  operations: "M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1M15 4v4M9 10v4M17 16v4",
  state: "M3 12h4l3-8 4 16 3-8h4",
  search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-4-4",
  back: "M15 5l-7 7 7 7",
  home: "M4 11l8-7 8 7v9h-5v-6H9v6H4z",
  edit: "M4 20l1-4L16 5l3 3L8 19zM14 7l3 3",
  files: "M3 6h6l2 2h10v11H3zM3 11h18",
  rights: "M8 15a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 11h9M18 11v4M15 11v3",
  view: "M4 5h16v14H4zM4 10h16M8 14.500h8",
  volume: "M4 4h16v7H4zM4 13h16v7H4zM8 7.500h.01M8 16.500h.01",
  function: "M15 4c-3 0-3 2-3.500 5L10 16c-.500 3-1.500 4-4 4M7 10h8",
  model: "M12 3l8 4.500v9L12 21l-8-4.500v-9zM12 12l8-4.500M12 12v9M12 12L4 7.500",
  file: "M6 3h8l5 5v13H6zM14 3v5h5",
  schema: "M3 6h6l2 2h10v11H3z",
  data: "M5 3h14v18H5zM5 9h14M5 15h14M12 9v12",
  document: "M6 3h8l5 5v13H6zM14 3v5h5M9 12h7M9 16h5",
  image: "M4 5h16v14H4zM4 16l5-5 4 4 2-2 5 5M15 9h.01",
  audio: "M9 18V6l10-2v12M9 18a2.500 2.500 0 1 1-5 0 2.500 2.500 0 0 1 5 0zM19 16a2.500 2.500 0 1 1-5 0 2.500 2.500 0 0 1 5 0z",
  video: "M3 6h12v12H3zM15 10l6-3v10l-6-3",
  archive: "M4 4h16v5H4zM5 9v11h14V9M10 13h4",
  code: "M8 7l-5 5 5 5M16 7l5 5-5 5M14 5l-4 14",
  grid: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  list: "M4 6h16M4 12h16M4 18h16",
  inbox: "M4 13l2-8h12l2 8v6H4zM4 13h5l1 3h4l1-3h5",
  close: "M6 6l12 12M18 6L6 18",
  table: "M4 5h16v14H4zM4 10h16M10 10v9",
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      <path d={PATHS[name]} />
    </svg>
  );
}
