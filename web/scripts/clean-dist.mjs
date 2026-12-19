// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
// Removes the previous build from the embedded directory and keeps the tracked placeholder.
import { readdirSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

const dist = fileURLToPath(new URL("../../internal/webui/dist/", import.meta.url));
for (const name of readdirSync(dist)) {
  if (name !== "placeholder.txt") {
    rmSync(dist + name, { recursive: true, force: true });
  }
}
