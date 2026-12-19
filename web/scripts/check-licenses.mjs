// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
// Fails when a package that ships in the interface (a production dependency, direct or
// transitive) carries a licence outside the allowed list, or is missing from NOTICE.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ALLOWED = new Set(["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause"]);
const read = (path) => JSON.parse(readFileSync(path, "utf8"));

export function shipped(rootDir) {
  const seen = new Map();
  const walk = (name) => {
    if (seen.has(name)) return;
    const pkg = read(`${rootDir}node_modules/${name}/package.json`);
    seen.set(name, { version: pkg.version, license: String(pkg.license ?? "") });
    for (const dep of Object.keys(pkg.dependencies ?? {})) walk(dep);
  };
  for (const name of Object.keys(read(`${rootDir}package.json`).dependencies ?? {})) walk(name);
  return seen;
}

export function problems(packages, notice) {
  const out = [];
  for (const [name, { license }] of packages) {
    if (!ALLOWED.has(license)) out.push(`${name}: licence "${license}" is not on the allowed list`);
    if (!notice.includes(`  ${name} `)) out.push(`${name}: not listed in NOTICE`);
  }
  return out;
}

if (process.argv[1] && import.meta.url.endsWith("/scripts/check-licenses.mjs") && process.argv[1].endsWith("check-licenses.mjs")) {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const packages = shipped(root);
  const found = problems(packages, readFileSync(`${root}../NOTICE`, "utf8"));
  for (const [name, { version, license }] of packages) console.log(`${name} ${version} ${license}`);
  if (found.length > 0) {
    console.error(found.join("\n"));
    process.exit(1);
  }
}
