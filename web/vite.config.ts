// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The interface is served by the ostrog binary under /ui/. The build goes straight
// into the Go package that embeds it. Nothing is inlined into index.html, so the
// page works under a Content-Security-Policy without 'unsafe-inline'.
export default defineConfig({
  base: "/ui/",
  plugins: [react()],
  build: {
    outDir: "../internal/webui/dist",
    emptyOutDir: false, // the placeholder file there is tracked; clean-dist.mjs removes the rest
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    sourcemap: false,
  },
  server: {
    proxy: {
      "/healthz": "http://127.0.0.1:8181",
      "/readyz": "http://127.0.0.1:8181",
      "/v1": "http://127.0.0.1:8181",
    },
  },
  test: { environment: "jsdom", globals: false, restoreMocks: true },
});
