// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

/** The Ostrog mark: a shield with a palisade. The same drawing as docs/logo/ostrog-mark.svg. */
export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg className="logo" viewBox="0 0 64 64" width={size} height={size} aria-hidden="true" focusable="false">
      <path
        fill="currentColor"
        fillRule="evenodd"
        d="M32 3 56 11v19c0 16-11 26-24 31C19 56 8 46 8 30V11zM17 45h8V27l-4-8-4 8zM28 49h8V23l-4-9-4 9zM39 45h8V27l-4-8-4 8z"
      />
    </svg>
  );
}
