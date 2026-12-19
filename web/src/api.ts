// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

/** A failed or refused request. Screens show it as an error, never as an empty result. */
export class ApiError extends Error {
  constructor(readonly status: number | null) {
    super(status === null ? "unreachable" : `status ${status}`);
  }
}

export interface ServiceState {
  ready: boolean;
  policies?: string;
  objects?: number;
  audit?: string;
}

async function getJSON(path: string, accept: number[]): Promise<{ status: number; body: unknown }> {
  let res: Response;
  try {
    res = await fetch(path, { headers: { Accept: "application/json" }, credentials: "same-origin" });
  } catch {
    throw new ApiError(null);
  }
  if (!accept.includes(res.status)) throw new ApiError(res.status);
  try {
    return { status: res.status, body: await res.json() };
  } catch {
    throw new ApiError(res.status);
  }
}

/** Liveness first, then readiness. "Not ready" is an answer; anything else is an error. */
export async function serviceState(): Promise<ServiceState> {
  await getJSON("/healthz", [200]);
  const { status, body } = await getJSON("/readyz", [200, 503]);
  if (status === 503) return { ready: false };
  const b = body as Record<string, unknown>;
  return {
    ready: true,
    policies: typeof b.policies === "string" ? b.policies : undefined,
    objects: typeof b.objects === "number" ? b.objects : undefined,
    audit: typeof b.audit === "string" ? b.audit : undefined,
  };
}
