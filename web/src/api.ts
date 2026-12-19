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

/** Whether sign-in is offered and who is signed in. The page never gets a token. */
export interface Session {
  signIn: boolean;
  user?: string;
  groups: string[];
  /** The value a changing request echoes back. It is not a credential. */
  csrf?: string;
}

export async function session(): Promise<Session> {
  const { body } = await getJSON("/v1/session", [200]);
  const b = body as Record<string, unknown>;
  return {
    signIn: b.sign_in === true,
    user: typeof b.user === "string" ? b.user : undefined,
    groups: Array.isArray(b.groups) ? b.groups.filter((g): g is string => typeof g === "string") : [],
    csrf: typeof b.csrf === "string" ? b.csrf : undefined,
  };
}

/** Ends the session on the server. */
export async function signOut(csrf: string): Promise<void> {
  let res: Response;
  try {
    res = await fetch("/ui/auth/logout", { method: "POST", headers: { "X-Ostrog-CSRF": csrf }, credentials: "same-origin" });
  } catch {
    throw new ApiError(null);
  }
  if (res.status !== 204) throw new ApiError(res.status);
}

/** Where the browser goes to sign in; it comes back to the page it left. */
export function signInAddress(path: string): string {
  return "/ui/auth/login?return=" + encodeURIComponent(path);
}
