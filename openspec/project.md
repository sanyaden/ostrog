# Project context

Ostrog is an open governance layer for Unity Catalog OSS. See `docs/PRD.md`.

## Conventions

- Every capability has one spec under `openspec/specs/<capability>/spec.md`.
- A change starts as `openspec/changes/<change-id>/` with `proposal.md`, `tasks.md` and spec deltas, and is archived into `specs/` when it ships.
- Requirements use SHALL / SHALL NOT. Every requirement has at least one scenario written as WHEN / THEN.
- Every scenario maps to at least one automated test, named after the scenario.

## Change classes

| Class | Examples | Approval |
| --- | --- | --- |
| Small | Docs, tests, refactors with no behaviour change | One reviewer |
| Sensitive | Tags, MCP tools, connector registry, search | Reviewer plus a maintainer |
| Core | Identity, privileges, ABAC, enforcement, audit | Two maintainers, one with security responsibility |

## Constraints

- Upstream Unity Catalog runs unmodified unless a spec says otherwise.
- No dependency on a vendor cloud; every component must run self-hosted and offline.
- Data that carries a row filter or column mask is never readable through vended file credentials.
