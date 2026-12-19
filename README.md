# Ostrog

Ostrog is an open governance layer for [Unity Catalog OSS](https://github.com/unitycatalog/unitycatalog).

Open-source Unity Catalog already gives you the catalog core: catalogs, schemas, Delta and Iceberg tables, views, volumes, functions, registered models, credential vending and basic grants. What it does not have is the governance layer that managed catalogs add on top of the same APIs. Ostrog builds that layer as self-hostable services that run next to an unmodified upstream Unity Catalog server:

- groups and service principals synced from your identity provider;
- the full privilege set and ownership transfer;
- governed tags and mandatory data classes;
- attribute-based access control (ABAC) with policies kept as code;
- row filters and column masks, enforced in a governed query gateway;
- an append-only audit log;
- an MCP server so AI agents can search and read only what their user is allowed to see;
- a connector registry with owner, data class and retention for every source.

Status: **pre-alpha**. The product requirements are in [docs/PRD.md](docs/PRD.md) and the specifications in [openspec/specs](openspec/specs). The MVP capabilities below are implemented with tests; nothing has run against a real Unity Catalog deployment yet.

Language: Ostrog's services (policy service, audit log, gateway access control, credential guard, MCP server) are written in **Go** and ship as one binary. Upstream Unity Catalog (Java) runs unchanged.

## Design in one paragraph

Upstream Unity Catalog runs as released. Ostrog services talk to it through its public REST API and add what is missing beside it. Because open-source Unity Catalog hands engines credentials to the table files themselves, row filters and column masks cannot be enforced inside the catalog. Tables that carry a filter or mask are therefore read only through a governed query gateway (Trino with an OPA-compatible access-control endpoint served by Ostrog), and Ostrog refuses credential vending for them.

## Repository layout

| Path | What it holds |
| --- | --- |
| `docs/PRD.md` | Product requirements, feature comparison, architecture, risks, phases |
| `openspec/specs/` | One spec per capability, written as requirements and scenarios |
| `cmd/ostrog/` | The single binary: `serve`, `mcp-stdio`, `validate-policies`, `audit-verify` |
| `internal/` | One package per capability: identity, grants, tags, policy, audit, gateway, connectors, brain, mcpserver, api |
| `examples/` | A complete example configuration, governance files and policies with tests |
| `deploy/` | Docker Compose for a local stack: PostgreSQL, Unity Catalog, Trino, ostrog |

## What ostrog serves

| Port | What | Who calls it |
| --- | --- | --- |
| 8181 | API, plus Trino's OPA access-control endpoints (`/v1/data/trino/allow`, `rowFilters`, `columnMask`) | Trino, admins, security |
| 8082 | Credential guard: a reverse proxy in front of Unity Catalog that refuses storage credentials for gateway-only objects | Spark, DuckDB, other engines |
| 8090 | MCP over streamable HTTP. `Authorization: Bearer <user token>` plus `X-Ostrog-Agent-Token: <agent token>` | AI agents |

Governance lives in files, reviewed like code: `tags.yaml` (data classes and governed tags), `directory.yaml` (development identity snapshot), `grants.yaml`, `objects.yaml`, `connectors.yaml` and `policies.yaml`. A policy file carries its own tests; `ostrog validate-policies` runs them, and a file whose tests fail is never applied (`SIGHUP` or `POST /v1/policies/reload` keeps the old set if the new one fails).

```bash
go run ./cmd/ostrog validate-policies examples/policies.yaml
go test ./...
```

## Known gaps

- Identity sync reads a static snapshot file. SCIM and directory-API providers are next.
- Object metadata is registered from `objects.yaml` and by connectors; it is not yet discovered from Unity Catalog automatically.
- Grants, tags and reviews live in memory and are rebuilt from files at start; only the audit log is persistent.
- The credential guard covers table, volume, model and path credentials and Iceberg REST loads with vended credentials. The UC Delta API has not been checked yet.
- Trino reads protected tables with its own storage credentials, which only Trino and the catalog server may hold.
- Lineage, classification, search ranking, ontology and quality monitoring are later phases.

## Local stack

```bash
cd deploy
docker compose up -d
```

This starts PostgreSQL, the upstream Unity Catalog server (built from its git tag), Trino and ostrog with the example configuration. Check the versions in `deploy/.env.example` and the Unity Catalog database settings against the upstream docs before you rely on them.

## Contributing

Changes start as a spec change under `openspec/changes/`, then code, then tests. Generic improvements (for example groups or privileges) are proposed upstream to Unity Catalog where they fit.

## Licence and trademarks

Apache License 2.0, see [LICENSE](LICENSE). Ostrog is an independent project. It is not affiliated with or endorsed by Databricks or the Linux Foundation. Unity Catalog is a project of LF AI & Data; Databricks is a trademark of Databricks, Inc.
