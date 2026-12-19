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

Status: **pre-alpha**. The product requirements are in [docs/PRD.md](docs/PRD.md) and the specifications in [openspec/specs](openspec/specs).

Language: Ostrog's services (policy service, audit log, gateway access control, credential guard, MCP server) are written in **Go** and ship as one binary. Upstream Unity Catalog (Java) runs unchanged.

## Design in one paragraph

Upstream Unity Catalog runs as released. Ostrog services talk to it through its public REST API and add what is missing beside it. Because open-source Unity Catalog hands engines credentials to the table files themselves, row filters and column masks cannot be enforced inside the catalog. Tables that carry a filter or mask are therefore read only through a governed query gateway (Trino with an OPA-compatible access-control endpoint served by Ostrog), and Ostrog refuses credential vending for them.

## Repository layout

| Path | What it holds |
| --- | --- |
| `docs/PRD.md` | Product requirements, feature comparison, architecture, risks, phases |
| `openspec/specs/` | One spec per capability, written as requirements and scenarios |
| `deploy/` | Docker Compose for a local stack: PostgreSQL, Unity Catalog, Trino |

## Local stack

```bash
cd deploy
docker compose up -d
```

This starts PostgreSQL, the upstream Unity Catalog server and Trino. Check the image tags in `deploy/.env.example` against the upstream releases before you rely on them.

## Contributing

Changes start as a spec change under `openspec/changes/`, then code, then tests. Generic improvements (for example groups or privileges) are proposed upstream to Unity Catalog where they fit.

## Licence and trademarks

Apache License 2.0, see [LICENSE](LICENSE). Ostrog is an independent project. It is not affiliated with or endorsed by Databricks or the Linux Foundation. Unity Catalog is a project of LF AI & Data; Databricks is a trademark of Databricks, Inc.
