# PRD: open governance layer for Unity Catalog OSS

Draft v0.1, 2026-12-19.

## 1. Summary

Open-source Unity Catalog (Apache-2.0, LF AI & Data, latest release 0.7.0) already provides a solid catalog core: catalogs, schemas, Delta and Iceberg tables, SQL and metric views, volumes, functions, registered models, short-lived storage credential vending, OAuth via an external identity provider, basic grants, and PostgreSQL as the metadata store.

The managed Databricks Unity Catalog adds a governance layer on top of the same APIs: groups and service principals, attribute-based access control (ABAC), row filters and column masks, automated lineage, an audit log, data classification, quality monitoring, full discovery and search, and governed MCP access for AI agents.

Ostrog builds that missing governance layer as open-source, self-hostable services that sit next to an unmodified upstream Unity Catalog server and talk to it through its public APIs.

Key design fact: in the open-source version, engines receive credentials to the table files themselves. Row filters and column masks therefore cannot be enforced inside the catalog. Tables that carry a filter or mask are read only through a governed query gateway, and the catalog does not vend file credentials for them.

## 2. Feature comparison: Unity Catalog OSS vs Databricks Unity Catalog

State as of 19 December 2026. "OSS" means present in the open-source project, "Commercial" means Databricks only, "Partial" means a reduced or experimental version exists in OSS. Numbers refer to the sources in section 13.

| Capability | Unity Catalog OSS | Databricks Unity Catalog | Status | Source |
| --- | --- | --- | --- | --- |
| Catalogs, schemas, Delta and Iceberg tables | Yes | Yes | OSS | 1, 3 |
| SQL views and metric views | Yes, since 0.6.0 (Spark 4.2) | Yes | OSS | 2, 4 |
| Volumes, functions, registered models | Yes | Yes | OSS | 1, 3 |
| Iceberg REST, Delta API, Hive metastore API | Yes (full Iceberg REST since 0.7.0) | Yes | OSS | 1, 2 |
| Short-lived storage credential vending | Yes | Yes | OSS | 2, 3 |
| Metadata store and self-hosting | PostgreSQL, Docker, Helm | Managed service | OSS | 1, 3 |
| User sign-in | OAuth/OIDC via external provider; 24-hour tokens; UI login Google only | SSO, SCIM | Partial | 2, 8 |
| Privileges and ownership | Basic grants (USE CATALOG, USE SCHEMA, SELECT, CREATE CATALOG and similar), owners | Full set incl. MANAGE, BROWSE, ownership transfer | Partial | 3, 8, 9 |
| Groups and service principals | No | Yes | Commercial | 3 |
| ABAC policies on tags | No | Yes (GA) | Commercial | 3, 4 |
| Row filters and column masks | No | Yes | Commercial | 3, 6 |
| Governed tags, automatic sensitive-data classification | No | Yes | Commercial | 3, 4, 6 |
| Automated and external lineage | No | Yes | Commercial | 3, 4, 6 |
| Audit log (system table) | No | Yes | Commercial | 3, 6 |
| Data quality monitoring | No | Yes | Commercial | 3, 6 |
| Search and discovery | Basic web UI | Catalog Explorer, Unity Search, column popularity | Partial | 1, 4, 5 |
| Ontology, domains, glossary | Initial implementation on the ontology branch: data model, APIs, MCP tools, light UI | Full Ontology Manager, review queue, agent-assisted authoring | Partial | 5 |
| MCP for agents | Only ontology MCP tools on the ontology branch | Managed MCP servers, gateway with grants, per-call policies and tracing | Partial | 5, 7 |
| AI gateway: budgets, agent tracing, call policies | No | Yes (parts in Beta) | Commercial | 4, 7 |
| Data sharing (OpenSharing, Delta Sharing) | Protocol is open; not confirmed in the UC server | Yes | Unconfirmed | 4, 6, 9 |
| Federation to other databases and catalogs | No | Yes | Commercial | 4, 9 |
| Multi-tenancy, workspace binding | No (on roadmap) | Yes | Commercial | 6, 9 |
| Disaster recovery, cross-region | No | Yes (add-on) | Commercial | 4 |
| Server observability | Health and Prometheus metrics since 0.7.0 | Yes | OSS | 2 |
| Licence | Apache-2.0, LF AI & Data sandbox project | Proprietary | — | 1 |

## 3. Not confirmed

- The licence of the ontology branch. The repository is Apache-2.0, but the Unity Ontology announcement does not state the branch licence.
- Whether credential vending works with S3-compatible storage outside AWS (for example self-hosted object storage). Documentation covers AWS, Azure and GCP. This is checked first, because the storage design depends on it.
- The exact privilege list in 0.7.0. Sources show the basic set; the roadmap copy available had unreadable status marks.
- Whether the UC server implements Delta Sharing.
- Years of the 0.5.x and 0.7.0 release dates are not shown on the releases page; the page snapshot dates them to 2026.

## 4. Goals

- Every knowledge asset (table, file, recording, model, function, ontology page) is registered with an owner, a data class and its origin.
- Access for people and agents is decided by one set of rules, kept as code, and every access is logged.
- Agents search and read only what the user they act for is allowed to see.
- Everything runs self-hosted, including fully offline deployments; no dependency on any vendor cloud.
- Upstream Unity Catalog stays unmodified wherever possible, so upgrades stay cheap.

## 5. Users

- **Readers:** find and read data in a web UI, see only what they may.
- **Data owners (stewards):** register sources, set data classes, approve ontology pages.
- **Security team:** writes policies, reads the audit log, reviews classification.
- **AI agents:** call MCP tools on behalf of a user or as a service principal.
- **Connectors:** ingest data from external systems and register what they write.

## 6. Scope

**MVP:**

1. Groups and service principals, synced from an external identity provider (SCIM or directory API).
2. Full privilege set and ownership transfer (check upstream first).
3. Governed tags and data classes.
4. ABAC policies on tags.
5. Governed query gateway with row filters and column masks.
6. Audit log.
7. MCP server with per-call authorization and tracing.
8. Connector registry: each connector registered with a spec, owner, data class and retention.

**Later:**

9. Lineage based on OpenLineage.
10. Automatic sensitive-data classification with a locally hosted model.
11. Permission-aware full-text and semantic search.
12. Ontology and glossary on top of the upstream ontology branch, with a review queue.
13. Data quality monitoring.
14. Backup and restore of metadata, policies and audit.

**Not now:** federation, external data sharing, multi-tenancy (section 10).

## 7. Architecture

**Principle:** run upstream Unity Catalog as released. Build every missing capability as a separate service that uses the Unity Catalog REST API, plus a thin set of server patches only where unavoidable (for example, refusing credential vending for masked tables). Propose generic pieces, such as groups and privileges, upstream.

**Components:**

- **UC Server (upstream) + PostgreSQL:** object registry, basic grants, credential vending.
- **Identity Sync:** pulls users and groups from the identity provider, manages service principals for agents and connectors.
- **Policy Service:** stores policies as code in a repository and returns decisions: allow, mask, filter, deny. Engine (OPA or Cedar) chosen in phase 0.
- **Governed Query Gateway:** the only read path for data with filters or masks. Recommended: Trino with an access-control plugin that queries the Policy Service. No direct file credentials for such tables.
- **Audit Service:** append-only log of every call to UC, the gateway and MCP, stored separately, readable only by the security role.
- **Lineage Service:** ingests OpenLineage events from connectors, engines and the gateway, builds the graph.
- **Classifier:** a locally hosted model detects personal and sensitive data and proposes tags for review.
- **Search:** index of metadata and content, filtered by permissions at query time.
- **MCP Server:** search, read, query through the gateway, lineage, ontology; every call checked by the Policy Service and written to audit.
- **Connector Registry:** each connector described by a spec; registers its objects in UC and emits lineage events.
- **Web UI:** search, approvals and reviews, sign-in through the organisation's identity provider.

**Deployment:** separate dev, stage and prod instances; S3-compatible object storage; an optional isolated instance for restricted data, whose metadata never reaches the main instance.

## 8. Requirements

Each requirement is a spec under `openspec/specs/<capability>/spec.md`; changes go through `openspec/changes/`. MVP specs: identity-sync, privileges-parity, governed-tags, abac-policies, row-column-enforcement, audit-log, mcp-server, connector-registry. Later specs (lineage, classification, search-discovery, ontology, quality-monitoring, backup-restore) are added when their phase starts.

## 9. Security

- Sign-in only through the organisation's identity provider, short-lived tokens, mandatory issuer and audience validation (CVE-2026-27478, fixed upstream in 0.4.1, is a baseline requirement).
- Policies, grants and data classes are code; core changes need human approval.
- Agents act on behalf of a user, never with their own broad rights.
- The audit log is append-only and stored separately.
- Upstream upgrades go through stage and access tests before prod.

## 10. Non-goals

- Not a Databricks clone: compute, notebooks and SQL warehouses are out of scope.
- No federation or external data sharing in this release.
- No multi-tenancy; one organisation per deployment.
- No fork of upstream without need.
- No use of Databricks names or branding in the product.

## 11. Risks

| Risk | Mitigation |
| --- | --- |
| Upstream changes APIs or adds what we build | Extensions beside upstream via APIs; track releases; contribute upstream where it fits |
| Ontology branch licence unconfirmed | Verify before use; until then read only as reference |
| Sandbox project with past authentication vulnerabilities | Private network, stage before prod, own access tests |
| Credential vending does not work with self-hosted S3-compatible storage | Check in phase 0; otherwise patch or gateway-only reads |
| Masks bypassed by reading files directly | No credentials for such tables; storage network isolation |
| Local models too slow for classification | Batch background processing, queues, new objects first |

## 12. Phases

- **Phase 0: verification.** Deploy UC 0.7.0 on stage; test S3-compatible storage, identity-provider sign-in, the privilege set, the ontology branch and its licence. Choose the policy engine and the gateway engine. Output: decision record.
- **Phase 1: MVP.** MVP specs, data classes, one connector and MCP for one agent.
- **Phase 2: coverage.** Remaining connectors, lineage, classification, search.
- **Phase 3: growth.** Ontology with reviews, quality monitoring, regular restore tests.

No dates or effort estimates; estimate after phase 0.

## 13. Sources

1. unitycatalog/unitycatalog repository, README: https://github.com/unitycatalog/unitycatalog
2. Releases 0.4.1–0.7.0: https://github.com/unitycatalog/unitycatalog/releases
3. Databricks, "Is Unity Catalog really open source?", 28 October 2026: https://answers.databricks.com/unity-catalog-really-open-source
4. Databricks, What's new in Unity Catalog at Data + AI Summit, 16 June 2026: https://www.databricks.com/blog/whats-new-unity-catalog-data-ai-summit-2026
5. Databricks, Unity Ontology, 16 December 2026: https://databricks.com/blog/introducing-unity-ontology-open-governed-context-layer-enterprise-ai
6. Databricks documentation, Unity Catalog: https://docs.databricks.com/aws/en/data-governance/unity-catalog/
7. Databricks documentation, managed MCP servers: https://docs.databricks.com/aws/en/agents/mcp-tools/managed-mcp
8. Unity Catalog OSS documentation, authentication: https://uc-docs-beta.netlify.app/server/auth
9. Unity Catalog OSS roadmap (copy from a fork, some status marks unreadable): https://gh.r-mj.com/bbqiu/unitycatalog/blob/main/roadmap.md
