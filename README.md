# Ostrog

[![ci](https://github.com/sanyaden/ostrog/actions/workflows/ci.yml/badge.svg)](https://github.com/sanyaden/ostrog/actions/workflows/ci.yml)

Ostrog is an open governance layer for [Unity Catalog OSS](https://github.com/unitycatalog/unitycatalog).

Open-source Unity Catalog gives you the catalog core: catalogs, schemas, Delta and Iceberg tables, views, volumes, functions, models, credential vending and basic grants. It does not have the governance layer that managed catalogs add on top of the same APIs. Ostrog builds that layer as one self-hosted Go binary that runs next to an **unmodified** upstream Unity Catalog server:

- users, groups and service principals synced from your identity provider (SCIM 2.0);
- the full privilege set, ownership and grants to groups, kept as code;
- governed tags and a mandatory data class on every object;
- attribute-based access control (ABAC): policies as code, with tests that must pass before a policy applies;
- row filters and column masks, enforced in a governed query gateway (Trino);
- a credential guard, so nobody reads protected data around the gateway;
- an append-only, hash-chained audit log of every decision;
- an MCP server, so AI agents search and query only what the user they act for may see;
- a connector registry with an owner, a data class and a retention period for every source.

**Status: pre-alpha.** The MVP below is implemented and tested, including against real Unity Catalog and Trino. It has not run in production. Read [Known gaps](#known-gaps) before you rely on it.

## How it works

```mermaid
flowchart LR
    U[People and BI tools] -->|SQL| T[Trino<br/>governed gateway]
    A[AI agents] -->|MCP| O
    E[Spark, DuckDB,<br/>other engines] -->|catalog API| G
    subgraph Ostrog
        O[MCP server :8090]
        P[Policy service and API :8181<br/>grants, classes, ABAC]
        G[Credential guard :8082]
        L[(Audit log)]
    end
    T -->|allow? row filters? masks?| P
    O --> P
    O -->|query as the user| T
    G --> P
    P --> L
    G -->|everything that is allowed| UC[Unity Catalog OSS<br/>unmodified]
    T -->|Iceberg REST| UC
    I[Identity provider] -->|SCIM| P
```

Open-source Unity Catalog hands engines credentials to the table files themselves, so a row filter or a column mask cannot be enforced inside the catalog. Ostrog therefore splits reads into two paths:

- **Through the gateway.** Trino asks Ostrog about every query (Trino's OPA access-control protocol): may this user read these columns, which row filters apply, which columns are masked. Trino applies the answers.
- **Around the gateway.** Other engines reach the catalog through the credential guard, a reverse proxy. It refuses storage credentials, and the Iceberg REST routes that carry them, for every object that any policy applies to, that is at or above the configured gateway-only class, or that nobody registered. Everything else passes through to Unity Catalog unchanged.

Every decision on both paths, and every MCP call, is written to the audit log first. If the record cannot be written, the action does not happen.

## Quickstart

You need Docker with Compose, `make`, `curl` and Python 3. The stack uses Trino's built-in TPC-H sample data, so it needs no object storage.

```bash
make up      # PostgreSQL, Unity Catalog 0.7.0, Trino 484 and ostrog; writes deploy/.env with random keys
make seed    # creates a sample catalog in Unity Catalog and registers its tables
make smoke   # a dozen end-to-end checks
```

Now read the same table as different people. The example policies are in [`examples/policies.yaml`](examples/policies.yaml), the people in [`examples/directory.yaml`](examples/directory.yaml).

```bash
trino() { docker compose --project-directory deploy -f deploy/compose.yaml exec trino trino --user "$1" --execute "$2"; }

# bob is in sales with segment BUILDING: he sees his segment only, with phones masked
trino bob   "select name, mktsegment, phone from tpch.tiny.customer limit 3"
# carol is a sales lead: every segment, clear phones
trino carol "select count(distinct mktsegment), min(phone) from tpch.tiny.customer"
# dave is staff without a sales grant: Access Denied
trino dave  "select count(*) from tpch.tiny.customer"
```

See why a decision went the way it did, and what the audit log recorded:

```bash
set -a; . deploy/.env; set +a

curl -s -X POST http://127.0.0.1:8181/v1/decisions \
  -H "Authorization: Bearer $OSTROG_ADMIN_TOKEN" \
  -d '{"principal": "user:bob", "object": "tpch.tiny.customer"}'

# Only members of the security group read the audit log. alice is one.
ALICE=$(curl -s -X POST http://127.0.0.1:8181/v1/tokens -H "Authorization: Bearer $OSTROG_ADMIN_TOKEN" \
  -d '{"principal": "user:alice"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
curl -s "http://127.0.0.1:8181/v1/audit?actor=user:dave&decision=deny&limit=5" -H "Authorization: Bearer $ALICE"
curl -s "http://127.0.0.1:8181/v1/audit/verify" -H "Authorization: Bearer $ALICE"
```

Try the credential guard: the sample table `main.hr.candidates` holds personal data, so its storage credentials are refused, while ordinary catalog calls pass through.

```bash
UC=http://127.0.0.1:8082/api/2.1/unity-catalog
curl -s "$UC/schemas?catalog_name=main"                       # proxied to Unity Catalog
ID=$(curl -s "$UC/tables/main.hr.candidates" | python3 -c 'import json,sys; print(json.load(sys.stdin)["table_id"])')
curl -s -X POST "$UC/temporary-table-credentials" -d "{\"table_id\": \"$ID\", \"operation\": \"READ\"}"   # 403
```

`make down` stops the stack and deletes its data.

## Using it from an AI agent (MCP)

Ostrog serves the [Model Context Protocol](https://modelcontextprotocol.io) over streamable HTTP on port 8090. An agent is a service principal with a human owner; it always acts for a user, and gets the intersection of what both may see. Every request carries two tokens:

| Header | Value |
| --- | --- |
| `Authorization` | `Bearer <the user's token>` |
| `X-Ostrog-Agent-Token` | `<the agent's own token>` |
| `X-Ostrog-Session` | optional: any id that ties one agent session together in the audit log |

Issue both tokens with the admin API (`POST /v1/tokens` with `{"principal": "user:bob"}` and `{"principal": "sp:research-agent"}`); they expire after an hour by default. Then point an MCP client at the server:

```json
{
  "mcpServers": {
    "ostrog": {
      "type": "http",
      "url": "http://127.0.0.1:8090",
      "headers": {
        "Authorization": "Bearer <user token>",
        "X-Ostrog-Agent-Token": "<agent token>"
      }
    }
  }
}
```

| Tool | What it does |
| --- | --- |
| `search_assets` | Finds tables by name, comment or column. Returns only objects the pair may browse. |
| `get_asset` | Describes one object. Masked columns are named but not described. |
| `query` | Runs read-only SQL through Trino as the user, with the agent named, so filters and masks apply. |
| `get_lineage` | Reserved; lineage is a later phase. |

Which tools an agent gets is set per agent in `ostrog.yaml`. An agent that is not listed gets none, and a call to a tool that is not enabled is refused and recorded. For a local agent without a network, `ostrog mcp-stdio -config ostrog.yaml -agent research-agent -user bob` serves the same tools over stdio.

## Configuration

One YAML file plus the governance files it points to. [`examples/`](examples) is a complete, commented set.

| File | What it holds |
| --- | --- |
| `ostrog.yaml` | Listeners, Unity Catalog and Trino addresses, identity provider, the gateway-only class, tools per agent |
| `tags.yaml` | Data classes from lowest to highest, the governed tag dictionary, default and maximum class per schema |
| `directory.yaml` | Service principals and their owners; users and groups too when no identity provider is configured |
| `grants.yaml` | Owners and grants. Principals are typed: `user:ID`, `group:ID`, `sp:ID` |
| `objects.yaml` | Objects registered by hand, with class and tags |
| `policies.yaml` | ABAC policies with their tests |
| `connectors.yaml` | Connectors: owner, target, data class, retention |

Things worth knowing:

- **Secrets never go in files.** Fields ending in `_env` name an environment variable. `OSTROG_ADMIN_TOKEN` and the access-control path key must be at least 24 characters.
- **Closed by default.** A table nobody registered or classified cannot be read through the gateway and gets no credentials. Tables in the catalogs listed under `unity_catalog.discover_catalogs` are registered automatically with their schema's default class.
- **Policies are tested before they apply.** A policy file carries its own tests, every policy must be exercised by one, and a file that fails is never applied: `SIGHUP` or `POST /v1/policies/reload` keeps the old set.
- **Trino cannot authenticate to an access-control service**, so the address it calls contains a secret key (`trino.opa_path_key_env`) and must stay on a private network. See [`deploy/trino/etc/access-control.properties`](deploy/trino/etc/access-control.properties).
- **TLS** for all three listeners is one `tls:` block in `ostrog.yaml`.

Commands:

```text
ostrog serve -config ostrog.yaml [-audit-db path]   run the services
ostrog validate-config -config ostrog.yaml          load everything and run the policy tests, then exit
ostrog validate-policies policies.yaml              run one policy file's tests
ostrog audit-verify -db audit.db                    check the audit hash chain offline
ostrog mcp-stdio -config ostrog.yaml -agent A -user U
ostrog healthcheck                                  for container health checks
```

API on port 8181: `POST /v1/decisions`, `GET /v1/credentials/check`, `POST /v1/policies/validate`, `POST /v1/policies/reload`, `POST /v1/identity/sync`, `POST /v1/catalog/discover`, `POST /v1/tokens` (admin token); `GET /v1/audit`, `GET /v1/audit/verify`, `GET /v1/reviews`, `POST /v1/reviews/{id}/approve` (a user in the security group); `POST /v1/objects/class` (a user with MODIFY on the object); `GET /healthz`, `GET /readyz`.

## Tests and checks

| Command | What it runs |
| --- | --- |
| `make test` | Unit tests with the race detector |
| `make cover` | The same with coverage. Fails below 85% of statements; the suite is at about 96% |
| `make lint` | golangci-lint: staticcheck, errcheck, govet, gosec, errorlint, bodyclose and others ([`.golangci.yml`](.golangci.yml)) |
| `make sec` | gosec on its own |
| `make vuln` | govulncheck: known vulnerabilities in dependencies and the standard library |
| `make integration` | 16 tests against the running stack: real Unity Catalog on PostgreSQL, real Trino, MCP, audit |
| `make smoke` | 12 quick end-to-end checks against the running stack |
| `make load` | Load test with [Locust](https://locust.io) (`pip install -r loadtest/requirements.txt`) |
| `make check` | Everything that needs no stack; `make tools` installs the analysis tools |

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs all of it on every pull request and once a week: unit tests with the coverage threshold, static analysis, gosec, govulncheck, then the stack with integration, smoke and a short load test. Dependabot watches Go modules, Actions, the Docker base image and the load-test requirements.

### Load test baseline

`make load` mixes the calls Trino makes while planning a query (the hot path: a policy decision plus a synchronous audit record each), admin API calls, catalog calls through the guard and MCP tool calls. One run on a 4-core, 16 GB virtual machine that also hosted Locust, Trino, Unity Catalog and PostgreSQL, 50 users for 30 seconds:

| | Requests/s | p50 | p95 | p99 | Errors |
| --- | --- | --- | --- | --- | --- |
| All requests | about 1,000 | 28 ms | 54 ms | 78 ms | 0 of 30,547 |
| Trino access-control calls | about 900 | 28 ms | 51 ms | 65 ms | 0 |
| MCP `search_assets` / `get_asset` | about 40 | 38 ms | 68 ms | 84 ms | 0 |
| MCP `query` (through Trino) | about 5 | 490 ms | 820 ms | 930 ms | 0 |

Treat these as a baseline for spotting regressions on the same machine, not as capacity figures: the load generator shared the CPU with everything it was testing.

## Known gaps

- **Not production-hardened.** No high availability: one ostrog process, one SQLite audit file. No metrics endpoint yet.
- **Grants, classes and reviews live in memory** and are rebuilt from the files at start. A class changed at run time through the API, and a pending review, are lost on restart; only the audit log is persistent.
- **The direct path relies on Unity Catalog's own grants.** The guard decides whether an object may leave through file credentials at all; who may get credentials for an unprotected object is still Unity Catalog's authorization.
- **Trino holds the storage credentials for protected data.** Storage must be reachable only from Trino and the catalog server; Ostrog cannot enforce that for you.
- **The audit hash chain detects changed or removed records, not a truncated tail.** Anchor the head hash (`audit-verify` prints it) somewhere outside the machine.
- **The local stack is for development**: Trino accepts any user name without a password, and nothing is served over TLS.
- **Objects are tracked by name.** A table renamed directly in Unity Catalog, not through the guard, becomes an unregistered table: closed, but it needs classifying again.
- **Retention is recorded, not executed.** The connector registry computes what has expired; deleting it is left to the connector.
- **Identity providers:** SCIM 2.0 only. **Gateways:** Trino only.
- Lineage, automatic classification, search ranking, ontology and data-quality monitoring are later phases (see the PRD).

## Roadmap

| Phase | Scope |
| --- | --- |
| MVP (this repository) | Identity sync, privileges, governed tags and classes, ABAC, row and column enforcement, credential guard, audit log, MCP server, connector registry |
| Next | Persistent grants and reviews, metrics, lineage capture from the gateway, permission-aware search |
| Later | Automatic classification, ontology, quality monitoring, more gateways and identity providers |

The product requirements and the feature comparison with managed Unity Catalog are in [docs/PRD.md](docs/PRD.md). Each capability has a specification of requirements and scenarios under [openspec/specs](openspec/specs).

## Repository layout

| Path | What it holds |
| --- | --- |
| `cmd/ostrog/` | The binary |
| `internal/` | One package per capability: `identity`, `grants`, `tags`, `policy`, `audit`, `authz`, `gateway`, `catalog`, `connectors`, `brain`, `mcpserver`, `api`, `config` |
| `examples/` | A complete example configuration |
| `deploy/` | Docker Compose stack: PostgreSQL, Unity Catalog, Trino, ostrog |
| `test/integration/`, `scripts/`, `loadtest/` | Integration tests, seed and smoke scripts, Locust scenarios |
| `docs/PRD.md`, `openspec/` | Requirements and specifications |

## Contributing

A change starts as a spec change under `openspec/changes/`, then code, then tests; `make check` must pass. Improvements that belong in the catalog itself are proposed upstream to Unity Catalog.

## Licence and trademarks

Apache License 2.0, see [LICENSE](LICENSE). Ostrog is an independent project. It is not affiliated with or endorsed by Databricks or the Linux Foundation. Unity Catalog is a project of LF AI & Data; Databricks is a trademark of Databricks, Inc.
