<img src="docs/logo/ostrog-logo.svg" alt="Ostrog logo: a shield with a palisade" width="72" align="right">

# Ostrog

[![ci](https://github.com/sanyaden/ostrog/actions/workflows/ci.yml/badge.svg)](https://github.com/sanyaden/ostrog/actions/workflows/ci.yml)

Ostrog is an open governance layer for [Unity Catalog OSS](https://github.com/unitycatalog/unitycatalog).

Open-source Unity Catalog gives you the catalog core: catalogs, schemas, Delta and Iceberg tables, views, volumes, functions, models, credential vending and basic grants. It does not have the governance layer that managed catalogs add on top of the same APIs. Ostrog builds that layer as one self-hosted Go binary that runs next to an **unmodified** upstream Unity Catalog server:

- users, groups and service principals synced from your identity provider (SCIM 2.0);
- sign-in through your OpenID Connect provider, with its access tokens for people and machine clients and in the browser for the web interface; Ostrog validates tokens and keeps no passwords;
- the full privilege set, ownership and grants to groups, kept as code;
- governed tags and a mandatory data class on every object;
- attribute-based access control (ABAC): policies as code, with tests that must pass before a policy applies;
- row filters and column masks, enforced in a governed query gateway (Trino);
- a credential guard, so nobody reads protected data around the gateway;
- an append-only, hash-chained audit log of every decision, in a file or in PostgreSQL;
- Prometheus metrics for operating it;
- an MCP server, so AI agents search and query only what the user they act for may see;
- a web interface served by the same binary; today it signs people in, lets them search the catalog, open an object, edit its description, tags and data class, request such a change from its owner, see its version history, export and import descriptions as CSV, and add a file to a schema, download it, delete it and restore it, and shows the service state; the other screens are on the [roadmap](#web-interface);
- a connector registry with an owner, a data class and a retention period for every source.

**Status: early.** The MVP below is implemented and tested, including against real Unity Catalog and Trino, and it has not run in production yet. [Roadmap to production](#roadmap-to-production) says what is in place and what is still ahead.

**Deployment: ready for Docker on one machine and for Kubernetes.** [Deployment](#deployment) has the commands for both.

## How it works

```mermaid
flowchart LR
    U[People and BI tools] -->|SQL| T[Trino<br/>governed gateway]
    B[People in a browser] -->|HTTPS| W
    A[AI agents] -->|MCP| O
    E[Spark, DuckDB,<br/>other engines] -->|catalog API| G
    subgraph Ostrog[Ostrog: one Go binary]
        O[MCP server :8090]
        W[Web interface /ui/<br/>static files, same listener]
        P[Policy service and API :8181<br/>grants, classes, ABAC]
        G[Credential guard :8082]
    end
    subgraph IdP[Identity provider, for example Keycloak]
        K[OIDC: sign-in page,<br/>access tokens, signing keys]
        SC[SCIM: users and groups<br/>where the provider has it]
    end
    subgraph State[Ostrog's own state]
        L[(Audit log, versions, requests,<br/>sessions: SQLite file or PostgreSQL)]
        F[(Uploaded files: server disk or<br/>an S3-compatible bucket:<br/>MinIO, Ceph, AWS S3)]
    end
    subgraph Lake[The data itself]
        UC[Unity Catalog OSS<br/>unmodified]
        TS[(Table files in the<br/>lake's object storage)]
    end
    T -->|allow? row filters? masks?| P
    O --> P
    W -->|same-origin API calls| P
    O -->|query as the user| T
    G --> P
    P --> L
    P -->|bytes of files added<br/>through the interface| F
    G -->|everything that is allowed| UC
    T -->|Iceberg REST| UC
    UC -.->|credentials to| TS
    T -->|reads| TS
    B -.->|signs in at| K
    A -.->|gets its token from| K
    K -.->|Ostrog checks every token<br/>against the published keys| P
    SC -->|sync| P
```

Where the outside services sit:

- **Keycloak, or another OpenID Connect provider,** is where people sign in and where agents and connectors get their tokens. Ostrog never sees a password: the browser is sent to the provider and comes back with a code, and every API and MCP call carries a token that Ostrog checks against the provider's published keys. See [Setting up the identity provider](#setting-up-the-identity-provider).
- **The S3-compatible bucket (MinIO, Ceph, AWS S3)** holds only the files people add through the web interface, and only when `uploads.store: s3` is set; otherwise they are in a directory on the server. See [Uploaded files](#uploaded-files).
- **The lake's object storage** holds the table files. It belongs to Unity Catalog and the engines, not to Ostrog: Ostrog never reads or writes it, it decides who gets credentials to it. It can be the same MinIO or S3 service as the bucket for uploads, in another bucket.
- **PostgreSQL** is optional for one process and needed for several: it then holds the audit log and everything stored beside it.

Open-source Unity Catalog hands engines credentials to the table files themselves, so a row filter or a column mask cannot be enforced inside the catalog. Ostrog therefore splits reads into two paths:

- **Through the gateway.** Trino asks Ostrog about every query (Trino's OPA access-control protocol): may this user read these columns, which row filters apply, which columns are masked. Trino applies the answers.
- **Around the gateway.** Other engines reach the catalog through the credential guard, a reverse proxy. It refuses storage credentials, and the Iceberg REST routes that carry them, for every object that any policy applies to, that is at or above the configured gateway-only class, or that nobody registered. Everything else passes through to Unity Catalog unchanged.

Every decision on both paths, and every MCP call, is written to the audit log first. If the record cannot be written, the action does not happen.

### The parts and what each one keeps

| Part | What it does | What it keeps |
| --- | --- | --- |
| Policy service and API, port 8181 | Answers Trino's access-control calls, serves the admin and security API and the web interface | Grants, classes, tags and policies, read from the governance files into memory at start and on reload, with the stored changes applied on top: for a field that was changed through the API, the stored value wins over the file |
| Credential guard, port 8082 | Stands in front of Unity Catalog for every engine that is not the gateway | A map of table and volume ids it has seen, in memory and in a table beside the audit log |
| MCP server, port 8090 | Gives agents search, object lookup and governed queries | Nothing of its own: it calls the same decision code and runs queries through Trino as the user |
| Audit log | One hash-chained record per decision, written before the decision takes effect | A SQLite file, or PostgreSQL when several processes share the log |
| Versions of objects | Every accepted change to a description, tags or a data class, numbered, with who made it and when. A change is stored before it takes effect; if it cannot be stored, it is refused | A table in the same database as the audit log |
| Identity directory | Knows which people are active, their groups and attributes, and every service principal with its owner | In memory, from `directory.yaml` or synced from SCIM |
| Sessions of the web interface | Who is signed in in a browser, and sign-ins in progress | A table in the same database as the audit log; only hashes of cookie values |
| Uploaded files | The bytes of files people add through the interface | A directory on the server, or a bucket of an S3-compatible store; what each file is, in a table beside the audit log |

All of it is one Go binary. One process needs no database server: a SQLite file is enough. Several processes share PostgreSQL. Unity Catalog, Trino, the identity provider and the storage are separate services that Ostrog talks to and does not replace.

### Who is calling

Every request to the security API and to MCP carries a bearer token, and Ostrog turns it into a principal on every request, so a person who was disabled or an agent that was suspended is refused at once, whatever their token says. There are two kinds of token:

- **Access tokens of your OpenID Connect provider** (`identity.oidc`). Ostrog does not sign anyone in and stores no passwords: people and machine clients get a token from the provider, and Ostrog checks its signature against the provider's published keys, its issuer, its audience and its validity period. A person's token maps to the active user of the directory with the same id; a person the provider signs in and the directory does not hold yet is created at that moment, with no groups and no attributes ([People the directory does not hold](#people-the-directory-does-not-hold)). A machine client's own token (client credentials) maps to the service principal registered under the client's id; a client that nobody registered is refused. A refused token of the provider is recorded in the audit log with the reason.
- **Ostrog's own tokens** (`POST /v1/tokens` with the admin token). These are for development and for deployments without a provider. Once a provider is configured they are switched off unless `identity.own_tokens: true` says otherwise.

- **A session of the web interface.** A person signs in at the provider from the browser and gets a cookie that scripts cannot read ([Web interface](#web-interface)). The session only names the person; they are looked up in the directory on every request, like anyone else.

Groups come from exactly one place: the directory (the default) or a claim of the token (`groups_source: token`). The two are never merged. A service principal's groups are always those of its registration.

Only asymmetric signatures are accepted (RS, PS and ES families, and EdDSA with Ed25519; RS256 and ES256 unless configured). A token signed with a shared secret or not signed at all is refused before any key is read. If the provider's keys cannot be read, tokens are refused; nobody is let in on a guess.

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

## Deployment

The repository is ready to deploy two ways, from the same image and the same configuration files: with Docker Compose on one machine, and on Kubernetes. Nothing is published by this project: you build the image from the [`Dockerfile`](Dockerfile) (`docker build -t ostrog:local .`; it runs as a non-root user and carries its own health check).

| | Docker Compose | Kubernetes |
| --- | --- | --- |
| Files | [`deploy/compose.yaml`](deploy/compose.yaml) | [`deploy/kubernetes/`](deploy/kubernetes) for your cluster, [`deploy/kubernetes-local/`](deploy/kubernetes-local) for a cluster on your machine |
| Start | `make up` | `make k8s-up`, then `make k8s-forward` |
| What runs | PostgreSQL, Unity Catalog, Trino, two ostrog processes | The same, as Deployments and Services in the namespace `ostrog` |
| Check | `make seed && make smoke` | `make seed && make smoke` |
| Stop | `make down` | `make k8s-down` |

Both stacks answer on the same local addresses, so everything in the [Quickstart](#quickstart) works against either:

| Address | What |
| --- | --- |
| `127.0.0.1:8181` | Admin API, web interface at `/ui/`, `/healthz`, `/readyz`, `/metrics`, and Trino's access-control endpoints. Keep it on a private network |
| `127.0.0.1:8082` | Credential guard in front of Unity Catalog |
| `127.0.0.1:8090` | MCP for agents |
| `127.0.0.1:8081` | Trino |

**Configuration and secrets** are the same in both. The configuration is one directory with `ostrog.yaml` and the files it names: [`examples/`](examples) by default, or your own when `OSTROG_CONFIG_DIR` holds its absolute path (in `deploy/.env` or in the environment). Secrets are never in a file of the repository: `make env` writes `deploy/.env` with random keys, Compose passes them as environment variables, and on Kubernetes they go into the Secret `ostrog-secrets`.

### Docker on one machine

You need Docker with Compose, `make`, `curl` and Python 3.

```bash
make up                 # builds the image, writes deploy/.env, starts everything, waits until healthy
make seed && make smoke # sample catalog, then 13 end-to-end checks
make logs               # follow the logs
make down               # stop and delete the data
```

Every port is published on `127.0.0.1` only. A service in another Compose project reaches Ostrog by joining the network `ostrog_default` and calling `http://ostrog:8090` (MCP) or `http://ostrog:8181`.

### A Kubernetes cluster on your machine

You need `kubectl`, Docker and a local cluster: [kind](https://kind.sigs.k8s.io), minikube or the one in Docker Desktop.

```bash
kind create cluster --name ostrog   # or use the local cluster you have
make k8s-up                         # builds ostrog:local, loads it into the cluster, applies, waits until ready
make k8s-forward                    # in a second terminal: the ports above on 127.0.0.1
make seed && make smoke
make k8s-status                     # what runs
make k8s-down                       # deletes the namespace
```

`make k8s-up` creates the ConfigMaps from the same files the Compose stack mounts and the Secret from `deploy/.env`, then applies [`deploy/kubernetes-local/`](deploy/kubernetes-local): the manifest of the next section with the local image, plus PostgreSQL, Unity Catalog and Trino. It loads the image itself into kind and minikube; Docker Desktop's cluster sees local images already. It refuses a context that does not look like a local cluster, because this stack has development passwords and keeps no data. Inside the cluster, Ostrog is at `http://ostrog.ostrog.svc:8090` (MCP), `:8181` and `:8082`.

### Your own Kubernetes cluster

[`deploy/kubernetes/ostrog.yaml`](deploy/kubernetes/ostrog.yaml) is Ostrog alone: two processes, a Service and a PodDisruptionBudget. It expects your Unity Catalog, Trino and PostgreSQL to exist, an image in your registry, a ConfigMap `ostrog-config` and a Secret `ostrog-secrets`. The header of the file shows the plain `kubectl` way. With an overlay of your own it is three steps:

```bash
docker build -t registry.example.com/ostrog:1.0.0 . && docker push registry.example.com/ostrog:1.0.0
kubectl -n data-governance create secret generic ostrog-secrets --from-env-file=ostrog.env   # the variables your *_env fields name
kubectl apply -k my-ostrog/
```

```yaml
# my-ostrog/kustomization.yaml, next to a config/ directory with your ostrog.yaml and its files
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: data-governance
resources:
  - github.com/sanyaden/ostrog/deploy/kubernetes?ref=main
images:
  - name: REPLACE-WITH-YOUR-REGISTRY/ostrog
    newName: registry.example.com/ostrog
    newTag: "1.0.0"
configMapGenerator:
  - name: ostrog-config
    files:
      - config/ostrog.yaml
      - config/tags.yaml
      - config/directory.yaml
      - config/grants.yaml
      - config/objects.yaml
      - config/policies.yaml
      - config/change-rules.yaml
      - config/connectors.yaml
generatorOptions:
  disableNameSuffixHash: true   # the ConfigMap keeps its name, so a change reaches the pods and one reload applies it
```

Your `ostrog.yaml` must keep the audit log in PostgreSQL (`audit_postgres_dsn_env: OSTROG_AUDIT_DSN`). [Running on Kubernetes](#running-on-kubernetes) says what else has to be true for several processes, and how a changed configuration is applied.

### Behind an agent gateway

When agents reach Ostrog through a gateway or an agent bus, only the MCP port has to be reachable from it: `http://ostrog:8090` on the Compose network, `http://ostrog.<namespace>.svc:8090` in a cluster. Port 8181 stays private, because Trino's access-control endpoints on it are protected by a key in the address and nothing else. What the gateway has to send is in the next section.

### How the deployment files are tested

`make deploy-check` validates the Compose file, checks every Kubernetes manifest against the API schemas with [kubeconform](https://github.com/yannh/kubeconform), and runs the tests in [`test/deploy/`](test/deploy): the image's ports match the configuration, the pods are locked down and probed, no manifest carries a secret, and the local cluster stays in step with the Compose stack. CI runs it on every pull request, and then creates a kind cluster, runs `make k8s-up`, waits for both ostrog processes, runs the seed and smoke scripts through the Service and restarts the Deployment. The Compose stack is built and tested in CI by the integration, smoke and load tests.

## Using it from an AI agent (MCP)

Ostrog serves the [Model Context Protocol](https://modelcontextprotocol.io) over streamable HTTP on port 8090. An agent is a service principal with a human owner; it always acts for a user, and gets the intersection of what both may see. Every request carries two tokens:

| Header | Value |
| --- | --- |
| `Authorization` | `Bearer <the user's token>` |
| `X-Ostrog-Agent-Token` | `<the agent's own token>` |
| `X-Ostrog-Session` | optional: any id that ties one agent session together in the audit log |
| `X-Ostrog-Run` | optional: the caller's run or correlation id, recorded with every audit record of the call |

With an OpenID Connect provider configured, both are the provider's access tokens: the user's own, and the one the agent got with its client credentials ([Setting up the identity provider](#setting-up-the-identity-provider)). Without a provider, issue both with the admin API (`POST /v1/tokens` with `{"principal": "user:bob"}` and `{"principal": "sp:research-agent"}`); they expire after an hour by default. Then point an MCP client at the server:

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
| `search_assets` | Finds tables, files and other objects by the words of their name, comment, tags and column names, the best matches first; `type` and `schema` narrow it. Endings of words may differ, and a Ukrainian word finds a name written in Latin letters. When nothing has all the words, objects with some of them come back, marked `partial_match`. Returns only objects the pair may browse. |
| `get_asset` | Describes one object: its owner, tags, columns with their descriptions, and the name and size of a file. Masked columns are named but not described. |
| `query` | Runs read-only SQL through Trino as the user, with the agent named, so filters and masks apply. |
| `read_file` | Reads a file as text, in parts of up to 50,000 characters: PDF, Word (`docx`), PowerPoint (`pptx`), OpenDocument text (`odt`), the first sheet of Excel (`xlsx`), Parquet, CSV and plain text in UTF-8. |

What to know about `read_file`:

- **The right to read is the one a download needs**, held by both the agent and the person. A file cannot be filtered by row or masked by column, so a policy that would do either refuses the whole file. Every call is in the audit log as `mcp.read_file`, with how much was read and never the text; when the record cannot be written, the text is not returned.
- **Limits.** Up to 32 MB of a document, 4 MB of text and 5,000 rows of a table; the answer says when a file holds more. Text in pictures is not recognised, so a scan comes back empty with a note.
- **A PDF is read in a sandbox**: PDFium compiled to WebAssembly, without the disk or the network, with 192 MB of memory and 60 seconds for a file, one file at a time.
- **What a file says is not to be trusted.** The tool tells the agent not to follow instructions found in a file, but that is advice to a model, not a barrier. The barrier is what the agent and the person may do.

### Behind an agent bus (one token for the agent and the person)

An agent bus such as abus already knows which agent is calling and which person the run acts for, and signs that into one short-lived token. Ostrog can trust such a bus (`identity.delegation`): it then accepts a request with only `Authorization: Bearer <the bus's token>` and no `X-Ostrog-Agent-Token`. Nothing else about the model changes:

- The token must be signed by one of the bus's published keys (JWKS, `keys_url`), name the configured `issuer` and `audience`, and be inside its validity period. Only asymmetric algorithms are accepted; EdDSA, RS256 and ES256 unless configured.
- The token must name both the agent and the person. Ostrog resolves both in its own directory on every call: the agent must be a usable service principal and the person an active user. A token that lacks either, names one that is unknown, disabled or suspended, names the same principal twice, or fails a `required_claims` value, is refused and the refusal is recorded (`identity.delegated_token_refused`).
- The call gets the intersection of what the agent and the person may do, exactly as with two tokens. The person's groups and attributes come from the directory; groups in the bus's token are ignored.
- The bus is trusted to say whom an agent acts for, not to bring people in: a person it names who is not in the directory is refused, never created.
- The token's run id (`run_claim`, default `run_id`) is recorded as `run_id` in the details of every audit record of the call. Without an `X-Ostrog-Session` header it is also the record's `request_id`, so `GET /v1/audit?request_id=<run>` lists everything one run of the bus did in Ostrog.
- A request with `X-Ostrog-Agent-Token` always takes the two-token path, so both kinds of caller can use the same listener. The bus's tokens are accepted on the MCP listener only, not on the security API.

```yaml
identity:
  delegation:
    issuer: https://bus.example.com            # exactly as in the bus's tokens' "iss"; must differ from identity.oidc.issuer
    audience: mcp:ostrog                       # abus mints the person claim only for mcp:<server> audiences; use this audience only for Ostrog
    keys_url: https://bus.example.com/.well-known/jwks.json
    algorithms: [EdDSA]                        # default: EdDSA, RS256, ES256
    # Where the agent and the person stand in the token, as dotted claim paths.
    # The defaults follow RFC 8693: the person is "sub" and the agent is the current actor "act.sub".
    agent_claim: sub                           # abus: the agent is the subject...
    user_claim: acting_for.sub                 # ...and the person the run acts for is acting_for.sub
    run_claim: run_id                          # recorded in the audit log
    required_claims: {acting_for.tenant: default}   # optional exact values, for example a tenant
    # abus names a person "oidc:<issuer>:<subject>", which is not an id here. Say how to read it:
    user_prefix: "oidc:https://idp.example.com/realms/acme:"   # the name must start with this; the rest is the directory's user id
    # users:                                                   # or name people one by one, when the directory knows them under another id
    #   "oidc:https://idp.example.com/realms/acme:8f14e45f-ceea-467f-a9f5-4b1c9a7d3e21": alice
```

A bus names people in its own form. abus names a person `oidc:<issuer>:<subject>`, and an id here holds letters, digits and `._@+-` only, so such a name is never an id. Two settings say which directory user it is; neither changes what an id may be, and the result is looked up in the directory like any other id:

- `user_prefix`: the name must start with exactly this text, and what follows is the user id. With `oidc:<issuer>:` that is the provider's subject, so it fits a directory that knows people by it (`identity.oidc.user_claim: sub`, or SCIM with `id` or `externalId`). People of another issuer are refused. The prefix must end with a character an id cannot hold (`:` or `/`), so it cannot match the start of a longer issuer.
- `users`: the name exactly as the token holds it, and the user id. It is read first. Use it when the directory knows people by user name and the bus names the provider's subject.

Once either is set, a name that is neither listed nor under the prefix is refused, the directory's own id included: the name in the token is never used as it stands.

On the abus side, the Ostrog server is registered with `auth: {type: bus_token, audience: "mcp:ostrog", forward_person: "true"}` and no scopes, so that the token Ostrog receives cannot call tools through the bus.

The ids in the token must be the ids of the directory: the agent's id is the service principal's id, and the person's id is the user's id unless `user_prefix` or `users` says how to read it. Ostrog does not see the bus's revocation list, so keep the bus's tokens short-lived (abus issues them for 300 seconds by default).

Which tools an agent gets is set per agent in `ostrog.yaml`. An agent that is not listed gets none, and a call to a tool that is not enabled is refused and recorded. For a local agent without a network, `ostrog mcp-stdio -config ostrog.yaml -agent research-agent -user bob` serves the same tools over stdio.

## Configuration

One YAML file plus the governance files it points to. [`examples/`](examples) is a complete, commented set.

| File | What it holds |
| --- | --- |
| `ostrog.yaml` | Listeners, Unity Catalog and Trino addresses, identity provider, where the audit log lives, the gateway-only class, tools per agent |
| `tags.yaml` | Data classes from lowest to highest, the governed tag dictionary, default and maximum class per schema |
| `directory.yaml` | Service principals and their owners; users and groups too when no identity provider is configured |
| `grants.yaml` | Owners and grants. Principals are typed: `user:ID`, `group:ID`, `sp:ID` |
| `objects.yaml` | Objects registered by hand, with class and tags |
| `policies.yaml` | ABAC policies with their tests |
| `change-rules.yaml` | Optional. Which permitted changes apply at once, which wait for approval and which are refused, with their tests |
| `connectors.yaml` | Connectors: owner, target, data class, retention |

Things worth knowing:

- **Secrets never go in files.** Fields ending in `_env` name an environment variable. `OSTROG_ADMIN_TOKEN` and the access-control path key must be at least 24 characters.
- **Closed by default.** A table nobody registered or classified cannot be read through the gateway and gets no credentials. Tables and views in the catalogs listed under `unity_catalog.discover_catalogs` are registered automatically with their schema's default class. `unity_catalog.discover_types: [volume, function, model]` adds those kinds of object; each is off until it is named, because a registered volume or model of a low class gets storage credentials through the guard by the same rule as a table. Ostrog governs by name, so an object whose name a registered object of another type already has is not registered, and the discovery reports it as a conflict.
- **Policies are tested before they apply.** A policy file carries its own tests, every policy must be exercised by one, and a file that fails is never applied: `SIGHUP` or `POST /v1/policies/reload` keeps the old set.
- **Change rules are tested the same way.** See [Change rules](#change-rules).
- **Trino cannot authenticate to an access-control service**, so the address it calls contains a secret key (`trino.opa_path_key_env`) and must stay on a private network. See [`deploy/trino/etc/access-control.properties`](deploy/trino/etc/access-control.properties).
- **TLS** for all three listeners is one `tls:` block in `ostrog.yaml`.
- **Sign-in is the provider's job.** `identity.oidc` names the issuer and the audience; everything else has a default. The issuer must be `https` (`insecure_http: true` exists for a provider on your own machine).

### Setting up the identity provider

Any OpenID Connect provider that signs access tokens as JWTs works. Ostrog needs four things from it, whatever the product:

1. **An audience.** Tokens meant for Ostrog carry one agreed value in `aud`. A token issued for another service is refused.
2. **A claim with the person's user id**, equal to the id the directory knows them by. The default is `preferred_username`.
3. **A client for every machine caller** (an agent, a connector, a pipeline) that can get a token with the client-credentials grant. Its client id is the id of a service principal in `directory.yaml`, which is where it gets an owner and groups. Ostrog takes a token as the client's own only when the token says so: its `sub` is the client id, or its user claim is the service-account prefix followed by the client id. A person's token issued through the same client stays that person's.
4. **Short-lived access tokens.** Ostrog cannot revoke a token of the provider. Disabling the user or suspending the service principal in the directory stops them at once; a token that is merely stolen works until it expires.

```yaml
identity:
  oidc:
    issuer: https://idp.example.com/realms/data   # exactly as it stands in the tokens' "iss"
    audience: ostrog
    # keys_url:                 # default: taken from <issuer>/.well-known/openid-configuration
    # algorithms: [RS256, ES256]
    # user_claim: preferred_username
    # client_claim: azp
    # service_account_prefix: service-account-
    # groups_source: directory  # or "token", then groups_claim (default "groups") lists them
    # unknown_users: create     # a person the directory does not hold: "create" or "refuse"
    # clock_skew: 30s
    # keys_refresh_interval: 1m # a token signed with an unknown key re-reads the keys at most this often
    # browser:                  # sign-in to the web interface; leave out and the interface offers none
    #   client_id: ostrog-web
    #   public_url: https://ostrog.example.com   # the provider must allow <public_url>/ui/auth/callback
    #   client_secret_env: OSTROG_WEB_CLIENT_SECRET   # only for a confidential client
    #   session_ttl: 8h
    #   idle_ttl: 30m
  # own_tokens: false           # the default once oidc is set
```

#### Worked example: Keycloak

The defaults above match Keycloak, so `issuer` and `audience` are the only settings. In the realm that holds your people:

1. **Audience.** Create a client scope, say `ostrog-audience`, and give it a mapper of type *Audience* with `ostrog` as the included custom audience, added to the access token. Add this scope as a default scope to every client below. Without it Keycloak's tokens do not carry `aud: ostrog` and are refused.
2. **A client for people.** A public OpenID Connect client with the standard flow (authorization code) and PKCE with S256; no client secret, no direct access grants. This is the client the web interface signs people in through (`browser.client_id`): allow exactly one redirect address, `<public_url>/ui/auth/callback`. Keycloak's built-in `profile` scope puts `preferred_username` into the tokens; keep it among the client's default scopes. If groups come from the token, the *Group Membership* mapper of step 4 must add them to the ID token as well.
3. **A client per machine caller.** A confidential client (client authentication on) with only *service accounts roles* enabled, named exactly as its service principal, for example `research-agent`. Keycloak gives it a service-account user called `service-account-research-agent`, which is how Ostrog recognises the token as the client's own. Keep the client secret in your secret store; Ostrog never sees it.
4. **Groups, if they should come from the token.** Add a mapper of type *Group Membership* with the claim name `groups` and *full group path* switched off, and set `groups_source: token`. Group names must be valid Ostrog ids (letters, digits and `. _ @ + -`); a name that is not is dropped, and a leading `/` is removed. With the default `groups_source: directory` no mapper is needed.
5. **Lifetimes.** Keep the realm's access-token lifespan short; Keycloak's default is five minutes.

Then register the machine client and check it:

```yaml
# directory.yaml
service_principals:
  - {id: research-agent, owner: alice, groups: [agents]}
```

```sh
TOKEN=$(curl -s https://idp.example.com/realms/data/protocol/openid-connect/token \
  -d grant_type=client_credentials -d client_id=research-agent -d client_secret="$RESEARCH_AGENT_SECRET" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
```

How this was tested: the test suite checks every rule above, and the whole sign-in in the browser, against a stand-in provider that signs real tokens and runs the authorization code flow. A test against a running Keycloak is not part of the stack yet; the claim names and steps above follow Keycloak's documented behaviour.

### Change rules

A person who holds MODIFY on an object may change its description, tags and data class. The change rules decide what happens to such a change: it applies at once, it waits for approval, or it is refused. They are a file, [`examples/change-rules.yaml`](examples/change-rules.yaml), named by `files.change_rules`.

```yaml
version: 1
rules:
  - name: sensitive-objects
    actions: [description]
    classes: [personal, restricted]
    outcome: wait
    approver: security
  - name: direct-edits
    actions: [description]
    actor: {kinds: [person]}
    outcome: apply
tests:
  - name: a description of personal data waits for security
    change: {action: description, class: personal, actor: {kind: person, owner: true}}
    expect: {outcome: wait, approver: security, rule: sensitive-objects}
  - name: a tag waits for security even from the owner
    change: {action: tag, class: internal, actor: {kind: person, owner: true}}
    expect: {outcome: wait, approver: security}
  - name: a description of ordinary data applies at once
    change: {action: description, class: internal, actor: {kind: person}}
    expect: {outcome: apply, rule: direct-edits}
```

How they work:

- Rules are read top to bottom and **the first one that matches decides**. A rule can match on the kind of change (`actions`), the object's data class, tags and type, and the actor: `kinds` (`person`, `service`, `agent`), `groups_any`, and `owner` (the object's owner or not). A field left out matches everything.
- The outcome is `apply`, `wait` with `approver: owner` or `approver: security`, or `refuse`. **A change that no rule matches waits for the owner.**
- **Rules never give a right.** The MODIFY check comes first; a person without it can only file a change request. A waiting change is approved by someone else in the approver role, unless the rule says `self_approval: true`.
- **Security decides a data class and governed tags.** A change of class, up or down, and a change of any tag never apply at once for a person outside the security group and never wait for anyone else, whoever asks: the owner, another holder of MODIFY, a service or an agent. A rule that names `class_raise`, `class_lower` or `tag` may only refuse it or leave it to security; one that tries anything else is refused when the file is loaded, with a message that names the rule. A rule that matches every action does not reach them either. A rule file written for an earlier version that lets tags or a raise apply at once has to be changed before it loads.
- **A member of the security group decides alone.** When such a person holds MODIFY on the object, their own change of class or of a tag applies at once. Membership of the group alone gives no right to change an object.
- **Deleting a file of the two highest classes waits for security** too; see [Uploaded files](#uploaded-files). Rule files do not decide deletions.
- **The file is tested configuration.** It carries its own tests, every rule must be used by one, and a file that fails is never applied: startup stops, and `SIGHUP` or `POST /v1/change-rules/reload` keeps the set in force and records the refusal.
- A change that waits becomes a change request with the rule's name on it. The owner role is any holder of MODIFY on the object; the security role is the security group of `tags.yaml`, whose members need BROWSE on the object to see the request. When an owner approves a request that the rules would send to security had the owner made the change, the request is passed on to security.
- The object's page tells the person, for each action, what the rules will do before they save, and the audit record of an applied change names the rule that let it through.

Without `files.change_rules` the built-in rules apply: a person who holds MODIFY changes descriptions at once, and a class or a tag waits for security.

Today the rules decide changes of description, tags and data class, made by people. The names `owner`, `retention`, `grant`, `upload`, `delete` and `restore` are accepted in `actions` for the changes that will follow, and agents and services cannot change metadata yet. An `operators` approver role does not exist yet.

### Uploaded files

Open-source Unity Catalog keeps no file contents: a client writes to a volume's storage itself. So when a person adds a file through Ostrog, Ostrog keeps the bytes, in a store chosen in `ostrog.yaml`. Uploads are off until a store is configured. There are two:

| `uploads.store` | Where the bytes are | Use it when |
| --- | --- | --- |
| `disk` | A directory on the machine Ostrog runs on | One server, or several that share a file system |
| `s3` | A bucket of an S3-compatible object store: MinIO, Ceph, AWS S3 | Several servers, or files that must not depend on one machine's disk |

```yaml
uploads:
  store: s3                      # or disk; left out, it follows from what is configured below
  s3:
    endpoint: https://minio.example.com:9000
    bucket: ostrog-uploads       # it has to exist; ostrog does not create buckets
    prefix: ostrog/              # optional folder inside the bucket
    region: us-east-1            # what requests are signed for; MinIO accepts any
    virtual_host: false          # true addresses the bucket as a host name, as AWS S3 prefers
    access_key_env: OSTROG_S3_ACCESS_KEY   # names of environment variables, never the keys
    secret_key_env: OSTROG_S3_SECRET_KEY
  dir: /var/lib/ostrog/uploads   # for store: disk; for ostrog alone, readable only by its user
  max_bytes: 104857600           # per file; 100 MiB when left out
  extensions: [csv, tsv, json, parquet, xlsx, pdf]   # when left out: common data, document, image, sound and archive types
  grace: 720h                    # how long a deleted file can be restored; 30 days when left out
```

- **Who may add.** A person who holds CREATE_VOLUME on the schema. A refusal is recorded.
- **What it becomes.** An object of type `file` in that schema, owned by the uploader, with the schema's default data class or a chosen one that is not above the schema's maximum. It is in the catalog, has a page, a description, tags, versions and change requests like any other object.
- **Its name.** The object is named after the file: Cyrillic letters are written in Latin ones (`нові ціни.csv` becomes `novi_tsiny`), and a name in another script becomes `file_` and a random part. The person may give another name.
- **Who may read it.** Whoever the grants and policies let read the object. A file cannot be filtered by row or masked by column, so a policy that would do either refuses the download as a whole. Every download, allowed or not, is in the audit log. The file is always sent as a download, never shown by the browser; a preview is data in JSON, under the same decision and with its own audit record (`upload.preview`), and only images and PDFs are shown as they are.
- **No audit, no upload.** The upload is on record, with the file's size and SHA-256, before the object exists. When the record cannot be written, nothing is kept.
- **Where things are.** The bytes are in the directory or the bucket under names Ostrog generates, never under anything a caller sent. The S3 store uses three operations (put, get and delete an object), so its key needs only those on the bucket; requests are signed with AWS Signature Version 4, and a file is checked against its SHA-256 by the store on the way in. What each file is, whose it is and its checksum are a row in the table `uploads` beside the audit log, so uploads outlive a restart. Back up the directory or the bucket together with that database.

- **What kind it is.** Data, document, image, audio, video, archive or code, from the extension. It is a filter of the catalog and of the files.
- **Its columns.** The header of a CSV, TSV or Excel file (the first sheet) and the columns of a Parquet file, up to 200, are columns of the object, so a file is found by them. Files over 32 MiB in Excel or Parquet are not looked into. Files added before this have none until they get new contents.
- **Seeing it.** The preview shows the first 50 rows of CSV, TSV, Excel and Parquet and the first 64 KiB of a text. An image (PNG, JPEG, GIF, WebP) or a PDF is shown in the page (`GET /v1/files/{name}/view`, recorded as `upload.view`) when its first bytes are what its name says; it is sent with a policy that lets it load nothing.
- **Folders.** A file may be in a folder, such as `reports/2026`, at most five deep. A holder of MODIFY moves it (`PATCH /v1/files/{name}`); the object keeps its name and its grants. Folders carry no rights.
- **New contents.** A holder of MODIFY gives the file new contents of the same type (`PUT /v1/files/{name}/contents`). The earlier contents are kept, listed and downloaded by whoever may read the file (`?version=2`), and are removed for good together with it. The columns follow the new contents.
- **Deleting is soft first.** The file's owner, or a holder of MANAGE on it, deletes it. The owner is the uploader until ownership is passed on. It leaves the catalog at once and nobody can read it, but the bytes are kept for the grace period, and during it the same people can restore it with the class, description and tags it had. When the grace period ends, a separate job removes the bytes for good. Each of the three steps is in the audit log before it happens; when the record cannot be written, nothing is deleted, restored or removed.
- **A file of the two highest data classes is deleted after security approves.** The two highest classes of the ladder in `tags.yaml` are protected (never the lowest one, so a ladder of two classes protects one). When the owner or a holder of MANAGE deletes such a file, nothing is deleted: the answer is 202 with a request that waits in the review queue, and the file stays readable. A member of the security group other than the requester approves it, and the file is then deleted with the usual grace period, or rejects it with a reason. The class that counts is the one the file has when the deletion is asked for. Asking again while a request waits returns that request. A person who may delete the file and is in the security group deletes it at once; membership of the group alone gives no right to delete. The audit record of an approved deletion names the approver, the requester and the request.
- **The grace period is 30 days, and an operator can change it.** `uploads.grace` in the configuration file sets another value. A member of the [operators group](#the-operators-group), or the admin token, stores a period of 1 to 365 whole days on the Operations screen or with `PUT /v1/settings/uploads`; the stored period wins over the file, and removing it (`DELETE`) returns to the file's value or the default. The change is written to the audit log before it is made, with who made it and the old and new value, and it needs no restart: every process reads the period from the database when a file is deleted, so all of them use it for the next deletion. The date a file is removed for good is set when it is deleted, so a change applies to later deletions only; a file deleted earlier keeps its date. The setting does not touch the approval by security for files of the two highest classes. It lives in the table `upload_settings` beside the audit log; where the service's database role may not create tables and the table is missing, the setting answers 503 with the reason and the file's value keeps applying.
- **A name is used once.** While a file is deleted, and after it is removed, its name is not given to another object: the history of the old object would mix with the new one's.

With the `disk` store several processes need the same directory; with `s3` they share the bucket. The S3 store is tested on every pull request against an S3-compatible server that checks request signatures (Versity Gateway); MinIO, Ceph and AWS S3 speak the same protocol but are not part of the tests. Other kinds of storage (Azure Blob, Google Cloud Storage) are not supported. Engines do not read these files: Trino and the credential guard do not know them. A deletion never covers more than one file, and rule files do not decide deletions.

### Connected buckets

Files that already lie in a bucket of an S3-compatible store (MinIO, Ceph, AWS S3) are shown where they lie. Ostrog lists and reads the bucket and never writes to it, so give it a key that may only list the bucket and get its objects. Uploads have to be configured.

```yaml
file_sources:
  - name: archive                          # what people see as the source
    endpoint: https://minio.example.com:9000
    bucket: company-docs
    folder: shared/                        # optional: only what is below it
    access_key_env: OSTROG_ARCHIVE_KEY     # names of environment variables, never the keys
    secret_key_env: OSTROG_ARCHIVE_SECRET
    catalog: files                         # a catalog of its own, not one of Unity Catalog or Trino
    owner: user:alice                      # owns the catalog until ownership is passed on
    schemas: {"HR documents": files.hr}    # optional: a folder at the top into a schema of your choice
    max_files: 10000                       # the default; the listing stops there and says so in the service log
```

- **Where files go.** A folder at the top of the bucket is a schema (`Звіти 2026` is `files.zvity_2026`), files at the top are in `files.root`, and deeper folders are folders. An object is named after its file with a mark made from the whole key, so two files never share a name. Keys with a part that begins with a dot, and the leftovers of table formats, are left out.
- **Closed first.** What is found waits in Unsorted until security gives its schema a class. After that a file has a class, tags, a description, grants, a preview and a page like an uploaded one, and policies apply. Every read is in the audit log.
- **Read only.** Moving, new versions and deleting are refused. Whoever has the bucket's own keys still reads it past Ostrog.
- **Following the bucket.** It is listed again with every discovery (`unity_catalog.discover_interval`, 5 minutes by default) by every process: new files appear, removed ones are closed, changed ones are read anew. Up to 200 new or changed CSV, Excel and Parquet files in one run are opened for their columns. The files are on record as one run, not one by one. A bucket that does not answer keeps what was known about it. After a restart the files are back once the first listing is done.
- **Renaming** a file in the bucket makes another object: its description, tags and grants of its own do not follow.

### Schemas

A schema's default class decides what happens to an object found or added in it. Classes start in `tags.yaml` (`schema_defaults`, `schema_max`); the Schemas screen and the API set the rest:

- **Making one.** A person who holds CREATE_SCHEMA on a catalog listed under `unity_catalog.discover_catalogs` makes a schema with a description and a class for its new objects (`POST /v1/schemas`). Ostrog makes it in Unity Catalog and the person owns it. Schemas of databases behind Trino are not made here.
- **What waits.** An object found in a schema without a class stays closed to everybody. The Unsorted screen (`GET /v1/unsorted`) lists them for operators and security, by schema. A member of the security group gives the schema a class (`PATCH /v1/schemas/{name}`), and its objects are registered with it at once. The class is never above `schema_max`, and objects that are registered already keep theirs.
- **Descriptions** are changed by a holder of MODIFY on the schema.
- **Audit first**, as everywhere: `schema.create`, `schema.classify`, `schema.describe`. What is set is a row of `schema_settings` beside the audit log, wins over the files, and reaches every process within five seconds.

**Databases connected to Trino.** `trino.discover_catalogs` names Trino catalogs (they have to be in `trino.catalogs`) whose tables and views Ostrog finds by itself, so PostgreSQL, MySQL, ClickHouse and whatever else Trino reads are in the catalog without a list by hand. Ostrog reads names and types from the catalog's `information_schema`, as the user `ostrog-discovery` with a credential derived from the path key (`opa_path_key_env`, which is required). The gateway lets that caller see names in the served catalogs and nothing else: it cannot open a table. The run is one audit record; what it is refused is recorded each time. With `trino.service_user` set, the query runs as that user. A database that does not answer keeps what was known about it.

### Changing access at run time

`grants.yaml` is where grants and owners start. The owner of a catalog, a schema or an object, or a holder of MANAGE on it, changes them on the Permissions screen or through the API:

| Call | What it does |
| --- | --- |
| `GET /v1/access` | The catalogs, schemas and objects whose access the caller may look at |
| `GET /v1/access/{name}` | The owner, the caller's own privileges and, for those who manage it and for security, every grant with where it was given |
| `POST /v1/access/{name}/grant`, `/revoke` | `{"grantee": "group:sales", "privileges": ["BROWSE", "SELECT"]}` |
| `POST /v1/access/{name}/owner` | `{"grantee": "user:bob"}`: the owner, or a holder of MANAGE one level up, passes ownership on |
| `GET /v1/principals`, `GET /v1/principals/{ref}/access` | Who can receive access, and what one of them was given; for those who manage something and for security |

- **Audit first.** Each privilege is its own change with its own record (`grant.create`, `grant.revoke`, `ownership.transfer`), written before the change is made. When it cannot be written or the change cannot be stored, nothing changes. A refused attempt is recorded as `grant.refused`.
- **Stored changes win over the file.** They are rows of the table `grant_changes` beside the audit log, only ever added, applied in order on top of `grants.yaml` at start and read by every process each five seconds. So a grant taken away here stays taken away even though the file still lists it; to give it back, give it here. A database role that may not create tables needs the table made once by its owner and SELECT and INSERT on it; without the table the file's grants apply and every change answers 503.
- **People only.** Agents and service principals change no access, whatever they hold.
- **Policies still apply on top.** A grant opens the way to an object; row filters, masks and denials of the policies in force hold for the new grantee too. A grant is not reviewed by security: whoever holds MANAGE decides alone.

### The operators group

`operators_group` in `ostrog.yaml` names one group. Its members run the operator actions under their own sign-in, with a provider token or a session of the web interface: they reload the policies and the change rules, sync people and groups, run catalog discovery, check a policy draft without applying it, and set how long a deleted file can be restored. Each action is in the audit log under that person's name. A signed-in person outside the group is refused, and the refusal is recorded. Agents and connectors are never operators, whatever their groups.

Without `operators_group` nobody is an operator, and these actions need the admin token as before. The admin token keeps working beside the group; issuing tokens, `POST /v1/decisions` and the credential check stay with it alone. The group gives no access to data and no right to read the audit log: that is the security group's.

In Keycloak this is one more group, with the people who run the service as its members; it reaches Ostrog like any other group.

### People the directory does not hold

The provider can sign in a person whom Ostrog's directory has never seen. Keycloak, for one, has no SCIM endpoint of its own, so with it the directory is a file. `identity.oidc.unknown_users` says what happens then:

- `create`, the default: at their first valid token or sign-in the person becomes an active user with no groups and no attributes, and the audit log records it (`identity.user_created_at_sign_in`). They can sign in and see who they are. They get data only when a grant or a policy names their user id or one of their groups; with groups from the directory they have none, so they get nothing. With `groups_source: token` their groups are the token's, exactly as for anyone else, so there the provider's group mapping is what gives access.
- `refuse`: the token or the sign-in is refused and the refusal is recorded.

What stays true either way:

- A person the directory holds as inactive is refused and never created again.
- A machine client is never created: a service principal needs an owner, so it has to be registered.
- A directory sync leaves such a person alone until its source lists them; from then on the source decides, including making them inactive.
- They live in memory like the rest of the directory. After a restart they are created again at their next sign-in, with a new audit record.
- To block someone the directory's source does not list, disable them at the provider. Tokens they already hold work until they expire, and a session of the web interface until its idle time or lifetime ends; list them as inactive in the directory to end both at once.

Commands:

```text
ostrog serve -config ostrog.yaml [-audit-db path | -audit-postgres-dsn-env NAME]   run the services
ostrog validate-config -config ostrog.yaml          load everything and run the policy tests, then exit
ostrog validate-policies policies.yaml              run one policy file's tests
ostrog audit-verify -db audit.db | -postgres-dsn-env NAME   check the audit hash chain
ostrog mcp-stdio -config ostrog.yaml -agent A -user U
ostrog healthcheck                                  for container health checks
```

API on port 8181: `POST /v1/decisions`, `GET /v1/credentials/check`, `POST /v1/tokens` (admin token); `POST /v1/policies/validate`, `POST /v1/policies/reload`, `POST /v1/change-rules/reload`, `POST /v1/identity/sync`, `POST /v1/catalog/discover` (the admin token, or a person in the [operators group](#the-operators-group)); `GET /v1/policies` (an operator or a user in the security group: the policy set in force, read-only); `GET`, `PUT` and `DELETE /v1/settings/uploads` (the admin token or an operator: how long a deleted file can be restored, `{"grace_days": 14}` to store it, when [uploads](#uploaded-files) are configured); `GET /v1/audit`, `GET /v1/audit/verify`, `GET /v1/reviews` (a user in the security group; what waits for security, decided through `POST /v1/requests/{id}/approve` and `/reject`); `POST /v1/explain` (any user: the decision for a principal and an object, without reading data; about oneself, as the object's owner, or as security); `POST /v1/objects/class` and `POST /v1/objects/edit` (a user with MODIFY on the object: the data class, and the description and tags; the [change rules](#change-rules) decide whether the change applies, 200, or waits for approval, 202; a class and a tag wait for security unless the user is in the security group); `GET /v1/catalog/search` (any signed-in user: the objects they hold BROWSE on, with filter counts); `GET /v1/catalog/objects/{name}` (the same: one object's page with the actions this person is allowed), with `/versions` and `/versions/compare?from=1.0&to=2.1` for its history and `/requests` for the change requests on it; `GET /v1/catalog/schemas/{catalog.schema}/descriptions` (the descriptions of the schema's objects and columns the person may see, as CSV) and `POST /v1/descriptions/import` (a CSV of the same shape; a trial run unless `?apply=true`); `GET /v1/uploads/config`, `POST /v1/uploads?schema=…&file=…` (a user with CREATE_VOLUME on the schema: the request body is the file) and `GET /v1/files/{name}` (a user who may read the file), `DELETE /v1/files/{name}` (200 when deleted, 202 when the deletion of a file of the two highest classes waits for security), `POST /v1/files/{name}/restore` and `GET /v1/files/deleted` (the file's owner or a holder of MANAGE), when [uploads](#uploaded-files) are configured; `POST /v1/requests` (a person who may see the object: propose a new description or tag value, with a reason) and `POST /v1/requests/{id}/approve`, `/reject` and `/withdraw` (approve and reject: a person in the request's approver role other than the requester; withdraw: the requester); `GET /v1/session` (anyone: whether sign-in is offered and who is signed in); `GET /healthz`, `GET /readyz`, `GET /metrics`. Sign-in to the web interface, when configured: `GET /ui/auth/login`, `GET /ui/auth/callback`, `POST /ui/auth/logout`.

## Tests and checks

| Command | What it runs |
| --- | --- |
| `make test` | Unit tests with the race detector. Set `OSTROG_TEST_POSTGRES_DSN` to a scratch database to include the PostgreSQL audit tests; CI always does |
| `make cover` | The same with coverage. Fails below 85% of statements; the suite is at about 96% |
| `make lint` | golangci-lint: staticcheck, errcheck, govet, gosec, errorlint, bodyclose and others ([`.golangci.yml`](.golangci.yml)) |
| `make sec` | gosec on its own |
| `make vuln` | govulncheck: known vulnerabilities in dependencies and the standard library |
| `make integration` | 18 tests against the running stack: real Unity Catalog on PostgreSQL, real Trino, MCP, audit, metrics |
| `make smoke` | 13 quick end-to-end checks against the running stack |
| `make load` | Load test with [Locust](https://locust.io) (`pip install -r loadtest/requirements.txt`) |
| `make deploy-check` | The deployment files: Compose file, Kubernetes manifests against the API schemas, and the tests in `test/deploy/` (needs Docker and `kubectl`) |
| `make check` | Everything that needs no stack; `make tools` installs the analysis tools |
| `make web-check` | The web interface: type check, tests, and a check that everything it ships is under MIT, BSD or Apache-2.0 and listed in `NOTICE` |

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs all of it on every pull request and once a week: unit tests with the coverage threshold, static analysis, gosec, govulncheck, then the stack with integration, smoke and a short load test. Dependabot watches Go modules, Actions, the Docker base image and the load-test requirements.

### Load test baseline

`make load` mixes the calls Trino makes while planning a query (the hot path: a policy decision plus a synchronous audit record each), admin API calls, catalog calls through the guard and MCP tool calls. Runs on a 4-core, 16 GB virtual machine that also hosted Locust, Trino, Unity Catalog and PostgreSQL, 50 users for 30 seconds:

| Audit log in | Requests/s | p50 | p95 | p99 | Errors |
| --- | --- | --- | --- | --- | --- |
| SQLite file | about 1,000 | 28 ms | 54 ms | 78 ms | 0 of 30,547 |
| PostgreSQL (the local stack's setting), three runs | 730 to 1,020 | 25 to 35 ms | 78 to 130 ms | 130 to 210 ms | 0 of 81,224 |

Of these, the access-control calls from Trino are about nine in ten; MCP `query`, which runs a real query through Trino, takes 0.5 to 1 second. An audit write in PostgreSQL is a network round trip and a commit under a lock, where SQLite writes a local file; on this machine the difference stayed within the spread between runs.

A second set of runs, on 19 December 2026, on a laptop with an Apple M4 processor: the whole stack in containers that were given 10 cores and 12 GB, with the audit log in PostgreSQL, Locust 2.48.0, 50 users for 30 seconds, four runs:

| | Requests/s | p50 | p95 | p99 | Errors |
| --- | --- | --- | --- | --- | --- |
| All calls | 920 to 1,180 | 20 to 26 ms | 77 to 110 ms | 180 to 240 ms | 0 of 125,194 |
| Access-control calls from Trino | | 20 to 26 ms | 71 to 100 ms | 120 to 190 ms | |
| MCP `query` | | 290 to 390 ms | 0.8 to 0.9 s | | |

That stack also ran Keycloak and MinIO, but the load test signs its callers in with Ostrog's own tokens and uploads nothing, so neither took part in the load: these figures say nothing about sign-in through a provider or about the S3 store.

Treat all of these as a baseline for spotting regressions on the same machine, not as capacity figures: the load generator shared the CPU with everything it was testing.

## Running it for real

### Hardware

Ostrog itself is small; the machines are sized by what stands around it. Figures marked *measured* come from one run on a 4-core, 16 GB virtual machine (Intel Xeon, 2.3 GHz) with the example configuration and the audit log in a SQLite file. The load generator ran on the same machine, so read them as orders of magnitude.

| What | Figure | Kind |
| --- | --- | --- |
| Binary, with the web interface inside | 19 MB | measured |
| Memory after start, idle | 22 MB | measured |
| Memory under load (32 connections, 90,000 access-control decisions in 20 s) | 32 MB | measured |
| Processor time per access-control decision, audit record included | about 0.33 ms | measured |
| Throughput of that path on the 4 cores, shared with the load generator | about 4,500 decisions/s, p99 13 ms, no errors | measured |
| Validating one provider token (RS256, 2048-bit key) and resolving its principal | about 33 µs | measured |
| Audit log growth in SQLite | about 0.5 KB per record | measured |

What follows from them, as estimates and not as tested limits:

- **Agents that read PDF files need more: give the process 1 GB.** The first PDF takes it to about 340 MB for a second or two, because the reader is compiled then; the memory is returned after every file.
- **For Ostrog alone, 1 core and 256 MB of memory are enough to start with**, on any 64-bit Linux. Memory grows with the number of registered objects, grants and policies, which all live in memory; the measurement above had five objects and five policies, and nobody has measured a catalog of tens of thousands yet.
- **Plan disk for the audit log, not for the binary.** Trino asks several questions per query, and each one is a record, so count records, not queries. A million records a day is about 0.5 GB a day in SQLite. The same figure for PostgreSQL has not been measured.
- **With the audit log in PostgreSQL, every decision is a commit there.** The database's disk and its distance from Ostrog set the latency; see the [load test baseline](#load-test-baseline) for both storages side by side.

Unity Catalog, Trino, PostgreSQL and the identity provider have their own requirements, set by their own documentation and by your data, and Trino's dwarf everything here. The whole local stack, with Locust beside it, runs on the 4-core, 16 GB machine used for the baseline.

### Metrics

`GET /metrics` on the API port serves Prometheus metrics. Set `metrics_token_env` to make it require a bearer token.

| Metric | What it tells you |
| --- | --- |
| `ostrog_audit_records_total{component,decision}` | Every decision, by where it was taken (`gateway`, `guard`, `mcp`, `token`, `policy`, ...) and how it went (`allow`, `deny`, `error`) |
| `ostrog_audit_append_errors_total{reason}` | Audit records that could not be written, which means actions that were refused. `canceled` is a caller that went away; alert on `failed` |
| `ostrog_audit_append_duration_seconds` | How long one audit write takes: the floor under every decision |
| `ostrog_http_requests_total{listener,code}`, `ostrog_http_request_duration_seconds{listener}` | Traffic and latency of the API, the guard and MCP |
| `ostrog_operations_total{operation,result}`, `ostrog_operation_last_success_timestamp_seconds{operation}` | Identity sync, catalog discovery and policy reloads: alert when the last success grows old |
| `ostrog_registered_objects`, `ostrog_policies`, `ostrog_audit_backend`, `ostrog_build_info` | What the process is running with |

Labels never carry a user, an object or a query. Who did what is in the audit log, which only the security group reads.

```yaml
scrape_configs:
  - job_name: ostrog
    static_configs:
      - targets: ["ostrog:8181"]
    # authorization: {credentials_file: /etc/prometheus/ostrog-metrics-token}   # with metrics_token_env
```

### Where the audit log lives

| | SQLite file (`audit_db`) | PostgreSQL 14+ (`audit_postgres_dsn_env`) |
| --- | --- | --- |
| Processes writing | One | Any number: appends are serialised by an advisory lock, so all of them write one gapless hash chain |
| Survives the loss of the host | Only if you back the file up | With the database's own replication and backups |
| Append-only | Triggers refuse `UPDATE` and `DELETE` | Triggers refuse `UPDATE`, `DELETE` and `TRUNCATE`, and the service can run as a role that cannot remove them |
| Verify | `ostrog audit-verify -db FILE` | `ostrog audit-verify -postgres-dsn-env ENV_NAME` |

For PostgreSQL, keep owning the table and writing to it apart. Let an owner role create the table once (start ostrog as that role, or run `audit-verify`), then run the service as a role that holds only `USAGE` on the schema `SELECT, INSERT` on `audit` and on `object_versions`, the table beside it that keeps accepted changes to objects, and on `grant_changes`, which keeps changes of grants and owners, `SELECT, INSERT, UPDATE` on `schema_settings`, which keeps what people set about schemas, `SELECT, INSERT, DELETE` on `upload_versions`, which keeps the earlier contents of files, and `SELECT, INSERT, UPDATE` on `change_requests`, which keeps change requests and their decisions, and `SELECT, INSERT, UPDATE, DELETE` on `uploads` when uploads are configured (DELETE takes back the row of an upload whose audit record could not be written), and `SELECT, INSERT, UPDATE, DELETE` on `shared_state`, which keeps sign-ins in progress, the sessions of the web interface, the hashes of issued tokens, the people created at first sign-in, the object ids the guard has seen and the announcements of reloads. When the tables and the triggers exist, ostrog changes nothing in the schema, so that role is enough, and it cannot update, delete or truncate audit records or versions, or drop the triggers. After an upgrade that adds a table or a column, start ostrog once as the owner role again, then grant the service's role its rights on the new table. The local stack keeps the audit log in PostgreSQL; see [`deploy/postgres/init`](deploy/postgres/init).

Whichever storage you use, a database administrator can still rewrite history, and nobody can see from the chain alone that its newest records were cut off. The hash chain makes a rewrite detectable only against a head you kept elsewhere: export the head that `audit-verify` prints, on a schedule, to a system the database's administrators do not control.

### More than one process

With the audit log in PostgreSQL, several ostrog processes can run from the same configuration files. Here is what they share and what they do not, today:

| Shared | Per process |
| --- | --- |
| The audit log: one chain, written and read by all of them | |
| Tokens issued by `POST /v1/tokens`: only their hashes are stored, and a token works on every process until it expires. When a principal's tokens are revoked on one process, the others stop taking them within 30 seconds; a suspended agent or a disabled person is refused at once everywhere the directory knows it | |
| Access tokens of the identity provider: every process validates them by itself | |
| People created at first sign-in: created and recorded once, and known to every process from then on | |
| Sessions of the web interface and sign-ins in progress: one table beside the audit log. A person who signed in through one process is signed in on all of them, the provider's answer may reach any process, and signing out ends the session everywhere at once. The cookie value itself is never stored, only its hash | |
| Grants, classes, policies, change rules and connectors, as long as every process reads the same files | |
| Descriptions, tags and classes changed through the API or the interface: stored as versions beside the audit log; every process picks them up within five seconds | |
| Change requests and their decisions, among them the changes of class and of tags and the deletions of files that wait for security: one table beside the audit log; a request is decided once, whichever process takes the call, and it survives a restart | |
| Uploaded files: what they are is one table beside the audit log, picked up by every process within five seconds | The bytes of uploaded files with the `disk` store, unless every process uses the same directory (the `s3` store is shared) |
| The identity provider and Unity Catalog | Identity sync and table discovery on their schedule: each process runs its own, so for up to one interval two processes can answer differently |
| A reload of the policies or of the change rules, an identity sync or a discovery asked of one process through the API, the interface or SIGHUP: the others follow within five seconds, each from its own copy of the files | The files themselves: every process reads its own copy, so all of them have to get the same files |
| The guard's map of table and volume ids: an object looked up through one process may have its credentials asked for through another. An id no process has seen is refused, as before | |

What this gives you now:

- **An audit log that outlives the host**, and a second process that can take over, or run alongside, without forking or losing the chain.
- **Trino's access-control calls can be spread over several processes.** A class changed through the API on one process reaches the others within five seconds; until then they decide by the old one, so raise a class before the data that needs it arrives, not after.
- **The guard, MCP, the API and the web interface accept a caller on any process**, with provider tokens and with Ostrog's own. When the shared table cannot be read, a process refuses what it cannot check: it does not let it through.

**Reloading the files on several processes.** Change the files everywhere first, then ask one process to reload (`POST /v1/policies/reload`, the Operations screen, or SIGHUP). It checks and applies its copy and announces the version it arrived at; every other process reloads its own copy and compares. A process whose copy has not arrived yet keeps the set it has and tries again every fifteen seconds; after ten minutes it gives up and says so in its log. A file that fails its tests is applied nowhere. Every process writes its own `policy.apply` record.

There is no leader election: nothing in Ostrog needs one. Every listener can run on several processes behind a plain load balancer, without sticky sessions. Two things stay per process: the metrics (scrape every process) and the scheduled sync and discovery, which each process runs for itself.

### Running on Kubernetes

[`deploy/kubernetes/ostrog.yaml`](deploy/kubernetes/ostrog.yaml) is a Deployment of two processes, a Service for the three ports and a PodDisruptionBudget that keeps one process up during node maintenance. The header of the file lists what to create first: your image, a ConfigMap with the configuration files and a Secret with the values your `*_env` fields name. The containers run as a non-root user on a read-only file system, and a process takes traffic only when `/readyz` answers, which includes reaching the audit log.

What has to be true for more than one process:

- **The audit log is in PostgreSQL** (`audit_postgres_dsn_env`). A SQLite file belongs to one process; two pods would each have their own log, sessions and tokens.
- **Uploaded files, if you use them, are in the `s3` store.** The `disk` store works only with a volume that every pod mounts for reading and writing.
- **One public address.** `identity.oidc.browser.public_url` is the address of the Service as people see it, through your ingress with TLS. The manifest brings no ingress, because that part depends on your cluster.
- **Changing the configuration** is a change of the ConfigMap, then one reload. Kubernetes brings a changed ConfigMap to the pods with a delay of up to a minute or so; the processes wait for their copies as described above. A change of `ostrog.yaml` itself, or of the grants, classes or connectors, needs a restart: `kubectl rollout restart deployment/ostrog`.
- **Trino and the engines** point at the Service: `ostrog:8181` for access control, `ostrog:8082` for the guard.

How this was tested: the pieces above are tested in this repository with two processes over one PostgreSQL, in the unit tests and in the integration stack, where a second process runs beside the first and a caller is sent to either. The manifest is checked against the Kubernetes API schemas and applied in CI to a kind cluster of one node with the local stack around it ([How the deployment files are tested](#how-the-deployment-files-are-tested)). It has not run on a production cluster, with an ingress, real node maintenance or your storage, so try it in a test namespace first.

### The watchman's weekly report

`storozhovyi` ("сторожовий", the watchman) is a second, small binary that reads the audit log and nothing else. It is the first stage of taking stock of how an organisation really uses its data before rules are switched on: one report a week on what the log already holds.

```
storozhovyi report -db ostrog-audit.db                          the last seven days, as Markdown, to standard output
storozhovyi report -postgres-dsn-env WATCH_DSN -out report.md   the log in PostgreSQL, the report in a file only its owner reads
storozhovyi report -db ostrog-audit.db -to 2026-12-21 -days 14 -format json -top 50
```

The report has three parts:

1. **Who reaches what.** Records by way (Trino through the gateway, an agent over MCP, an engine calling the catalog through the guard, the API and the web interface), and the busiest paths: actor, the person an agent acted for, way, object, how many were allowed and refused.
2. **Refusals and ways around.** What was refused most often, callers the service could not tie to anyone it knows, objects for which the guard refused direct storage access, and refused actions on the service itself, such as an attempt to change the audit log.
3. **What changed since the period before.** New actors, new objects, and actors whose refusals at least doubled (ten or more).

What it does and does not do:

- **It only reads.** The SQLite file is opened read-only; in PostgreSQL every query runs in a `READ ONLY` transaction. Give it a role of its own that holds `USAGE` on the schema and `SELECT` on `audit`, nothing else. It is not part of the service, and the service runs the same with or without it.
- **It reads seven columns**: the record's number, time, actor, on-behalf-of, action, object and decision. Details, policies and request ids, where query texts, paths and reasons are, stay in the log.
- **Reading the database directly is not on record.** `GET /v1/audit` writes an `audit.query` record for every read; a role that reads the table does not. Until the service has a reader role of its own, who holds this role is the control.
- **The report names people and objects.** Treat it like the audit log: `-out` creates the file readable by its owner only. Names in it are the log's own text and are escaped, so a caller cannot shape the report through a name.
- **Not in this stage**, and said so at the end of every report: refusals by group or department (a record names the actor only), who is behind a direct catalog call (the guard does not know the caller), objects without an owner or a data class, queues of change requests, and systems that do not go through Unity Catalog, Trino or MCP.

To run it weekly, use your scheduler; for example with cron, every Monday at 06:00 UTC: `0 6 * * 1 WATCH_DSN=... storozhovyi report -postgres-dsn-env WATCH_DSN -out /var/lib/storozhovyi/$(date -u +\%F).md`. `make build` puts the binary in `bin/` beside `ostrog`. It has been run against the logs the tests write, in SQLite and in PostgreSQL, and not yet against the log of a real installation.

## Roadmap to production

In place:

- Decisions fail closed, and every one is on record before it takes effect.
- Tests against real Unity Catalog, PostgreSQL and Trino, static analysis, vulnerability scanning and a load test run on every pull request.
- Prometheus metrics, health and readiness checks, optional TLS on every listener, graceful shutdown.
- Access tokens of an OpenID Connect provider for people and for machine clients, on the security API and on MCP, and sign-in to the web interface through the same provider.
- The audit log in PostgreSQL, shared by several processes and writable by a least-privilege role.
- Several processes behind a load balancer: sessions, issued tokens, people created at first sign-in, the guard's ids and reloads are shared through one table beside the audit log. See [More than one process](#more-than-one-process) and [Running on Kubernetes](#running-on-kubernetes).
- Accepted changes to descriptions, tags and classes stored as numbered versions beside the audit log: they outlive a restart and reach every process.

Next, in this order:

1. **An anchor for the audit head** outside the database, written on a schedule, so that cutting records off the end of the log is detected without a manual export.
2. **Following renames.** Objects are tracked by name: a table renamed directly in Unity Catalog, not through the guard, becomes unregistered. It stays closed, but it has to be classified again.
3. **Retention that deletes.** The connector registry computes what has expired; deleting it is still left to the connector.
4. **More gateways and directory sources.** Trino is the gateway supported now. People and groups come from a file or SCIM 2.0; sign-in works with any OpenID Connect provider.

Boundaries that are part of the design, not items to finish:

- **Unprotected objects still rely on Unity Catalog's own grants.** The guard decides whether an object may leave through file credentials at all; who gets credentials for an object nobody protects is Unity Catalog's authorization.
- **Trino holds the storage credentials for protected data.** Storage must be reachable only from Trino and the catalog server. Ostrog cannot enforce that network rule for you.
- **The local stack is for development.** In it Trino accepts any user name without a password and nothing is served over TLS; a real deployment authenticates Trino's users and turns TLS on.

Later phases add lineage capture from the gateway, permission-aware search, automatic classification, ontology and data-quality monitoring. The product requirements and the feature comparison with managed Unity Catalog are in [docs/PRD.md](docs/PRD.md).

## Web interface

`ostrog` serves a web interface under `/ui/` on the API listener (`http://localhost:8181/ui/` in the local stack). It is our own code, written for Ostrog, in TypeScript and React.

What it does today:

- signs a person in through the identity provider, shows who they are and their groups, and signs them out, when `identity.oidc.browser` is configured; without it the interface offers no sign-in;
- starts a signed-in person on a page of their own: the search, the objects by type, their own objects, the change requests they may decide or have made (`GET /v1/home`), the latest changes to objects they may see, and the counts by data class and schema. The service state has its own page;
- gives a signed-in person the catalog: search by name, description, column or tag, with filters by type (table, view, volume, function, model, file), schema, data class, tag and owner. Every filter value shows how many objects it would leave. Results and counts cover only objects the person holds BROWSE on, and show metadata, never data; each search is in the audit log. The search is in the top bar of every page. Catalogs and schemas are a tree beside the results, and an object opens beside the list for a quick look, which is recorded like opening its page;
- opens an object's page: type, data class, owner, tags, description, whether this person may read the data, and the columns (a masked column, or any column of an object the person cannot read, by name only). The page offers the class change only to a person the service allows it to, and says why otherwise; a change of class, up or down, waits for security unless the person is in the security group. The save is checked again by the same rule, and a refused one is recorded;
- lets a person who holds MODIFY change the description, the tags and the class in place on the object's page, with tags only from the governed dictionary; a save that changes nothing is not a change. Before the save the page says which of these changes the change rules will make wait, and for whom; after it, what was applied and what was sent for approval;
- lets a person who may see an object but not edit it request a change to its description or to one tag, with a reason. The request goes to the object's nearest owner; any person who holds MODIFY on the object, except the requester, approves or rejects it, and a rejection needs a reason. A change that the [change rules](#change-rules) make wait is listed the same way and is decided by the role the rule names. An approved request is applied as that person's change, and the version it makes names the requester too. If the object changed after the request was filed, nothing is applied and the page shows the value the object has now. The requester can withdraw an open request. Every step is in the audit log. A request can also be for the description of one column. A change of data class cannot be requested yet;
- lists the [schemas](#schemas), empty ones included, with what each holds, makes new ones, and has a page for each with its description, objects and access; shows operators and security what was found and waits for a class;
- shows the files, where [uploads](#uploaded-files) are configured: every uploaded file the person may see, by schema, folder, kind and text, as a list or as tiles, sorted by name, size or date, with its class, owner and what the person may do with it. Several files are added at once, dropped on the page or chosen: the person picks one of the schemas they may add to and, if they wish, a data class, a description and a name for each file. Each file is sent by itself, so a refused one says why and does not hold back the others. The beginning of a CSV, TSV or text file is shown on request; the preview is decided and recorded like a download. Several files are deleted together after one confirmation, and the page says which were deleted, which wait for security and which failed;
- shows the access to a catalog, a schema or an object, and changes it: who owns it, what each person, group and agent holds there and what comes from above, and what the signed-in person holds. The owner or a holder of MANAGE gives and takes privileges and passes ownership on; see [Changing access at run time](#changing-access-at-run-time). The same screen shows what one person, group or agent was given and through which group. The full list is for those who manage the object and for security; anyone else who may see the object sees its owner and their own rights only;
- lets the owner of an uploaded file, or a holder of MANAGE, delete it: the page asks first and says what will happen, and after the deletion says until when the file can be restored. For a file of the two highest classes the page says that security decides, sends the request and keeps the file. A screen of deleted files lists what the person may still restore, with who deleted each file and until when, and restores it;
- gives the security role its review queue: every change that waits for security, which is each change of a data class or of a governed tag and each deletion of a file of the two highest classes asked for by someone outside security, and whatever the change rules send there, with the object, the current and the requested value, who asked and when. A member of the security group approves or rejects each one, a rejection needs a reason, and the requester reads it on the object's page. Until the decision the old value applies. The link is shown only to that role, and the service refuses the queue and every decision to anyone else. A member of the security group who may change the object still changes its class and tags alone and at once;
- explains access: for a person or an agent (alone or acting for a user) and an object it shows the decision the policy service would give, the reason, the row filters, the column masks and the policies behind it. No data is read for the answer, and nothing is asked until the person presses the button. Anyone asks about themselves on objects they may see; the owner of an object about anyone on that object; security about anyone. Any other question is refused, and every question and refusal is in the audit log;
- gives the security role the audit log, the newest records first: ready-made views (refusals, changes of rights, files, changes of objects, sign-ins), a search by any part of the actor, action or object, a period, and exact conditions by actor, the user acted for, object, action, decision, request id and time. Above the records are the counts of everything that matches: over time with the refusals marked, and by action, actor and object; a click on a value narrows the search to it. A record opens in its place with its hashes and details; all records of one request, a check of the hash chain that names the first broken record, and the records shown saved as CSV or JSON. Opening the screen reads the log once; after that it reads only when the person asks, because every read of the log is itself recorded. An object's page has the records of that object in a tab, for the same role;
- gives operators and security the policies in force: the version of the set, each policy with its effect, description, row filter or mask, and the version of the change rules. Nothing is edited there: policies live in files. A member of the [operators group](#the-operators-group) also gets the operator actions: reload the policies, reload the change rules, sync people and groups, find new tables in the catalog, and check a policy draft without applying it. When uploads are configured, the same person sets there for how many days a deleted file can be restored: the page shows the period in force and whether it comes from this setting, the configuration file or the default, saves a new one, and returns to the configuration's value. A reload that fails its tests shows the error with the version that stays in force. The browser never holds the admin token: each action runs in the person's own name;
- exports the descriptions of a schema's objects and columns as a CSV file (`object`, `column`, `description`) and imports a file of the same shape. An import is first a trial run: it writes nothing and says for each row whether the description would change, stay as it is, wait for approval or be refused, and why. The real import is offered only after a trial run of the same file. It applies the rows the person may change, each as its own audited change with its own version, and reports the others without stopping; a row the [change rules](#change-rules) make wait becomes a change request. An import changes descriptions only: any other column of the file is ignored and named in the answer. An object that does not exist and one the person may not see get the same refusal. The file is limited to 1 MiB and 5000 rows unless `descriptions_import` in `ostrog.yaml` says otherwise. A cell that a spreadsheet would run as a formula is exported with an apostrophe in front, and the import takes it off again;
- shows the object's version history to anyone who may see the object: every accepted change with its number, who made it and when, and which fields changed from what to what. A change of data class advances the major number, any other the minor one. Two versions can be compared. Versions are only ever added: an attempt to change or remove one is refused and recorded;
- shows the service state: whether the service is ready, the policy version in force, the number of registered objects and where the audit log is kept;
- works in Ukrainian and English;
- carries the Ostrog logo and name.

That is all of it. The interface offers only what works end to end: a screen is added when its API route exists and the whole path is tested. The object page lists only the actions that exist.

How it is built:

- Static files embedded in the binary. Nothing is loaded from another origin, so it works with no internet access.
- Sent with a Content-Security-Policy that forbids inline scripts and framing.
- It holds no token and has no rights of its own; a failed request is shown as an error, never as an empty result.

How sign-in works:

- The authorization code flow with PKCE, a state bound to the browser that started it, and a nonce. Ostrog shows no password form and never sees a password.
- Ostrog exchanges the code and validates the ID token itself, then drops it. The browser gets one cookie with a random value: `HttpOnly`, `Secure`, `SameSite=Lax`, for this host only. No token is readable by the page or kept in the browser's storage.
- The session names a person and nothing more. Every request looks them up in the directory, so a disabled person is out at their next request. A session ends after `idle_ttl` without requests (30 minutes by default) and at `session_ttl` at the latest (8 hours).
- A request that changes something must carry the session's anti-forgery value in a header and come from the service's own origin; another site cannot use the cookie to act for the person. Requests with a bearer token are not affected.
- After sign-in the browser returns only to a page of the interface.
- Sign-in, sign-out and every refused sign-in are in the audit log, without any token, code or cookie value.
- `public_url` must be `https`, because the cookie is sent over HTTPS only; `insecure_http: true` lifts this for a provider and a service on your own machine.
- Sessions live in the memory of one process, like the other run-time state ([More than one process](#more-than-one-process)): a restart signs everyone out, and with several processes a person has to reach the one that holds their session.
- Everything it ships is under MIT, BSD or Apache-2.0 and listed in `NOTICE`; CI fails otherwise.

`make web` builds it into `internal/webui/dist` (Node 22 or newer), and the Docker image builds it by itself, so `make up` is enough to see it. A binary built without it answers `/ui/` with a message that says so.

## Repository layout

| Path | What it holds |
| --- | --- |
| `cmd/ostrog/` | The binary |
| `cmd/storozhovyi/`, `internal/storozhovyi/` | The watchman: a separate binary that reads the audit log and writes the weekly report |
| `internal/` | One package per capability: `identity`, `grants`, `tags`, `policy`, `audit`, `authz`, `gateway`, `catalog`, `connectors`, `brain`, `mcpserver`, `api`, `metrics`, `config` |
| `web/` | The web interface: TypeScript and React, built with Vite |
| `internal/webui/` | Serves the built interface from the binary |
| `examples/` | A complete example configuration |
| `deploy/` | Docker Compose stack: PostgreSQL, Unity Catalog, Trino, two ostrog processes; `deploy/kubernetes/` holds the Kubernetes manifest and `deploy/kubernetes-local/` the same stack for a local cluster |
| `test/integration/`, `test/deploy/`, `scripts/`, `loadtest/` | Integration tests, tests of the deployment files, seed, smoke and local-cluster scripts, Locust scenarios |
| `docs/PRD.md` | Product requirements and the feature comparison |
| `docs/logo/` | The Ostrog logo: mark, wordmark and the coloured mark used above |

## Contributing

A change starts as an issue that says what should behave differently, then code with tests; `make check` must pass. Improvements that belong in the catalog itself are proposed upstream to Unity Catalog.

## Licence and trademarks

Apache License 2.0, see [LICENSE](LICENSE). Ostrog is an independent project. It is not affiliated with or endorsed by Databricks or the Linux Foundation. Unity Catalog is a project of LF AI & Data; Databricks is a trademark of Databricks, Inc.
