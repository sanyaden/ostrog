"""Load test for ostrog on the local stack (deploy/compose.yaml).

    make up seed
    make load            # 30 s, 50 users, results in loadtest/results/

Four kinds of traffic, mixed by weight:

* AccessControl  - the calls Trino makes for every query: allow, row filters, column masks.
                   This is the hot path: each one is a policy decision plus an audit record.
* AdminAPI       - decision explanations for operators.
* Guard          - catalog calls proxied to Unity Catalog, and refused credential requests.
* Agent          - MCP tool calls (search, get) and, rarely, a governed query through Trino.

Run one class alone with, for example:  locust -f loadtest/locustfile.py AccessControl
"""

import itertools
import json
import os

from locust import HttpUser, between, constant, events, task

API = os.environ.get("OSTROG_API_URL", "http://127.0.0.1:8181")
GUARD = os.environ.get("OSTROG_GUARD_URL", "http://127.0.0.1:8082")
MCP = os.environ.get("OSTROG_MCP_URL", "http://127.0.0.1:8090")
ADMIN = os.environ.get("OSTROG_ADMIN_TOKEN", "")
KEY = os.environ.get("OSTROG_OPA_PATH_KEY", "")
UC = "/api/2.1/unity-catalog"

USERS = ["alice", "bob", "carol", "rita", "dave"]
TABLES = [("tpch", "tiny", "customer"), ("tpch", "tiny", "orders"), ("tpch", "tiny", "nation"), ("lake", "hr", "candidates")]
_ids = itertools.count(1)


@events.test_start.add_listener
def _require_settings(environment, **_):
    if not ADMIN or not KEY:
        raise SystemExit("set OSTROG_ADMIN_TOKEN and OSTROG_OPA_PATH_KEY (see deploy/.env)")


@events.quitting.add_listener
def _judge(environment, **_):
    """The run fails when more than MAX_FAIL_RATIO of the requests failed (default 1%)."""
    limit = float(os.environ.get("MAX_FAIL_RATIO", "0.01"))
    total = environment.stats.total
    if total.num_requests == 0 or total.fail_ratio > limit:
        print(f"load test failed: {total.num_failures} of {total.num_requests} requests failed")
        environment.process_exit_code = 1
    else:
        environment.process_exit_code = 0


def trino_input(user, action):
    return {"input": {"context": {"identity": {"user": user, "groups": []}, "queryId": f"load-{next(_ids)}"}, "action": action}}


def table_resource(cat, schema, table, columns=None):
    res = {"catalogName": cat, "schemaName": schema, "tableName": table}
    if columns:
        res["columns"] = columns
    return {"table": res}


class AccessControl(HttpUser):
    """What Trino asks ostrog while it plans one query."""

    host = API
    weight = 6
    wait_time = constant(0)

    def on_start(self):
        self.user = USERS[next(_ids) % len(USERS)]
        self.base = f"/v1/data/{KEY}/trino"

    def ask(self, path, name, action):
        with self.client.post(self.base + path, json=trino_input(self.user, action), name=name, catch_response=True) as r:
            if r.status_code != 200:
                r.failure(f"HTTP {r.status_code}")
                return
            body = r.json()
            if path == "/allow" and "result" not in body:
                r.failure("no result")

    @task(5)
    def allow_select(self):
        cat, schema, table = TABLES[next(_ids) % len(TABLES)]
        self.ask("/allow", "trino allow", {"operation": "SelectFromColumns", "resource": table_resource(cat, schema, table, ["name", "phone"])})

    @task(2)
    def row_filters(self):
        self.ask("/rowFilters", "trino rowFilters", {"operation": "GetRowFilters", "resource": table_resource("tpch", "tiny", "customer")})

    @task(2)
    def column_masks(self):
        cols = [
            {"column": {"catalogName": "tpch", "schemaName": "tiny", "tableName": "customer", "columnName": c, "columnType": t}}
            for c, t in [("name", "varchar(25)"), ("address", "varchar(40)"), ("phone", "varchar(15)"), ("acctbal", "double")]
        ]
        self.ask("/columnMask", "trino columnMask", {"operation": "GetColumnMask", "filterResources": cols})

    @task(1)
    def execute_query(self):
        self.ask("/allow", "trino allow", {"operation": "ExecuteQuery"})


class AdminAPI(HttpUser):
    host = API
    weight = 1
    wait_time = between(0.05, 0.2)

    @task
    def decision(self):
        cat, schema, table = TABLES[next(_ids) % 3]
        self.client.post(
            "/v1/decisions",
            json={"principal": "user:" + USERS[next(_ids) % len(USERS)], "object": f"{cat}.{schema}.{table}"},
            headers={"Authorization": "Bearer " + ADMIN},
            name="api decisions",
        )

    @task
    def ready(self):
        self.client.get("/readyz", name="api readyz")

    @task
    def metrics(self):
        self.client.get("/metrics", name="api metrics")


class Guard(HttpUser):
    host = GUARD
    weight = 1
    wait_time = between(0.05, 0.2)

    def on_start(self):
        r = self.client.get(UC + "/tables/main.hr.candidates", name="guard get table (proxied)")
        self.protected_id = r.json().get("table_id", "") if r.status_code == 200 else ""

    @task(3)
    def list_schemas(self):
        self.client.get(UC + "/schemas?catalog_name=main", name="guard list schemas (proxied)")

    @task(1)
    def refused_credentials(self):
        with self.client.post(
            UC + "/temporary-table-credentials",
            json={"table_id": self.protected_id, "operation": "READ"},
            name="guard credentials (refused)",
            catch_response=True,
        ) as r:
            if r.status_code == 403:
                r.success()
            else:
                r.failure(f"expected 403, got {r.status_code}")


class Agent(HttpUser):
    """An AI agent acting for a user over MCP (streamable HTTP, one JSON response per call)."""

    host = MCP
    weight = 2
    wait_time = between(0.05, 0.2)

    def on_start(self):
        def token(principal):
            r = self.client.post(API + "/v1/tokens", json={"principal": principal}, headers={"Authorization": "Bearer " + ADMIN}, name="api tokens")
            r.raise_for_status()
            return r.json()["token"]

        self.headers = {
            "Authorization": "Bearer " + token("user:bob"),
            "X-Ostrog-Agent-Token": token("sp:research-agent"),
            "X-Ostrog-Session": f"load-{next(_ids)}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-06-18",
        }

    def call(self, name, tool, arguments):
        body = {"jsonrpc": "2.0", "id": next(_ids), "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
        with self.client.post("/", data=json.dumps(body), headers=self.headers, name=name, catch_response=True) as r:
            if r.status_code != 200:
                r.failure(f"HTTP {r.status_code}: {r.text[:120]}")
                return
            reply = r.json()
            if "error" in reply or reply.get("result", {}).get("isError"):
                r.failure(str(reply)[:160])

    @task(6)
    def search(self):
        self.call("mcp search_assets", "search_assets", {"query": "customer"})

    @task(3)
    def get(self):
        self.call("mcp get_asset", "get_asset", {"name": "tpch.tiny.customer"})

    @task(1)
    def query(self):
        self.call("mcp query (through Trino)", "query", {"sql": "select name, phone from tpch.tiny.customer limit 5", "max_rows": 5})
