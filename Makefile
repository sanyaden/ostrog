# Common tasks. "make help" lists them.
SHELL := /bin/bash
COMPOSE := docker compose --project-directory deploy -f deploy/compose.yaml
GOBIN := $(shell go env GOPATH)/bin
STACK_ENV = set -a && . deploy/.env && set +a

# Tool versions used by "make tools" and by CI.
GOLANGCI_LINT_VERSION := v2.14.0
GOSEC_VERSION := v2.30.0
GOVULNCHECK_VERSION := v1.11.0
KUBECONFORM_VERSION := v0.7.0
# The Kubernetes version the manifests are checked against.
KUBERNETES_VERSION := 1.32.0

.PHONY: help web web-check build test cover lint sec vuln check tools env up down logs seed integration smoke load deploy-check k8s-up k8s-forward k8s-status k8s-down

help: ## Show this list
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

web: ## Build the web interface into internal/webui/dist (needs Node 22 or newer)
	cd web && npm ci --no-audit --no-fund && npm run build

web-check: ## Type check, tests and licence check of the web interface
	cd web && npm ci --no-audit --no-fund && npm run typecheck && npm test && npm run licenses

build: ## Build the ostrog and storozhovyi binaries into bin/ (run "make web" first to include the interface)
	CGO_ENABLED=0 go build -trimpath -o bin/ostrog ./cmd/ostrog
	CGO_ENABLED=0 go build -trimpath -o bin/storozhovyi ./cmd/storozhovyi

test: ## Unit tests with the race detector
	go test -race -count=1 ./...

cover: ## Unit tests with coverage; fails below COVERAGE_MIN (default 85%)
	./scripts/coverage.sh

lint: ## Static analysis: golangci-lint (staticcheck, errcheck, gosec, govet and more)
	golangci-lint run ./...

sec: ## Security scan of the code with gosec
	$(GOBIN)/gosec -quiet -tests=false -exclude-dir=internal/testenv ./...

vuln: ## Known vulnerabilities in dependencies and the standard library
	$(GOBIN)/govulncheck ./...

check: ## Everything CI runs without the stack
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...
	go vet -tags integration ./test/...
	$(MAKE) cover lint sec vuln
	go run ./cmd/ostrog validate-policies examples/policies.yaml
	OSTROG_ADMIN_TOKEN=validate-only-admin-token-000 OSTROG_OPA_PATH_KEY=validate-only-path-key-00000 \
		go run ./cmd/ostrog validate-config -config examples/ostrog.yaml

tools: ## Install the analysis tools
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	go install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)
	go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

env: ## Write deploy/.env with random keys (keeps an existing file)
	@if [ -f deploy/.env ]; then echo "deploy/.env exists, keeping it"; else \
		umask 077; \
		printf 'OSTROG_ADMIN_TOKEN=%s\nOSTROG_OPA_PATH_KEY=%s\nUC_VERSION=v0.7.0\nTRINO_VERSION=484\nPOSTGRES_VERSION=17\n' \
			"$$(openssl rand -hex 24)" "$$(openssl rand -hex 24)" > deploy/.env; \
		echo "wrote deploy/.env"; fi

up: env ## Start PostgreSQL, Unity Catalog, Trino and ostrog
	$(COMPOSE) up -d --build --wait

down: ## Stop the stack and delete its data
	$(COMPOSE) down -v

logs: ## Follow the stack's logs
	$(COMPOSE) logs -f

seed: ## Create the sample catalog in Unity Catalog and register it
	$(STACK_ENV) && ./scripts/seed.sh

integration: ## Integration tests against the running stack
	$(STACK_ENV) && go test -tags integration -count=1 -v ./test/integration/

smoke: ## A dozen quick end-to-end checks against the running stack
	$(STACK_ENV) && ./scripts/smoke.sh

deploy-check: ## Check the deployment files: Compose file, Kubernetes manifests against the API schemas (needs docker and kubectl)
	OSTROG_ADMIN_TOKEN=validate-only-admin-token-000 OSTROG_OPA_PATH_KEY=validate-only-path-key-00000 \
		$(COMPOSE) config --quiet
	go test -count=1 ./test/deploy/
	go run github.com/yannh/kubeconform/cmd/kubeconform@$(KUBECONFORM_VERSION) -strict -summary \
		-kubernetes-version $(KUBERNETES_VERSION) deploy/kubernetes/ostrog.yaml
	./scripts/k8s-local.sh render | go run github.com/yannh/kubeconform/cmd/kubeconform@$(KUBECONFORM_VERSION) \
		-strict -summary -kubernetes-version $(KUBERNETES_VERSION) -

k8s-up: env ## The same stack in a local Kubernetes cluster (kind, minikube, Docker Desktop): build, apply, wait
	./scripts/k8s-local.sh up

k8s-forward: ## Forward the cluster's ports to 127.0.0.1, so that seed and smoke work as with Compose
	./scripts/k8s-local.sh forward

k8s-status: ## What runs in the cluster
	./scripts/k8s-local.sh status

k8s-down: ## Delete the stack from the cluster
	./scripts/k8s-local.sh down

LOAD_USERS ?= 50
LOAD_TIME ?= 30s
load: ## Load test with Locust (pip install -r loadtest/requirements.txt)
	@mkdir -p loadtest/results
	$(STACK_ENV) && locust -f loadtest/locustfile.py --headless -u $(LOAD_USERS) -r $(LOAD_USERS) -t $(LOAD_TIME) \
		--only-summary --html loadtest/results/report.html 2>&1 | tee loadtest/results/summary.txt; exit $${PIPESTATUS[0]}
