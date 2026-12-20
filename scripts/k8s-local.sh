#!/usr/bin/env bash
# Ostrog and what it needs around it in a Kubernetes cluster on your own machine: kind,
# minikube, Docker Desktop and the like. See deploy/kubernetes-local and "Deployment" in the
# README. It talks to the cluster of kubectl's current context and to nothing else.
#
#   k8s-local.sh up        build the image, bring it to the cluster, apply, wait until ready
#   k8s-local.sh forward   forward the ports to 127.0.0.1 until interrupted
#   k8s-local.sh status    what runs
#   k8s-local.sh down      delete the namespace and everything in it
#   k8s-local.sh render    print the manifests "up" applies, without a cluster
#
# Settings, all optional:
#   OSTROG_CONFIG_DIR    directory with ostrog.yaml and the files it names (default examples/)
#   OSTROG_SKIP_BUILD=1  do not build: the image is already in the cluster
#   OSTROG_WAIT          how long "up" waits for each part (default 300s)
#   OSTROG_ANY_CLUSTER=1 let "up" and "down" work on a context that does not look local
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
# The namespace and the image are the ones deploy/kubernetes-local/kustomization.yaml names.
namespace=ostrog
image=ostrog:local
wait_for="${OSTROG_WAIT:-300s}"
overlay="$here/deploy/kubernetes-local"
env_file="$here/deploy/.env"

need() {
  command -v "$1" >/dev/null 2>&1 || { echo "k8s-local: $1 is not installed" >&2; exit 1; }
}

# This stack has development passwords and throws its data away, so "up" and "down" refuse a
# context that does not look like a cluster on this machine.
local_cluster_only() {
  local context
  context="$(kubectl config current-context)"
  case "$context" in
    kind-*|k3d-*|minikube|docker-desktop|rancher-desktop|orbstack|colima*) ;;
    *)
      if [ "${OSTROG_ANY_CLUSTER:-}" != 1 ]; then
        echo "k8s-local: the current context \"$context\" does not look like a local cluster." >&2
        echo "k8s-local: switch context, or set OSTROG_ANY_CLUSTER=1 if it is one." >&2
        exit 1
      fi
      ;;
  esac
}

# Prints the manifests "up" applies.
render() {
  need kubectl
  kubectl kustomize "$overlay"
}

# Applies a ConfigMap or a Secret made on this machine, replacing an earlier one.
apply_generated() {
  kubectl -n "$namespace" create "$@" --dry-run=client -o yaml | kubectl -n "$namespace" apply -f - >/dev/null
}

# Brings the image from Docker on this machine to where the cluster looks for images.
load_image() {
  local context
  context="$(kubectl config current-context)"
  case "$context" in
    kind-*)
      need kind
      kind load docker-image "$image" --name "${context#kind-}"
      ;;
    minikube)
      need minikube
      minikube image load "$image"
      ;;
    *)
      echo "k8s-local: context \"$context\": taking it that the cluster sees this machine's Docker images (Docker Desktop does)."
      echo "k8s-local: if the ostrog pods cannot pull $image, load it into the cluster your way and run again with OSTROG_SKIP_BUILD=1."
      ;;
  esac
}

up() {
  need kubectl
  local_cluster_only
  [ -f "$env_file" ] || { echo "k8s-local: $env_file is missing; run \"make env\" first" >&2; exit 1; }
  set -a
  # shellcheck disable=SC1090
  . "$env_file"
  set +a
  # After deploy/.env, which may name the directory.
  local config_dir="${OSTROG_CONFIG_DIR:-$here/examples}"
  [ -f "$config_dir/ostrog.yaml" ] || { echo "k8s-local: no ostrog.yaml in $config_dir" >&2; exit 1; }
  : "${OSTROG_ADMIN_TOKEN:?missing in deploy/.env}" "${OSTROG_OPA_PATH_KEY:?missing in deploy/.env}"

  if [ "${OSTROG_SKIP_BUILD:-}" != 1 ]; then
    need docker
    docker build -t "$image" "$here"
    load_image
  fi

  kubectl create namespace "$namespace" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  # The same files the Compose stack mounts.
  apply_generated configmap ostrog-config --from-file="$config_dir"
  apply_generated configmap postgres-init --from-file="$here/deploy/postgres/init"
  apply_generated configmap unitycatalog-conf --from-file="$here/deploy/uc/etc/conf/hibernate.properties"
  apply_generated configmap trino-etc \
    --from-file="$here/deploy/trino/etc/access-control.properties" \
    --from-file="$here/deploy/trino/etc/catalog/tpch.properties" \
    --from-file="$here/deploy/trino/etc/catalog/lake.properties"
  # The keys of deploy/.env, and the audit log's address in the stack's PostgreSQL
  # (development password, see deploy/postgres/init).
  apply_generated secret generic ostrog-secrets \
    --from-literal=OSTROG_ADMIN_TOKEN="$OSTROG_ADMIN_TOKEN" \
    --from-literal=OSTROG_OPA_PATH_KEY="$OSTROG_OPA_PATH_KEY" \
    --from-literal=OSTROG_AUDIT_DSN="postgres://ostrog:ostrog-dev-only@postgres:5432/ostrog_audit?sslmode=disable"

  render | kubectl apply -f -
  for part in postgres unitycatalog ostrog trino; do
    kubectl -n "$namespace" rollout status "deployment/$part" --timeout="$wait_for"
  done
  echo "k8s-local: ready in namespace \"$namespace\". Next: make k8s-forward, then make seed and make smoke in another terminal."
}

forward() {
  need kubectl
  echo "k8s-local: 127.0.0.1:8181 API, :8082 guard, :8090 MCP, :8081 Trino. Ctrl-C stops."
  trap 'kill 0' INT TERM EXIT
  kubectl -n "$namespace" port-forward --address 127.0.0.1 service/ostrog 8181:8181 8082:8082 8090:8090 &
  kubectl -n "$namespace" port-forward --address 127.0.0.1 service/trino 8081:8080 &
  wait
}

case "${1:-}" in
  up) up ;;
  forward) forward ;;
  status) need kubectl; kubectl -n "$namespace" get deployments,pods,services ;;
  down) need kubectl; local_cluster_only; kubectl delete namespace "$namespace" --ignore-not-found ;;
  render) render ;;
  *) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
