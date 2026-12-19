#!/usr/bin/env bash
# Ephemeral k3d live cluster smoke harness for Clustivo.
#
# Creates an isolated temporary k3d cluster and kubeconfig (never modifies ~/.kube/config),
# deploys a lightweight workload fixture, verifies cluster readiness, optionally launches
# Clustivo read-only against it under Xvfb for a brief smoke check, and tears down cleanly.
#
# Usage:
#   scripts/k3d_smoke.sh [--keep] [--dry-run] [--launch-gui]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

KEEP_CLUSTER=0
DRY_RUN=0
LAUNCH_GUI=0
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP_CLUSTER=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --launch-gui) LAUNCH_GUI=1 ;;
    -h | --help)
      echo "usage: $0 [--keep] [--dry-run] [--launch-gui]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $arg" >&2
      echo "usage: $0 [--keep] [--dry-run] [--launch-gui]" >&2
      exit 2
      ;;
  esac
done

for tool in docker k3d kubectl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "SKIP: required tool '$tool' not found on PATH." >&2
    exit 77
  fi
done

if ! docker info >/dev/null 2>&1; then
  echo "SKIP: Docker daemon is not reachable; cannot run ephemeral k3d smoke." >&2
  exit 77
fi

CLUSTER_NAME="${CLUSTIVO_K3D_CLUSTER:-clustivo-smoke-$$}"
TMP_DIR="$(mktemp -d)"
TMP_KUBECONFIG="${TMP_DIR}/kubeconfig.yaml"
CLUSTER_CREATED=0

cleanup() {
  if [ "$CLUSTER_CREATED" -eq 1 ] && [ "$KEEP_CLUSTER" -eq 0 ]; then
    echo "== Cleaning up ephemeral k3d cluster '${CLUSTER_NAME}' =="
    k3d cluster delete "$CLUSTER_NAME" >/dev/null 2>&1 || true
  elif [ "$CLUSTER_CREATED" -eq 1 ] && [ "$KEEP_CLUSTER" -eq 1 ]; then
    echo "NOTE: keeping k3d cluster '${CLUSTER_NAME}' (kubeconfig: ${TMP_KUBECONFIG})"
    return 0
  fi
  rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT

if [ "$DRY_RUN" -eq 1 ]; then
  echo "k3d smoke preflight ok (docker, k3d, kubectl ready; target cluster: ${CLUSTER_NAME})."
  exit 0
fi

echo "== Creating ephemeral k3d cluster '${CLUSTER_NAME}' (isolated kubeconfig) =="
k3d cluster create "$CLUSTER_NAME" \
  --wait \
  --timeout 120s \
  --kubeconfig-update-default=false \
  --kubeconfig-switch-context=false
CLUSTER_CREATED=1

k3d kubeconfig get "$CLUSTER_NAME" >"$TMP_KUBECONFIG"
export KUBECONFIG="$TMP_KUBECONFIG"

echo "== Waiting for nodes to become Ready =="
kubectl wait --for=condition=Ready nodes --all --timeout=90s
kubectl get nodes -o wide

echo "== Applying lightweight fixture namespace & resources =="
kubectl apply -f - <<'YAML'
apiVersion: v1
kind: Namespace
metadata:
  name: clustivo-smoke
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: smoke-config
  namespace: clustivo-smoke
data:
  app: clustivo-smoke
  mode: read-only
---
apiVersion: v1
kind: Service
metadata:
  name: smoke-svc
  namespace: clustivo-smoke
spec:
  selector:
    app: smoke-echo
  ports:
    - name: http
      port: 80
      targetPort: 8080
YAML

echo "== Verifying cluster API reads =="
kubectl get --raw /readyz
echo
kubectl -n clustivo-smoke get configmap,service

if command -v helm >/dev/null 2>&1; then
  echo "== Checking Helm CLI access against isolated kubeconfig =="
  helm list -A --kubeconfig "$TMP_KUBECONFIG"
fi

if [ "$LAUNCH_GUI" -eq 1 ]; then
  BIN="${CLUSTIVO_SMOKE_BIN:-$ROOT_DIR/target/debug/clustivo}"
  if [ ! -x "$BIN" ]; then
    echo "error: Clustivo binary not found at $BIN (build clustivo-gui or set CLUSTIVO_SMOKE_BIN)" >&2
    exit 1
  fi
  if command -v xvfb-run >/dev/null 2>&1; then
    echo "== Launching Clustivo read-only against '${CLUSTER_NAME}' (6s smoke) =="
    set +e
    env -u WAYLAND_DISPLAY -u XDG_RUNTIME_DIR -u HYPRLAND_INSTANCE_SIGNATURE -u DISPLAY \
      xvfb-run -a timeout 6s "$BIN" --kubeconfig "$TMP_KUBECONFIG" --read-only \
      >"${TMP_DIR}/gui.log" 2>&1
    rc=$?
    set -e
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]; then
      cat "${TMP_DIR}/gui.log" >&2
      exit "$rc"
    fi
  else
    echo "SKIP: xvfb-run not installed; skipped GUI launch against k3d." >&2
  fi
fi

echo "k3d smoke passed (cluster: ${CLUSTER_NAME})."
