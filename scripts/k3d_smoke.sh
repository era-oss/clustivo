#!/usr/bin/env bash
# Ephemeral k3d live cluster smoke & full-stack E2E harness for Clustivo.
#
# Creates an isolated temporary k3d cluster and kubeconfig (never modifies ~/.kube/config),
# deploys lightweight fixtures (or full 2-node E2E fixtures under --full-e2e), verifies
# cluster readiness, optionally launches Clustivo read-only against it under Xvfb for a
# brief smoke check, and tears down cleanly via EXIT trap.
#
# Usage:
#   scripts/k3d_smoke.sh [--keep] [--dry-run] [--launch-gui] [--full-e2e]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

KEEP_CLUSTER=0
DRY_RUN=0
LAUNCH_GUI=0
FULL_E2E=0
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP_CLUSTER=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --launch-gui) LAUNCH_GUI=1 ;;
    --full-e2e) FULL_E2E=1 ;;
    -h | --help)
      echo "usage: $0 [--keep] [--dry-run] [--launch-gui] [--full-e2e]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $arg" >&2
      echo "usage: $0 [--keep] [--dry-run] [--launch-gui] [--full-e2e]" >&2
      exit 2
      ;;
  esac
done

REQUIRED_TOOLS=(docker k3d kubectl)
if [ "$FULL_E2E" -eq 1 ]; then
  REQUIRED_TOOLS+=(helm openssl)
fi

for tool in "${REQUIRED_TOOLS[@]}"; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "SKIP: required tool '$tool' not found on PATH." >&2
    exit 77
  fi
done

if ! docker info >/dev/null 2>&1; then
  echo "SKIP: Docker daemon is not reachable; cannot run ephemeral k3d smoke." >&2
  exit 77
fi

if [ "$FULL_E2E" -eq 1 ]; then
  CLUSTER_NAME="${CLUSTIVO_K3D_CLUSTER:-clustivo-e2e}"
else
  CLUSTER_NAME="${CLUSTIVO_K3D_CLUSTER:-clustivo-smoke-$$}"
fi
TMP_DIR="$(mktemp -d)"
TMP_KUBECONFIG="${TMP_DIR}/kubeconfig.yaml"
CLUSTER_CREATED=0

run_cargo() {
  if command -v mise >/dev/null 2>&1; then
    mise exec -- cargo "$@"
  else
    cargo "$@"
  fi
}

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
  if [ "$FULL_E2E" -eq 1 ]; then
    echo "k3d full-e2e preflight ok (docker, k3d, kubectl, helm, openssl ready; target cluster: ${CLUSTER_NAME})."
  else
    echo "k3d smoke preflight ok (docker, k3d, kubectl ready; target cluster: ${CLUSTER_NAME})."
  fi
  exit 0
fi

CREATE_ARGS=(
  --wait
  --kubeconfig-update-default=false
  --kubeconfig-switch-context=false
)
if [ "$FULL_E2E" -eq 1 ]; then
  CREATE_ARGS+=(--agents 1 --timeout 180s)
else
  CREATE_ARGS+=(--timeout 120s)
fi

echo "== Creating ephemeral k3d cluster '${CLUSTER_NAME}' (isolated kubeconfig) =="
k3d cluster create "$CLUSTER_NAME" "${CREATE_ARGS[@]}"
CLUSTER_CREATED=1

k3d kubeconfig get "$CLUSTER_NAME" >"$TMP_KUBECONFIG"
chmod 600 "$TMP_KUBECONFIG"
export KUBECONFIG="$TMP_KUBECONFIG"

echo "== Waiting for nodes to become Ready =="
kubectl wait --for=condition=Ready nodes --all --timeout=120s
kubectl get nodes -o wide

if [ "$FULL_E2E" -eq 1 ]; then
  SERVER_NODE="k3d-${CLUSTER_NAME}-server-0"
  echo "== Deploying full-stack E2E fixtures into namespace 'clustivo-e2e' =="
  kubectl create namespace clustivo-e2e --dry-run=client -o yaml | kubectl apply -f -

  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "${TMP_DIR}/tls.key" \
    -out "${TMP_DIR}/tls.crt" \
    -days 20 \
    -subj "/CN=e2e.clustivo.local" \
    -addext "subjectAltName=DNS:e2e.clustivo.local,DNS:localhost" \
    2>/dev/null

  kubectl -n clustivo-e2e create secret tls e2e-tls \
    --cert="${TMP_DIR}/tls.crt" \
    --key="${TMP_DIR}/tls.key" \
    --dry-run=client -o yaml | kubectl apply -f -

  kubectl apply -f - <<YAML
apiVersion: v1
kind: ConfigMap
metadata:
  name: e2e-config
  namespace: clustivo-e2e
  labels:
    app: e2e-http
data:
  app: clustivo-e2e
  env: k3d
  greeting: hello-clustivo
---
apiVersion: v1
kind: Secret
metadata:
  name: e2e-secret
  namespace: clustivo-e2e
  labels:
    app: e2e-http
type: Opaque
stringData:
  API_KEY: clustivo-initial-secret-value
  DB_USER: clustivo-admin
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: e2e-http
  namespace: clustivo-e2e
  labels:
    app: e2e-http
spec:
  replicas: 1
  selector:
    matchLabels:
      app: e2e-http
  template:
    metadata:
      labels:
        app: e2e-http
        role: server
    spec:
      containers:
        - name: httpd
          image: busybox:1.36
          imagePullPolicy: IfNotPresent
          command:
            - /bin/sh
            - -c
            - |
              mkdir -p /www
              printf 'CLUSTIVO_K3D_HTTP_OK\n' > /www/index.html
              echo "CLUSTIVO_K3D_LOG_BOOT_OK"
              exec httpd -f -v -p 8080 -h /www
          ports:
            - name: http
              containerPort: 8080
          readinessProbe:
            httpGet:
              path: /
              port: 8080
            initialDelaySeconds: 1
            periodSeconds: 2
          resources:
            requests:
              cpu: 10m
              memory: 16Mi
            limits:
              cpu: 100m
              memory: 64Mi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: e2e-client
  namespace: clustivo-e2e
  labels:
    app: e2e-client
spec:
  replicas: 1
  selector:
    matchLabels:
      app: e2e-client
  template:
    metadata:
      labels:
        app: e2e-client
        role: client
    spec:
      containers:
        - name: client
          image: busybox:1.36
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "-c", "echo CLUSTIVO_CLIENT_READY; exec sleep 3600"]
          resources:
            requests:
              cpu: 5m
              memory: 16Mi
            limits:
              cpu: 50m
              memory: 32Mi
---
apiVersion: v1
kind: Pod
metadata:
  name: e2e-crashloop
  namespace: clustivo-e2e
  labels:
    app: e2e-crashloop
spec:
  nodeName: ${SERVER_NODE}
  restartPolicy: Always
  containers:
    - name: crasher
      image: busybox:1.36
      imagePullPolicy: IfNotPresent
      command: ["/bin/sh", "-c", "echo CLUSTIVO_K3D_CRASH_LOG; exit 1"]
      resources:
        requests:
          cpu: 5m
          memory: 16Mi
        limits:
          cpu: 50m
          memory: 32Mi
---
apiVersion: v1
kind: Service
metadata:
  name: e2e-http
  namespace: clustivo-e2e
  labels:
    app: e2e-http
spec:
  selector:
    app: e2e-http
  ports:
    - name: http
      port: 80
      targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-client-to-http
  namespace: clustivo-e2e
spec:
  podSelector:
    matchLabels:
      app: e2e-http
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              role: client
      ports:
        - protocol: TCP
          port: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: e2e-ingress
  namespace: clustivo-e2e
spec:
  tls:
    - hosts:
        - e2e.clustivo.local
      secretName: e2e-tls
  rules:
    - host: e2e.clustivo.local
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: e2e-http
                port:
                  number: 80
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: e2e-pvc
  namespace: clustivo-e2e
spec:
  accessModes:
    - ReadWriteOnce
  resources:
    requests:
      storage: 64Mi
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.e2e.clustivo.dev
spec:
  group: e2e.clustivo.dev
  names:
    plural: widgets
    singular: widget
    kind: Widget
    shortNames:
      - wdg
  scope: Namespaced
  versions:
    - name: v1alpha1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              properties:
                tier:
                  type: string
                replicas:
                  type: integer
                owner:
                  type: string
            status:
              type: object
              properties:
                phase:
                  type: string
      additionalPrinterColumns:
        - name: Tier
          type: string
          jsonPath: .spec.tier
        - name: Replicas
          type: integer
          jsonPath: .spec.replicas
        - name: Phase
          type: string
          jsonPath: .status.phase
YAML

  for _ in $(seq 1 30); do
    if kubectl wait --for=condition=Established crd/widgets.e2e.clustivo.dev --timeout=5s 2>/dev/null; then
      break
    fi
    sleep 1
  done

  kubectl apply -f - <<'YAML'
apiVersion: e2e.clustivo.dev/v1alpha1
kind: Widget
metadata:
  name: widget-alpha
  namespace: clustivo-e2e
spec:
  tier: gold
  replicas: 3
  owner: platform
status:
  phase: Ready
---
apiVersion: e2e.clustivo.dev/v1alpha1
kind: Widget
metadata:
  name: widget-beta
  namespace: clustivo-e2e
spec:
  tier: silver
  replicas: 1
  owner: payments
status:
  phase: Degraded
YAML

  CHART_DIR="${TMP_DIR}/clustivo-demo-chart"
  mkdir -p "${CHART_DIR}/templates"
  cat >"${CHART_DIR}/Chart.yaml" <<'YAML'
apiVersion: v2
name: clustivo-demo
description: Minimal E2E chart for Clustivo k3d tests
type: application
version: 0.1.0
appVersion: "1.0.0"
YAML
  cat >"${CHART_DIR}/values.yaml" <<'YAML'
message: "revision-1"
replicaHint: 1
YAML
  cat >"${CHART_DIR}/templates/configmap.yaml" <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-cm
  namespace: {{ .Release.Namespace }}
  labels:
    app.kubernetes.io/managed-by: Helm
data:
  message: {{ .Values.message | quote }}
  replicaHint: {{ .Values.replicaHint | quote }}
YAML

  helm upgrade --install clustivo-demo "$CHART_DIR" -n clustivo-e2e --kubeconfig "$TMP_KUBECONFIG" --wait
  sed -i 's/version: 0.1.0/version: 0.2.0/' "${CHART_DIR}/Chart.yaml"
  helm upgrade clustivo-demo "$CHART_DIR" -n clustivo-e2e --kubeconfig "$TMP_KUBECONFIG" \
    --set message="revision-2" --set replicaHint=3 --wait

  kubectl -n clustivo-e2e rollout status deployment/e2e-http --timeout=180s
  kubectl -n clustivo-e2e rollout status deployment/e2e-client --timeout=180s

  for _ in $(seq 1 90); do
    restarts="$(kubectl -n clustivo-e2e get pod e2e-crashloop -o jsonpath='{.status.containerStatuses[0].restartCount}' 2>/dev/null || echo 0)"
    if [ "${restarts:-0}" -ge 1 ]; then
      break
    fi
    sleep 1
  done

  echo "== Running live_k3d_e2e integration suite =="
  CLUSTIVO_LIVE_K3D_KUBECONFIG="$TMP_KUBECONFIG" \
  CLUSTIVO_LIVE_K3D_CLUSTER="$CLUSTER_NAME" \
    run_cargo test -p clustivo-core --test live_k3d_e2e -- --ignored --nocapture

  echo "== Building & verifying compiled clustivo CLI against live k3d =="
  run_cargo build --locked -p clustivo-gui
  BIN="${CLUSTIVO_SMOKE_BIN:-$ROOT_DIR/target/debug/clustivo}"
  CLUSTIVO_HOME="${TMP_DIR}/clustivo-home" "$BIN" --snapshot "${TMP_DIR}/snap.json" --kubeconfig "$TMP_KUBECONFIG"
  CLUSTIVO_HOME="${TMP_DIR}/clustivo-home" "$BIN" --sanitize "${TMP_DIR}/san.json" --kubeconfig "$TMP_KUBECONFIG"
  CLUSTIVO_HOME="${TMP_DIR}/clustivo-home" "$BIN" --sanitize "${TMP_DIR}/san.sarif" --kubeconfig "$TMP_KUBECONFIG"
else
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
fi

if [ "$LAUNCH_GUI" -eq 1 ]; then
  BIN="${CLUSTIVO_SMOKE_BIN:-$ROOT_DIR/target/debug/clustivo}"
  if [ ! -x "$BIN" ]; then
    echo "error: Clustivo binary not found at $BIN (build clustivo-gui or set CLUSTIVO_SMOKE_BIN)" >&2
    exit 1
  fi
  if command -v xvfb-run >/dev/null 2>&1; then
    echo "== Launching Clustivo read-only against '${CLUSTER_NAME}' (6s smoke) =="
    ICD_ENV=()
    if [ -f "$HOME/.cache/broomie-ci-tools/lavapipe.json" ]; then
      ICD_ENV=(VK_ICD_FILENAMES="$HOME/.cache/broomie-ci-tools/lavapipe.json" WGPU_BACKEND=vulkan)
    fi
    set +e
    env -u WAYLAND_DISPLAY -u XDG_RUNTIME_DIR -u HYPRLAND_INSTANCE_SIGNATURE -u DISPLAY \
      "${ICD_ENV[@]}" \
      CLUSTIVO_HOME="${TMP_DIR}/clustivo-gui-home" \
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
