#!/usr/bin/env bash
# Fast KWOK (Kubernetes WithOut Kubelet) simulated cluster smoke harness for Clustivo.
#
# Ideal for rapid testing of CRD modules (Argo CD, Flux CD, ESO, KEDA, Velero, Flagger, Ray),
# Cluster Overview allocation breakdowns, Image Inventory, Compliance Scorecard, Stranded Capacity,
# Topology 1,500-node guard, Heatmap, and virtualized 10k-row tables — without container image pulls.
#
# NOTE: KWOK has no real kubelet/container runtime; use `scripts/k3d_smoke.sh` for real pod logs,
# exec/attach, port-forward, Helm workload runtime checks, and kubelet stats/summary disk usage.
#
# Usage:
#   scripts/kwok_smoke.sh [--keep] [--nodes N] [--pods N] [--runtime docker|binary] [--run-test]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

KEEP_CLUSTER=0
NODE_COUNT=5
POD_COUNT=20
KWOK_RUNTIME="${KWOK_RUNTIME:-docker}"
RUN_TEST=0
CLUSTER_NAME="clustivo-kwok-e2e"
KUBECONFIG_OUT="/var/tmp/${CLUSTER_NAME}.kubeconfig"

while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP_CLUSTER=1; shift ;;
    --run-test) RUN_TEST=1; shift ;;
    --nodes) NODE_COUNT="${2:?missing node count}"; shift 2 ;;
    --pods) POD_COUNT="${2:?missing pod count}"; shift 2 ;;
    --runtime) KWOK_RUNTIME="${2:?missing runtime}"; shift 2 ;;
    -h | --help)
      echo "usage: $0 [--keep] [--nodes N] [--pods N] [--runtime docker|binary] [--run-test]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

for tool in kwokctl kubectl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "SKIP: missing required tool '$tool'" >&2
    exit 77
  fi
done

cleanup() {
  if [ "$KEEP_CLUSTER" -eq 0 ]; then
    kwokctl delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
    rm -f "$KUBECONFIG_OUT"
  else
    echo "Keeping KWOK cluster '$CLUSTER_NAME' (KUBECONFIG=$KUBECONFIG_OUT)"
  fi
}
trap cleanup EXIT

kwokctl delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
kwokctl create cluster --name "$CLUSTER_NAME" --runtime "$KWOK_RUNTIME" --enable metrics-server --quiet-pull
kwokctl get kubeconfig --name "$CLUSTER_NAME" >"$KUBECONFIG_OUT"

export KUBECONFIG="$KUBECONFIG_OUT"

# Seed simulated nodes (mix of Ready + GPU node labels)
for i in $(seq 1 "$NODE_COUNT"); do
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Node
metadata:
  name: kwok-node-${i}
  annotations:
    kwok.x-k8s.io/node: fake
  labels:
    kubernetes.io/hostname: kwok-node-${i}
    kubernetes.io/os: linux
    kubernetes.io/arch: amd64
    node-role.kubernetes.io/worker: ""
    topology.kubernetes.io/zone: us-east-1$(( (i % 3) + 1 ))
spec:
  taints:
    - effect: NoSchedule
      key: kwok.x-k8s.io/node
      value: fake
status:
  allocatable:
    cpu: "8"
    memory: 32Gi
    pods: "110"
  capacity:
    cpu: "8"
    memory: 32Gi
    pods: "110"
EOF
done

# Seed multi-namespace pods (alternating pinned vs :latest tags for ImageInventory skew testing)
kubectl create namespace clustivo-kwok-a --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create namespace clustivo-kwok-b --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# Wait briefly for controller-manager to mint default ServiceAccounts in the new namespaces
for ns in clustivo-kwok-a clustivo-kwok-b; do
  for _ in $(seq 1 30); do
    if kubectl get serviceaccount default -n "$ns" >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
done

for i in $(seq 1 "$POD_COUNT"); do
  if [ $((i % 2)) -eq 0 ]; then
    NS="clustivo-kwok-a"
    IMG="busybox:1.36"
  else
    NS="clustivo-kwok-b"
    IMG="busybox:latest"
  fi
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: kwok-pod-${i}
  namespace: ${NS}
  labels:
    app: kwok-workload-$((i % 5))
spec:
  tolerations:
    - key: kwok.x-k8s.io/node
      operator: Exists
      effect: NoSchedule
  containers:
    - name: main
      image: ${IMG}
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 500m
          memory: 512Mi
EOF
done

echo "KWOK cluster '$CLUSTER_NAME' ready ($NODE_COUNT nodes, $POD_COUNT pods, kubeconfig=$KUBECONFIG_OUT)"
kubectl get nodes --no-headers | wc -l | xargs -I{} echo "Nodes registered: {}"

# Seed v0.1.3 & v0.2.0 CRDs + sample CRs (zero container runtime required)
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: { name: applications.argoproj.io }
spec:
  group: argoproj.io
  names: { kind: Application, listKind: ApplicationList, plural: applications, singular: application }
  scope: Namespaced
  versions: [{ name: v1alpha1, served: true, storage: true, schema: { openAPIV3Schema: { type: object, x-kubernetes-preserve-unknown-fields: true } } }]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: { name: externalsecrets.external-secrets.io }
spec:
  group: external-secrets.io
  names: { kind: ExternalSecret, listKind: ExternalSecretList, plural: externalsecrets, singular: externalsecret }
  scope: Namespaced
  versions: [{ name: v1, served: true, storage: true, schema: { openAPIV3Schema: { type: object, x-kubernetes-preserve-unknown-fields: true } } }]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: { name: kustomizations.kustomize.toolkit.fluxcd.io }
spec:
  group: kustomize.toolkit.fluxcd.io
  names: { kind: Kustomization, listKind: KustomizationList, plural: kustomizations, singular: kustomization }
  scope: Namespaced
  versions: [{ name: v1, served: true, storage: true, schema: { openAPIV3Schema: { type: object, x-kubernetes-preserve-unknown-fields: true } } }]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: { name: scaledobjects.keda.sh }
spec:
  group: keda.sh
  names: { kind: ScaledObject, listKind: ScaledObjectList, plural: scaledobjects, singular: scaledobject }
  scope: Namespaced
  versions: [{ name: v1alpha1, served: true, storage: true, schema: { openAPIV3Schema: { type: object, x-kubernetes-preserve-unknown-fields: true } } }]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: { name: backups.velero.io }
spec:
  group: velero.io
  names: { kind: Backup, listKind: BackupList, plural: backups, singular: backup }
  scope: Namespaced
  versions: [{ name: v1, served: true, storage: true, schema: { openAPIV3Schema: { type: object, x-kubernetes-preserve-unknown-fields: true } } }]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: { name: canaries.flagger.app }
spec:
  group: flagger.app
  names: { kind: Canary, listKind: CanaryList, plural: canaries, singular: canary }
  scope: Namespaced
  versions: [{ name: v1beta1, served: true, storage: true, schema: { openAPIV3Schema: { type: object, x-kubernetes-preserve-unknown-fields: true } } }]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: { name: rayclusters.ray.io }
spec:
  group: ray.io
  names: { kind: RayCluster, listKind: RayClusterList, plural: rayclusters, singular: raycluster }
  scope: Namespaced
  versions: [{ name: v1, served: true, storage: true, schema: { openAPIV3Schema: { type: object, x-kubernetes-preserve-unknown-fields: true } } }]
EOF

kubectl apply -f - >/dev/null <<'EOF'
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: { name: kwok-argo-app, namespace: clustivo-kwok-a }
spec: { project: default, source: { repoURL: https://github.com/example/repo, path: app }, destination: { server: https://kubernetes.default.svc, namespace: clustivo-kwok-a } }
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata: { name: kwok-flux-ks, namespace: clustivo-kwok-a }
spec: { interval: 10m, path: ./apps, sourceRef: { kind: GitRepository, name: flux-system } }
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: { name: kwok-eso-secret, namespace: clustivo-kwok-a }
spec: { refreshInterval: 1h, secretStoreRef: { kind: ClusterSecretStore, name: vault-backend }, target: { name: app-secret } }
---
apiVersion: keda.sh/v1alpha1
kind: ScaledObject
metadata: { name: kwok-keda-so, namespace: clustivo-kwok-a }
spec: { scaleTargetRef: { name: web }, minReplicaCount: 1, maxReplicaCount: 5, triggers: [] }
---
apiVersion: velero.io/v1
kind: Backup
metadata: { name: kwok-velero-bkp, namespace: clustivo-kwok-a }
spec: { includedNamespaces: ["clustivo-kwok-a"] }
---
apiVersion: flagger.app/v1beta1
kind: Canary
metadata: { name: kwok-flagger-canary, namespace: clustivo-kwok-a }
spec: { targetRef: { apiVersion: apps/v1, kind: Deployment, name: web } }
---
apiVersion: ray.io/v1
kind: RayCluster
metadata: { name: kwok-ray-cluster, namespace: clustivo-kwok-a }
spec: { rayVersion: "2.40.0", workerGroupSpecs: [] }
EOF

if [ "$RUN_TEST" -eq 1 ]; then
  TMPDIR=/var/tmp CLUSTIVO_LIVE_K3D_KUBECONFIG="$KUBECONFIG_OUT" CLUSTIVO_KWOK_MODE=1 \
    mise exec -- cargo test --locked -p clustivo-core --test live_k3d_e2e \
    live_k3d_v013_and_v020_smoke -- --ignored --nocapture
fi
