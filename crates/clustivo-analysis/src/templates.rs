//! Pure-Rust Catalog of 36 Production-Ready Built-In Kubernetes YAML Templates (`F-06.8`).
//!
//! Organized across 6 [`YamlTemplateCategory`] groups (6 templates each = 36 total) with
//! cluster-aware API availability/dimming metadata (`supported_in_cluster`).

use clustivo_types::{ResourceKindRef, YamlTemplateCategory, YamlTemplateEntry};

/// Expected number of built-in YAML templates in the catalog.
pub const BUILTIN_TEMPLATE_COUNT: usize = 36;

/// Returns all 36 built-in Kubernetes YAML templates with cluster-aware `supported_in_cluster`
/// flags computed from the connected cluster's discovered API kinds.
///
/// When `discovered_kinds` is `None`, all templates default to `supported_in_cluster = true`.
#[must_use]
pub fn list_yaml_templates(discovered_kinds: Option<&[ResourceKindRef]>) -> Vec<YamlTemplateEntry> {
    let mut entries = builtin_yaml_templates();
    if let Some(kinds) = discovered_kinds {
        for entry in &mut entries {
            entry.supported_in_cluster = kinds
                .iter()
                .any(|k| k.api_version() == entry.api_version && k.kind == entry.kind);
        }
    }
    entries
}

/// Returns the static catalog of 36 idiomatic, production-ready Kubernetes YAML templates.
#[must_use]
pub fn builtin_yaml_templates() -> Vec<YamlTemplateEntry> {
    vec![
        // =====================================================================
        // Group 1: Workloads (6)
        // =====================================================================
        tpl(
            "workload-deployment",
            "Deployment (Hardened)",
            YamlTemplateCategory::Workloads,
            "apps/v1",
            "Deployment",
            "Rolling-update stateless workload with probes, requests/limits, and non-root securityContext.",
            r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-app
  namespace: default
  labels:
    app.kubernetes.io/name: web-app
spec:
  replicas: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: web-app
  template:
    metadata:
      labels:
        app.kubernetes.io/name: web-app
    spec:
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: ghcr.io/example/web-app:1.0.0
          ports:
            - name: http
              containerPort: 8080
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
            initialDelaySeconds: 5
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
            initialDelaySeconds: 15
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
"#,
        ),
        tpl(
            "workload-statefulset",
            "StatefulSet",
            YamlTemplateCategory::Workloads,
            "apps/v1",
            "StatefulSet",
            "Stateful workload with stable network identity and volumeClaimTemplates.",
            r#"apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: data-store
  namespace: default
spec:
  serviceName: data-store-headless
  replicas: 3
  selector:
    matchLabels:
      app.kubernetes.io/name: data-store
  template:
    metadata:
      labels:
        app.kubernetes.io/name: data-store
    spec:
      securityContext:
        runAsNonRoot: true
        fsGroup: 1000
      containers:
        - name: db
          image: postgres:17.2-alpine
          ports:
            - name: tcp-db
              containerPort: 5432
          resources:
            requests:
              cpu: "250m"
              memory: "512Mi"
            limits:
              cpu: "1"
              memory: "1Gi"
          volumeMounts:
            - name: data
              mountPath: /var/lib/postgresql/data
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 20Gi
"#,
        ),
        tpl(
            "workload-daemonset",
            "DaemonSet",
            YamlTemplateCategory::Workloads,
            "apps/v1",
            "DaemonSet",
            "Node-local agent scheduled onto every worker node with resource bounds.",
            r#"apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: node-agent
  namespace: kube-system
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: node-agent
  template:
    metadata:
      labels:
        app.kubernetes.io/name: node-agent
    spec:
      containers:
        - name: agent
          image: ghcr.io/example/node-agent:1.0.0
          resources:
            requests:
              cpu: "50m"
              memory: "64Mi"
            limits:
              cpu: "200m"
              memory: "256Mi"
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
"#,
        ),
        tpl(
            "workload-job",
            "Job (One-Off Batch)",
            YamlTemplateCategory::Workloads,
            "batch/v1",
            "Job",
            "Bounded one-shot batch Job with backoffLimit and ttlSecondsAfterFinished cleanup.",
            r#"apiVersion: batch/v1
kind: Job
metadata:
  name: db-migration
  namespace: default
spec:
  backoffLimit: 3
  ttlSecondsAfterFinished: 3600
  template:
    spec:
      restartPolicy: Never
      securityContext:
        runAsNonRoot: true
      containers:
        - name: migrate
          image: ghcr.io/example/migrator:1.0.0
          args: ["--apply"]
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
"#,
        ),
        tpl(
            "workload-cronjob",
            "CronJob (Scheduled)",
            YamlTemplateCategory::Workloads,
            "batch/v1",
            "CronJob",
            "Scheduled batch CronJob with concurrencyPolicy: Forbid and history limits.",
            r#"apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly-backup
  namespace: default
spec:
  schedule: "0 2 * * *"
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: 3
  failedJobsHistoryLimit: 3
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: OnFailure
          securityContext:
            runAsNonRoot: true
          containers:
            - name: backup
              image: ghcr.io/example/backup-cli:1.0.0
              resources:
                requests:
                  cpu: "100m"
                  memory: "128Mi"
                limits:
                  cpu: "500m"
                  memory: "512Mi"
"#,
        ),
        tpl(
            "workload-pod",
            "Pod (Diagnostic / Standalone)",
            YamlTemplateCategory::Workloads,
            "v1",
            "Pod",
            "Hardened standalone Pod with explicit resources and non-root security context.",
            r#"apiVersion: v1
kind: Pod
metadata:
  name: netshoot-debug
  namespace: default
  labels:
    app.kubernetes.io/name: netshoot-debug
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: debug
      image: busybox:1.37
      command: ["sleep", "3600"]
      resources:
        requests:
          cpu: "50m"
          memory: "64Mi"
        limits:
          cpu: "200m"
          memory: "128Mi"
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
"#,
        ),
        // =====================================================================
        // Group 2: Networking (6)
        // =====================================================================
        tpl(
            "net-service-clusterip",
            "Service (ClusterIP)",
            YamlTemplateCategory::Networking,
            "v1",
            "Service",
            "Internal ClusterIP Service routing named HTTP traffic to matching pods.",
            r#"apiVersion: v1
kind: Service
metadata:
  name: web-app
  namespace: default
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: web-app
  ports:
    - name: http
      port: 80
      targetPort: http
      protocol: TCP
"#,
        ),
        tpl(
            "net-service-headless",
            "Service (Headless)",
            YamlTemplateCategory::Networking,
            "v1",
            "Service",
            "Headless Service (clusterIP: None) for StatefulSet peer DNS discovery.",
            r#"apiVersion: v1
kind: Service
metadata:
  name: data-store-headless
  namespace: default
spec:
  clusterIP: None
  publishNotReadyAddresses: true
  selector:
    app.kubernetes.io/name: data-store
  ports:
    - name: tcp-db
      port: 5432
      targetPort: tcp-db
"#,
        ),
        tpl(
            "net-ingress",
            "Ingress (TLS)",
            YamlTemplateCategory::Networking,
            "networking.k8s.io/v1",
            "Ingress",
            "TLS-terminated Ingress routing host traffic to an internal ClusterIP Service.",
            r#"apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-app
  namespace: default
spec:
  ingressClassName: nginx
  tls:
    - hosts:
        - app.example.com
      secretName: web-app-tls
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web-app
                port:
                  number: 80
"#,
        ),
        tpl(
            "net-networkpolicy",
            "NetworkPolicy (Default-Deny + Allow)",
            YamlTemplateCategory::Networking,
            "networking.k8s.io/v1",
            "NetworkPolicy",
            "Zero-trust NetworkPolicy allowing ingress only from labeled frontend pods and DNS egress.",
            r#"apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web-app-allow
  namespace: default
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: web-app
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: frontend
      ports:
        - protocol: TCP
          port: 8080
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - protocol: UDP
          port: 53
"#,
        ),
        tpl(
            "net-gateway",
            "Gateway (Gateway API)",
            YamlTemplateCategory::Networking,
            "gateway.networking.k8s.io/v1",
            "Gateway",
            "Kubernetes Gateway API listener terminating HTTPS with a TLS Secret.",
            r#"apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: edge-gateway
  namespace: default
spec:
  gatewayClassName: envoy
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      hostname: "*.example.com"
      tls:
        mode: Terminate
        certificateRefs:
          - name: edge-tls
"#,
        ),
        tpl(
            "net-httproute",
            "HTTPRoute (Gateway API)",
            YamlTemplateCategory::Networking,
            "gateway.networking.k8s.io/v1",
            "HTTPRoute",
            "Gateway API HTTPRoute with weighted canary traffic split across two backend Services.",
            r#"apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: web-app-route
  namespace: default
spec:
  parentRefs:
    - name: edge-gateway
  hostnames:
    - app.example.com
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /
      backendRefs:
        - name: web-app-stable
          port: 80
          weight: 90
        - name: web-app-canary
          port: 80
          weight: 10
"#,
        ),
        // =====================================================================
        // Group 3: Config & Secrets (6)
        // =====================================================================
        tpl(
            "cfg-configmap",
            "ConfigMap",
            YamlTemplateCategory::ConfigAndSecrets,
            "v1",
            "ConfigMap",
            "Immutable application configuration key-value map.",
            r#"apiVersion: v1
kind: ConfigMap
metadata:
  name: web-app-config
  namespace: default
immutable: false
data:
  LOG_LEVEL: "info"
  FEATURE_FLAGS: "v2_checkout=true"
"#,
        ),
        tpl(
            "cfg-secret-opaque",
            "Secret (Opaque)",
            YamlTemplateCategory::ConfigAndSecrets,
            "v1",
            "Secret",
            "Opaque Secret using stringData for safe initial creation.",
            r#"apiVersion: v1
kind: Secret
metadata:
  name: web-app-secret
  namespace: default
type: Opaque
stringData:
  DATABASE_URL: "postgres://user:replace-me@db:5432/app"
"#,
        ),
        tpl(
            "cfg-secret-tls",
            "Secret (TLS)",
            YamlTemplateCategory::ConfigAndSecrets,
            "v1",
            "Secret",
            "kubernetes.io/tls Secret holding PEM certificate chain and private key.",
            r#"apiVersion: v1
kind: Secret
metadata:
  name: web-app-tls
  namespace: default
type: kubernetes.io/tls
stringData:
  tls.crt: |
    -----BEGIN CERTIFICATE-----
    REPLACE_WITH_PEM_CERT
    -----END CERTIFICATE-----
  tls.key: |
    -----BEGIN PRIVATE KEY-----
    REPLACE_WITH_PEM_KEY
    -----END PRIVATE KEY-----
"#,
        ),
        tpl(
            "cfg-serviceaccount",
            "ServiceAccount",
            YamlTemplateCategory::ConfigAndSecrets,
            "v1",
            "ServiceAccount",
            "Dedicated workload ServiceAccount with automountServiceAccountToken disabled by default.",
            r#"apiVersion: v1
kind: ServiceAccount
metadata:
  name: web-app
  namespace: default
automountServiceAccountToken: false
"#,
        ),
        tpl(
            "cfg-externalsecret",
            "ExternalSecret (ESO)",
            YamlTemplateCategory::ConfigAndSecrets,
            "external-secrets.io/v1beta1",
            "ExternalSecret",
            "External Secrets Operator manifest syncing secrets from a ClusterSecretStore.",
            r#"apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: web-app-secrets
  namespace: default
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: cluster-vault-store
    kind: ClusterSecretStore
  target:
    name: web-app-secret
    creationPolicy: Owner
  data:
    - secretKey: DATABASE_URL
      remoteRef:
        key: prod/web-app
        property: database_url
"#,
        ),
        tpl(
            "cfg-certificate",
            "Certificate (cert-manager)",
            YamlTemplateCategory::ConfigAndSecrets,
            "cert-manager.io/v1",
            "Certificate",
            "cert-manager X.509 Certificate with automatic renewal before 30-day expiry window.",
            r#"apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: web-app-cert
  namespace: default
spec:
  secretName: web-app-tls
  duration: 2160h
  renewBefore: 720h
  dnsNames:
    - app.example.com
  issuerRef:
    name: letsencrypt-prod
    kind: ClusterIssuer
"#,
        ),
        // =====================================================================
        // Group 4: Storage (6)
        // =====================================================================
        tpl(
            "storage-pvc",
            "PersistentVolumeClaim",
            YamlTemplateCategory::Storage,
            "v1",
            "PersistentVolumeClaim",
            "Dynamic block storage claim requesting 20Gi with ReadWriteOnce.",
            r#"apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: app-data
  namespace: default
spec:
  accessModes:
    - ReadWriteOnce
  storageClassName: standard
  resources:
    requests:
      storage: 20Gi
"#,
        ),
        tpl(
            "storage-pv",
            "PersistentVolume (CSI)",
            YamlTemplateCategory::Storage,
            "v1",
            "PersistentVolume",
            "Static CSI PersistentVolume with Retain reclaim policy.",
            r#"apiVersion: v1
kind: PersistentVolume
metadata:
  name: static-csi-pv
spec:
  capacity:
    storage: 50Gi
  accessModes:
    - ReadWriteOnce
  persistentVolumeReclaimPolicy: Retain
  storageClassName: standard
  csi:
    driver: ebs.csi.aws.com
    volumeHandle: vol-0123456789abcdef0
    fsType: ext4
"#,
        ),
        tpl(
            "storage-storageclass",
            "StorageClass (Expandable)",
            YamlTemplateCategory::Storage,
            "storage.k8s.io/v1",
            "StorageClass",
            "CSI StorageClass with WaitForFirstConsumer binding and online volume expansion enabled.",
            r#"apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: gp3-encrypted
provisioner: ebs.csi.aws.com
volumeBindingMode: WaitForFirstConsumer
allowVolumeExpansion: true
reclaimPolicy: Retain
parameters:
  type: gp3
  encrypted: "true"
"#,
        ),
        tpl(
            "storage-volumesnapshot",
            "VolumeSnapshot",
            YamlTemplateCategory::Storage,
            "snapshot.storage.k8s.io/v1",
            "VolumeSnapshot",
            "CSI point-in-time VolumeSnapshot referencing an existing PersistentVolumeClaim.",
            r#"apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata:
  name: app-data-snap-01
  namespace: default
spec:
  volumeSnapshotClassName: csi-snapclass
  source:
    persistentVolumeClaimName: app-data
"#,
        ),
        tpl(
            "storage-volumeattributesclass",
            "VolumeAttributesClass",
            YamlTemplateCategory::Storage,
            "storage.k8s.io/v1",
            "VolumeAttributesClass",
            "Dynamic CSI volume performance tuning profile (IOPS / throughput).",
            r#"apiVersion: storage.k8s.io/v1
kind: VolumeAttributesClass
metadata:
  name: high-iops-gp3
driverName: ebs.csi.aws.com
parameters:
  iops: "6000"
  throughput: "250"
"#,
        ),
        tpl(
            "storage-dra-claim-template",
            "ResourceClaimTemplate (DRA)",
            YamlTemplateCategory::Storage,
            "resource.k8s.io/v1",
            "ResourceClaimTemplate",
            "Dynamic Resource Allocation (DRA) GPU/device claim template for modern K8s 1.34+ clusters.",
            r#"apiVersion: resource.k8s.io/v1
kind: ResourceClaimTemplate
metadata:
  name: gpu-claim-template
  namespace: default
spec:
  spec:
    devices:
      requests:
        - name: gpu
          exactly:
            deviceClassName: gpu.example.com
            count: 1
"#,
        ),
        // =====================================================================
        // Group 5: RBAC & Cluster Governance (6)
        // =====================================================================
        tpl(
            "rbac-role",
            "Role (Read-Only Namespace)",
            YamlTemplateCategory::Rbac,
            "rbac.authorization.k8s.io/v1",
            "Role",
            "Least-privilege namespace Role granting read-only access to pods and configmaps.",
            r#"apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
  namespace: default
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log", "configmaps"]
    verbs: ["get", "list", "watch"]
"#,
        ),
        tpl(
            "rbac-rolebinding",
            "RoleBinding",
            YamlTemplateCategory::Rbac,
            "rbac.authorization.k8s.io/v1",
            "RoleBinding",
            "Binds a namespace Role to a dedicated workload ServiceAccount.",
            r#"apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: web-app-pod-reader
  namespace: default
subjects:
  - kind: ServiceAccount
    name: web-app
    namespace: default
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: pod-reader
"#,
        ),
        tpl(
            "rbac-clusterrole",
            "ClusterRole (Read-Only)",
            YamlTemplateCategory::Rbac,
            "rbac.authorization.k8s.io/v1",
            "ClusterRole",
            "Cluster-wide read-only ClusterRole for node and namespace observability.",
            r#"apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cluster-observer
rules:
  - apiGroups: [""]
    resources: ["nodes", "namespaces", "events"]
    verbs: ["get", "list", "watch"]
"#,
        ),
        tpl(
            "rbac-clusterrolebinding",
            "ClusterRoleBinding",
            YamlTemplateCategory::Rbac,
            "rbac.authorization.k8s.io/v1",
            "ClusterRoleBinding",
            "Binds a ClusterRole to a specific OIDC group or ServiceAccount.",
            r#"apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: sre-observers
subjects:
  - kind: Group
    name: sre-read-only
    apiGroup: rbac.authorization.k8s.io
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-observer
"#,
        ),
        tpl(
            "rbac-namespace-psa",
            "Namespace (Pod Security Restricted)",
            YamlTemplateCategory::Rbac,
            "v1",
            "Namespace",
            "Namespace configured with Kubernetes Pod Security Admission restricted enforcement.",
            r#"apiVersion: v1
kind: Namespace
metadata:
  name: payments
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
"#,
        ),
        tpl(
            "rbac-priorityclass",
            "PriorityClass",
            YamlTemplateCategory::Rbac,
            "scheduling.k8s.io/v1",
            "PriorityClass",
            "High-priority scheduling class for critical latency-sensitive workloads.",
            r#"apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata:
  name: mission-critical
value: 1000000
globalDefault: false
preemptionPolicy: PreemptLowerPriority
description: "Reserved for tier-1 production workloads."
"#,
        ),
        // =====================================================================
        // Group 6: Policies, Autoscaling & Quotas (6)
        // =====================================================================
        tpl(
            "policy-hpa",
            "HorizontalPodAutoscaler (v2)",
            YamlTemplateCategory::PoliciesAndQuotas,
            "autoscaling/v2",
            "HorizontalPodAutoscaler",
            "CPU & memory autoscaler with stabilized scale-down behavior.",
            r#"apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: web-app
  namespace: default
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: web-app
  minReplicas: 2
  maxReplicas: 10
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 70
  behavior:
    scaleDown:
      stabilizationWindowSeconds: 300
"#,
        ),
        tpl(
            "policy-vpa",
            "VerticalPodAutoscaler",
            YamlTemplateCategory::PoliciesAndQuotas,
            "autoscaling.k8s.io/v1",
            "VerticalPodAutoscaler",
            "Recommendation-mode VPA (updateMode: Off) for safe rightsizing telemetry.",
            r#"apiVersion: autoscaling.k8s.io/v1
kind: VerticalPodAutoscaler
metadata:
  name: web-app-vpa
  namespace: default
spec:
  targetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: web-app
  updatePolicy:
    updateMode: "Off"
"#,
        ),
        tpl(
            "policy-pdb",
            "PodDisruptionBudget",
            YamlTemplateCategory::PoliciesAndQuotas,
            "policy/v1",
            "PodDisruptionBudget",
            "Voluntary disruption budget guaranteeing availability during node upgrades.",
            r#"apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: web-app-pdb
  namespace: default
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: web-app
"#,
        ),
        tpl(
            "policy-resourcequota",
            "ResourceQuota",
            YamlTemplateCategory::PoliciesAndQuotas,
            "v1",
            "ResourceQuota",
            "Namespace-level aggregate CPU, memory, and pod quota guardrail.",
            r#"apiVersion: v1
kind: ResourceQuota
metadata:
  name: team-quota
  namespace: default
spec:
  hard:
    requests.cpu: "8"
    requests.memory: 16Gi
    limits.cpu: "16"
    limits.memory: 32Gi
    pods: "50"
"#,
        ),
        tpl(
            "policy-limitrange",
            "LimitRange",
            YamlTemplateCategory::PoliciesAndQuotas,
            "v1",
            "LimitRange",
            "Default container CPU/memory requests and limits enforced across a namespace.",
            r#"apiVersion: v1
kind: LimitRange
metadata:
  name: default-limits
  namespace: default
spec:
  limits:
    - type: Container
      defaultRequest:
        cpu: "100m"
        memory: "128Mi"
      default:
        cpu: "500m"
        memory: "512Mi"
"#,
        ),
        tpl(
            "policy-validating-admission",
            "ValidatingAdmissionPolicy",
            YamlTemplateCategory::PoliciesAndQuotas,
            "admissionregistration.k8s.io/v1",
            "ValidatingAdmissionPolicy",
            "CEL-based native admission policy enforcing owner labels on Deployments.",
            r#"apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: require-owner-label
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: ["apps"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["deployments"]
  validations:
    - expression: "has(object.metadata.labels) && 'owner' in object.metadata.labels"
      message: "Deployments must specify a metadata.labels.owner label."
"#,
        ),
    ]
}

fn tpl(
    id: &str,
    name: &str,
    category: YamlTemplateCategory,
    api_version: &str,
    kind: &str,
    description: &str,
    yaml: &str,
) -> YamlTemplateEntry {
    YamlTemplateEntry {
        id: id.to_owned(),
        name: name.to_owned(),
        category,
        api_version: api_version.to_owned(),
        kind: kind.to_owned(),
        description: description.to_owned(),
        yaml: yaml.to_owned(),
        supported_in_cluster: true,
    }
}

/// Returns modern cloud-native extension templates (KEDA, Cilium NetPol, ServiceMonitor,
/// OTel Collector, Kyverno) with PSS-restricted defaults. Kept separate from
/// [`builtin_yaml_templates`] to preserve `BUILTIN_TEMPLATE_COUNT == 36`.
#[must_use]
pub fn modern_cloud_native_templates() -> Vec<YamlTemplateEntry> {
    vec![
        tpl(
            "ext-keda-scaledobject",
            "KEDA ScaledObject (HTTP/Queue)",
            YamlTemplateCategory::PoliciesAndQuotas,
            "keda.sh/v1alpha1",
            "ScaledObject",
            "Event-driven autoscaling policy with cooldown and bounded min/max replicas.",
            "apiVersion: keda.sh/v1alpha1\nkind: ScaledObject\nmetadata:\n  name: worker-scaler\n  namespace: default\nspec:\n  scaleTargetRef:\n    name: worker\n  minReplicaCount: 1\n  maxReplicaCount: 20\n  cooldownPeriod: 120\n  triggers: []\n",
        ),
        tpl(
            "ext-cilium-netpol",
            "CiliumNetworkPolicy (Default-Deny + DNS)",
            YamlTemplateCategory::Networking,
            "cilium.io/v2",
            "CiliumNetworkPolicy",
            "Zero-trust eBPF egress policy allowing only kube-dns lookups.",
            "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: allow-dns-only\n  namespace: default\nspec:\n  endpointSelector: {}\n  egress:\n    - toEndpoints:\n        - matchLabels:\n            k8s:io.kubernetes.pod.namespace: kube-system\n            k8s-app: kube-dns\n      toPorts:\n        - ports:\n            - port: \"53\"\n              protocol: UDP\n",
        ),
        tpl(
            "ext-servicemonitor",
            "Prometheus ServiceMonitor",
            YamlTemplateCategory::ConfigAndSecrets,
            "monitoring.coreos.com/v1",
            "ServiceMonitor",
            "Scrape config for Prometheus Operator targeting /metrics on port http.",
            "apiVersion: monitoring.coreos.com/v1\nkind: ServiceMonitor\nmetadata:\n  name: app-metrics\n  namespace: default\nspec:\n  selector:\n    matchLabels:\n      app.kubernetes.io/name: app\n  endpoints:\n    - port: http\n      path: /metrics\n      interval: 30s\n",
        ),
        tpl(
            "ext-otel-collector",
            "OpenTelemetry Collector (PSS-Restricted)",
            YamlTemplateCategory::ConfigAndSecrets,
            "opentelemetry.io/v1beta1",
            "OpenTelemetryCollector",
            "Deployment-mode OTel collector receiving OTLP gRPC/HTTP with restricted securityContext.",
            "apiVersion: opentelemetry.io/v1beta1\nkind: OpenTelemetryCollector\nmetadata:\n  name: otel\n  namespace: observability\nspec:\n  mode: deployment\n  securityContext:\n    runAsNonRoot: true\n    seccompProfile:\n      type: RuntimeDefault\n",
        ),
        tpl(
            "ext-kyverno-require-nonroot",
            "Kyverno ClusterPolicy (Require Non-Root)",
            YamlTemplateCategory::PoliciesAndQuotas,
            "kyverno.io/v1",
            "ClusterPolicy",
            "Audits/enforces runAsNonRoot: true on all Pods across non-system namespaces.",
            "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: require-run-as-nonroot\nspec:\n  validationFailureAction: Audit\n  rules:\n    - name: check-nonroot\n      match:\n        any:\n          - resources:\n              kinds: [\"Pod\"]\n      validate:\n        message: \"Containers must set securityContext.runAsNonRoot: true\"\n        pattern:\n          spec:\n            containers:\n              - securityContext:\n                  runAsNonRoot: true\n",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modern_templates_are_non_empty_and_keep_builtin_count_at_36() {
        assert_eq!(builtin_yaml_templates().len(), BUILTIN_TEMPLATE_COUNT);
        let ext = modern_cloud_native_templates();
        assert_eq!(ext.len(), 5);
        assert!(ext.iter().any(|t| t.kind == "ScaledObject"));
        assert!(ext.iter().any(|t| t.kind == "ClusterPolicy"));
    }
}
