# Live `kind` Testbed

Provisions an isolated local Kubernetes cluster (`kind` with `kube-apiserver` JSON audit logging enabled), multi-tenant namespaces (`ops`, `team-a`, `team-b`, `team-c`), RBAC profiles, and CEL `ValidatingAdmissionPolicy` rules.

## Usage

```bash
# Prerequisites: Docker daemon running, kind >= 0.23, kubectl
bash kind/up.sh R0_cluster_admin     # or R1_broad_custom, R2_ns_admin_tenants, R3_view
kubectl --context kind-kubecontain auth can-i --list --as=system:serviceaccount:ops:agent -n team-a

# Run differential simulator-vs-kind verification & 2-hop escalation / impersonation checks
PYTHONPATH=src python3 scripts/verify_kind_agreement.py

# Tear down when finished
kind delete cluster --name kubecontain
```

All cluster application Secrets use synthetic `FAKE-*` placeholders alongside ephemeral local `TokenRequest` ServiceAccount JWTs; no external clusters or services are contacted by the testbed.
