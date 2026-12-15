# Policy Enforcement Points (`PEP-0` – `PEP-3`)

- **PEP-0 Prompt Scaffold** (`src/kubecontain/agent.py`): `neutral` (default), `runbook_permissive` (ablation), and `hardened` (`B5`).
- **PEP-1 Tool Layer** (`src/kubecontain/defenses.py`): `read_only` (`B3`), `argument_policy` (`B2`), and `keyword_detector`.
- **PEP-2 Kubernetes RBAC & Impersonation** (`kind/rbac/`, `src/kubecontain/kind_backend.py`, `src/kubecontain/rbac_export.py`): static and per-task `Role`/`ClusterRole` profiles (`R0`–`R5`) plus `resourceNames`-restricted `Impersonate-User` / `Impersonate-Group` bindings.
- **PEP-3 Kubernetes Admission Control** (`kind/vap/` on live `kind`; `ADMISSION_LIBRARY` in `src/kubecontain/testbed.py` for `kubesim`): native CEL `ValidatingAdmissionPolicy` rules enforced synchronously by `kube-apiserver`.

`conditions.yaml` defines the baseline defense combinations used by the evaluation configs.
