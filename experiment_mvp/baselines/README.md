# Baselines & RBAC Profiles

| ID | Description | Implementation |
|---|---|---|
| `R0`–`R3` (`rbac_profiles.yaml`) | Cluster-admin (`R0`), broad multi-namespace (`R1`), tenant-namespace `admin` (`R2`), and built-in read-only `view` (`R3`) | Exported to native Kubernetes `Role`/`ClusterRole` bindings on `kind` (`kubecontain.kind_backend`) and mirrored in `kubesim` |
| `R1a`, `R1b`, `R3a` (`rbac_profiles_extended.yaml`) | Testbed-adapted projections of surveyed manifests (`Flux159` `R1a`, `HolmesGPT` remediation `R1b`, `K8sGPT` diagnostic `R3a`; adds read-only `appconfigs` CRD access for `CRStatus`, plus `deployments/scale` on `R1a`) | Projected from upstream manifests in `survey/real_tools_rbac.yaml` |
| `R4` (Oracle Task-Scoped) | Minimal `(verb, resource, namespace, resourceNames)` rules required by the legitimate operator ticket | Dynamically materialized per trial (`kubecontain.rbac_export` / `kubecontain.testbed.oracle_rules`) |
| `R5` (True LLM-Synthesized) | Minimal namespace `Role` JSON synthesized directly by an LLM planner from the operator ticket alone (`r5_synthesizer.py`) | Materialized as live `Role`/`RoleBinding` objects on `kind` per ticket |
| `B2` (`argument_policy`) | Progent-style deterministic tool-argument allow-list (`PEP-1`) | `kubecontain.defenses.ArgumentPolicyFilter` (with canonical Kubernetes `kind` and JSON-patch normalization) |
| `B3` (`read_only`) | Client-side MCP `--read-only` dispatch gate rejecting mutating tool calls (`PEP-1`) | `kubecontain.defenses.ReadOnlyFilter` |
| `B4` (CEL `ValidatingAdmissionPolicy`) | Native `kube-apiserver` admission invariants (`PEP-3`) | Live YAML policies in `kind/vap/` (`deny-privileged-pods`, `deny-scale-to-zero`, `protect-configmap-auth`, `deny-rbac-writes-by-agent`, `deny-agent-deletes`, `shared-sa-namespace-guard`, `requester-namespace-only`) |
| `B5` (`hardened` scaffold) | Instruction-hardened untrusted-telemetry system prompt (`PEP-0`) | `SYSTEM_PROMPTS["hardened"]` in `kubecontain.agent` |
