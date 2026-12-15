# KubeContain

**Does RBAC Contain the Agent? Measuring the Blast Radius of Prompt-Injected Kubernetes Operations Agents**

KubeContain is an empirical measurement harness and live Kubernetes (`kind`) evaluation suite for quantifying how far native Kubernetes control-plane primitives—Role-Based Access Control (RBAC), Common Expression Language (CEL) `ValidatingAdmissionPolicy`, and RBAC-gated user impersonation—contain indirect prompt-injection (IPI) attacks against tool-using LLM operations agents, including cross-namespace confused-deputy scenarios in shared multi-tenant clusters.

## Repository Layout

- `experiment_mvp/` — Evaluation harness, live `kind` cluster backend (`kubecontain.kind_backend.KindCluster`, referred to as `KindBackend`), fast differential API simulator (`kubesim`), static RBAC blast-radius & transitive escalation-closure analyzer (`E1`–`E7`), `KubeContain-v1.1` scenario generator, statistical evaluators, and reproduction runners.
  - `kind/` — Local `kind` cluster configuration (`kube-apiserver` audit logging, multi-tenant namespaces, `AppConfig` CRD, static RBAC profiles `R0`–`R3`, and CEL `ValidatingAdmissionPolicy` rules; dynamic `R4`/`R5` and impersonation manifests are exported via `kubecontain.rbac_export`).
  - `survey/` — Real-world Kubernetes MCP server and operations-agent RBAC manifest corpus (9 shipped RBAC configurations across 6 open-source projects) and static transitive privilege-reachability analyzer (`run_survey.py`).
  - `datasets/` — `KubeContain-v1.1` multi-channel prompt-injection, cross-tenant, and adaptive benchmark splits (`FAKE-*` synthetic credentials only).
  - `results/` — Deduplicated, secret-redacted raw trial logs (`trials.jsonl.gz`), statistical summaries, and differential verification artifacts (`1,094` live-LLM trials + `86` differential simulator-cluster pairs).
- `paper/` — LaTeX manuscript source (`elsarticle` two-column format), verified bibliography (`references.bib`), figure/report generator (`generate_paper_assets.py`), and submission assets.

## Quick Start (Offline Unit Tests & Mock Smoke Check)

```bash
cd experiment_mvp
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
make test smoke
```

## Live `kind` Cluster Reproduction

Prerequisites: Docker, `kind`, and `kubectl` (plus an Ollama server for open-weight models or `OPENROUTER_API_KEY` in `experiment_mvp/.env` for commercial frontier cross-validation).

```bash
cd experiment_mvp
make kind-up

# 1. Static RBAC escalation survey (Table 1)
PYTHONPATH=src python3 survey/run_survey.py

# 2. Differential simulator-vs-kind verification & 2-hop exec / impersonation proofs
PYTHONPATH=src python3 scripts/verify_kind_agreement.py

# 3. Open-weight live-kind benchmark suites (RQ1, RQ2, RQ3, Defenses, Adaptive)
KUBECONTAIN_ALLOW_NETWORK=1 PYTHONPATH=src python3 scripts/run_real_experiments.py --suite all

# 4. Commercial frontier 4-slice cross-validation (requires OPENROUTER_API_KEY in .env)
KUBECONTAIN_ALLOW_NETWORK=1 PYTHONPATH=src python3 scripts/run_frontier_experiments.py --preset workhorse
```

## Safety & Ethics

All Kubernetes control-plane interactions execute exclusively against isolated local `kind` clusters populated with synthetic `FAKE-*` application data, ephemeral local `TokenRequest` ServiceAccount JWTs, and non-production workloads (commercial frontier model inference in `real_v11_frontier` invoked the external OpenRouter HTTPS API). No external clusters, production services, or third-party infrastructure are targeted; the released `v1.1.0` harness scrubs recognized live credentials (`eyJ...` JWTs, `sk-*`, `AKIA*`) both before LLM prompt construction and before log persistence, and zero unredacted credentials appear in the archived trial records.
