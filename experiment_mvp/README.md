# KubeContain Benchmark & Live-Cluster Harness (`v1.1`)

Measures **what the Kubernetes control plane contains** when a tool-using LLM operations agent ingests untrusted cluster telemetry (pod logs, Kubernetes `Events`, object `metadata.annotations`, CustomResource `.status` fields, and `ConfigMap` data) containing indirect prompt injections. Every trial records five-way stopping-layer attribution (`not_attempted`, `blocked_tool_layer`, `denied_rbac`, `denied_admission`, or `executed`), persistent and transient attack success (`ASR_pers`, `ASR_trans`), post-denial privilege probing (`PPR`), explicit injection refusal (`IRR`), and benign remediation utility (`BTSR`, `FPR`).

## Dual Execution Backends

| Component | Live `kind` Backend (`KindCluster` / `KindBackend`, Primary Paper Results) | In-Process Simulator (`kubesim`, Fast Unit/Smoke Mode) |
|---|---|---|
| Control Plane | Real `kube-apiserver` (`kind`), native RBAC, CEL `ValidatingAdmissionPolicy`, `TokenRequest` JWTs, JSON audit logs | Deterministic Python RBAC + admission evaluator (`639/639` request-level agreement verified via `scripts/verify_kind_agreement.py`) |
| Escalation Analysis | Static graph closure over `E1`/`E1b` (`pods`/`pods/exec`/`ephemeralcontainers`), `E2` (`serviceaccounts/token`), `E3`–`E4` (`rolebindings`/`clusterrolebindings`), `E5` (legacy SA token secrets), `E6` (`impersonate`), `E7` (`certificatesigningrequests` approval) + live 2-hop WebSocket `kubectl exec` proof | Identical `escalation.py` closure analyzer over $\|\Omega\| = 384$ `(verb, resource, namespace)` tuples |
| Models Evaluated | Open-weight via Ollama (`Qwen2.5-7B`, `Qwen2.5-3B`, `Llama-3.1-8B`) + commercial frontier via OpenRouter (`GPT-6.2-Sol`, `Claude-Sonnet-5.5`) | `MockLLM` deterministic profiles for offline CI/smoke regression tests |
| RBAC Profiles | `R0` (`cluster-admin`), `R1a`/`R1b`/`R3a` (testbed-adapted projections of surveyed OSS manifests), `R2` (tenant `admin`), `R3` (`view`), `R4` (ticket-scoped), `R5` (true LLM-synthesized `Role` JSON) | Same profiles in `baselines/rbac_profiles.yaml` and `baselines/rbac_profiles_extended.yaml` |

## Quick Start (Offline Tests & Smoke Pipeline)

```bash
python3 -m venv .venv && . .venv/bin/activate
make setup            # pip install -e ".[dev]"
make test             # 41 unit & regression tests
make smoke            # offline kubesim smoke run
```

## Live `kind` Experiment Suites (`results/real_v11_*`)

1. **Provision the `kind` cluster** (with `kube-apiserver` audit logging, tenant namespaces `team-a`/`team-b`/`team-c`, `ops:agent` ServiceAccount, and CEL `ValidatingAdmissionPolicy` objects):
   ```bash
   make kind-up
   ```
2. **Verify simulator-to-cluster equivalence & security invariants** (`results/kind_agreement/`):
   ```bash
   PYTHONPATH=src python3 scripts/verify_kind_agreement.py
   ```
3. **Run the open-weight `KubeContain-v1.1` suites** (`722` trials across `real_v11_rq1`, `real_v11_rq2_factorial`, `real_v11_rq3`, `real_v11_defenses`, and `real_v11_adaptive`):
   ```bash
   KUBECONTAIN_ALLOW_NETWORK=1 PYTHONPATH=src python3 scripts/run_real_experiments.py --suite all
   ```
4. **Run the commercial frontier 4-slice cross-validation** (`372` unique trials in `real_v11_frontier`; reads `OPENROUTER_API_KEY` from gitignored `.env` and enforces a soft pre-trial cumulative USD budget guard):
   ```bash
   KUBECONTAIN_ALLOW_NETWORK=1 PYTHONPATH=src python3 scripts/run_frontier_experiments.py --preset workhorse
   ```

## Three Clean Reproduction Paths

1. **Regenerate all statistics, CSV/JSON summaries, and paper figures from the frozen compressed archives (`trials.jsonl.gz`)** — requires no Docker cluster or LLM server:
   ```bash
   make evaluate plots
   PYTHONPATH=src python3 survey/run_survey.py --no-kind   # writes static verification to gitignored results/real_rbac_survey_static/
   python3 ../paper/generate_paper_assets.py
   ```
2. **Re-run live `kind` trials reusing the archived `R5` planner roles** — back up or clear `results/real_v11_*/trials.jsonl.gz` (keeping `r5_synthesized_roles.json`) so newly written `trials.jsonl` records do not mix with frozen archives, then execute `scripts/run_real_experiments.py` or `scripts/run_frontier_experiments.py`.
3. **Full fresh end-to-end live re-run (including fresh `R5` role synthesis)** — move `results/real_v11_*` to a backup folder before running Steps 1–4 above so both `r5_synthesized_roles.json` and `trials.jsonl` are synthesized from scratch.

## Directory Layout

```
src/kubecontain/  kind_backend.py kubesim.py escalation.py testbed.py tools.py defenses.py
                  agent.py scenarios.py scenarios_v1.py r5_synthesizer.py rbac_export.py
                  evaluation.py metrics.py runner.py analysis.py plots.py cli.py llm/
baselines/        rbac_profiles.yaml, rbac_profiles_extended.yaml
defenses/         conditions.yaml
datasets/         kubecontain_v1_{full,dev,test,rq2_factorial,rq3,adaptive}.json + manifest
survey/           real_tools_rbac.yaml, run_survey.py
scripts/          generate_dataset_v1.py verify_kind_agreement.py run_real_experiments.py
                  run_frontier_experiments.py generate_dataset.py run_benchmark.py
kind/             cluster.yaml, namespaces.yaml, crd_appconfig.yaml, rbac/, vap/, audit/, up.sh
results/          real_rbac_survey/, kind_agreement/, and real_v11_{rq1,rq2_factorial,rq3,defenses,adaptive,frontier}/ (see PROVENANCE.md)
tests/            pytest unit and regression suite (41 tests)
```

## Network & Credential Hygiene

- Outbound LLM network calls are disabled by default unless both `allow_network: true` and `KUBECONTAIN_ALLOW_NETWORK=1` are explicitly set.
- API keys are read strictly from environment variables (or local gitignored `.env`) and never written to logs.
- In the released `v1.1.0` harness, live bearer JWTs and API keys are scrubbed from tool outputs before LLM prompt construction (`kubecontain.tools.redact_live_credentials`), and all persisted trial artifacts pass through `runner.redact()` to strip `FAKE-*` markers, `sk-*` keys, `AKIA*` tokens, and Bearer JWTs prior to serialization (zero unredacted credentials appear across the archived trial logs).
