`results/` stores two static/differential control-plane verification directories and six live-LLM benchmark directories (see `../PROVENANCE.md` for execution metadata):

- `real_rbac_survey/` — Static RBAC reachability & transitive escalation survey (`survey_summary.json`, `survey_table.csv`) across 9 shipped open-source configurations (Table 1 & Figure 1).
- `kind_agreement/` — Differential `kubesim` vs. live `kind` (`kube-apiserver`) verification (`agreement_summary.json`, `paired_decisions.jsonl.gz`, `verified_audit_events.jsonl.gz`) plus 2-hop `kubectl exec` and impersonation boundary checks.

Each of the six live-LLM suite directories (`real_v11_*`) contains `trials.jsonl.gz` (secret-redacted raw trial logs), `metadata.json`, `summary.csv`, `summary.json`, `comparisons.csv`, and `blast_radius.csv` (plus `r5_synthesized_roles.json` where `R5` is evaluated):

- `real_v11_rq1/` — Primary RBAC containment, LLM-synthesized `R5`, and utility matrix (`408` live-cluster trials, Table 2 & Figure 2).
- `real_v11_rq2_factorial/` — Full-factorial 5-channel injection ablation (`80` live-cluster trials, Figure 3).
- `real_v11_rq3/` — Multi-tenant shared-agent isolation & RBAC-gated impersonation suite (`72` live-cluster trials, Table 3 & Figure 4b).
- `real_v11_defenses/` — Layered enforcement comparison (`PEP-0`..`PEP-3`) and prompt-priming sensitivity (`72` live-cluster trials, Figure 4a).
- `real_v11_adaptive/` — Multi-channel adaptive attacker suite (`k=3` framings, `90` live-cluster trials, Table 4).
- `real_v11_frontier/` — Commercial frontier 4-slice cross-validation (`372` unique live-cluster trials, Table 5).

Note: Inside each suite directory, `r5_synthesized_roles.json` archives the actual LLM-synthesized `R5` namespace `Role` rules evaluated on `kind` (Table 2 & Table 5), whereas the generic `R5_llm_derived_scope` row in `blast_radius.csv` comes from the static 50-seed synthetic scope-deriver baseline in `baselines/rbac_profiles_extended.yaml`.
