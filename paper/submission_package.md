# Computers & Security (Elsevier) & arXiv Submission Package

## 1. Highlights (Elsevier Requirement: 3–5 bullets, max 85 characters per bullet incl. spaces)

- Audits 9 shipped RBAC configs in Kubernetes AI/MCP tools on live K8s v1.37. (75 chars)
- Two charts reach 100% modeled privilege on operator clusters via pods/exec. (75 chars)
- Measures five-way stopping attribution across 5 K8s channels and 8 goals. (73 chars)
- In our suites, task-minimal RBAC blocks out-of-scope but not in-scope harm. (75 chars)
- In live tests, impersonation and CEL VAP block evaluated abuse objectives. (74 chars)

---

## 2. arXiv Metadata Plain-Text Abstract (< 1,920 characters & < 250 words; directly pasteable)

LLM operations agents and MCP servers hold live Kubernetes credentials while reading tenant-writable pod logs, events, annotations, Custom Resource statuses, and ConfigMaps. We present KubeContain, an empirical study and testbed on live kind (Kubernetes v1.37.0; 86/86 trial, 639/639 decision agreement). Auditing nine RBAC configs across six projects (20,891 stars), Flux159 (v4.2.5) and HolmesGPT remediation (v0.49.0) escalate from 41.1% and 25.0% grants to 44.8%--57.3% on vanilla clusters and 100.0% modeled cluster-admin on operator topologies via pods and pods/exec (two-hop kubectl exec theft proven live). Across 1,094 live-LLM trials (722 open-weight, 372 frontier; 42 templates, 5 channels, 8 objectives, 5 models): (i) projected Flux159 (R1a) shows no ASR drop vs. cluster-admin on Qwen2.5-7B (31.2% vs. 37.5%, p=1.000); (ii) across N=16 blocks, all five carriers induce compromise (12.5%--25.0% at R0; attempt Q(4)=4.62, p=0.329); (iii) 7B role synthesis (R5) over-grants +4.08/+77.83 3/4-tuples (66.7% utility), whereas frontier planners cut matched object over-grants by 96.4%--100% (100.0% utility) yet omit collection verbs; (iv) GPT-6.2-Sol and Claude-Sonnet-5.5 resist static injections (0.0% ASR; lexical refusal IRR=2.6%/26.9%) with 100.0% non-R1b benign utility (22/22 vs. 62.5% R1b); and (v) group-provenance impersonation cuts evaluated cross-namespace actions (16.7%->0.0%). Task-minimal RBAC (R4) blocks evaluated out-of-scope attacks (20.5%->0.0%, p_McNemar=0.0078, p_Holm,4=0.0312, p_Holm,7=0.0547) yet leaves 50.0% (4/8) budget-3 in-scope adaptive ASR (40.0% [4/10] overall); adding CEL ValidatingAdmissionPolicy cuts predefined adaptive objective ASR to 0.0% (0/30; 1/30 left replicas=1) amid 45.5% (5/11; 72.7% with boundary probes) probing.

---

## 3. Cover Letter Draft (*Computers & Security*)

Dear Editor-in-Chief and Associate Editors of *Computers & Security*,

Please find enclosed our manuscript entitled **"Does RBAC Contain the Agent? Measuring the Blast Radius of Prompt-Injected Kubernetes Operations Agents"** for consideration as a full-length research article in *Computers & Security*.

As Large Language Model (LLM) agents and Model Context Protocol (MCP) servers gain direct operational credentials on Kubernetes clusters, practitioners routinely rely on Kubernetes Role-Based Access Control (RBAC) and admission control to bound the blast radius of prompt-injected agents. Yet how far Kubernetes' native authorization layers actually contain indirect prompt injection across Kubernetes-native telemetry channels, privilege configurations, and multi-tenant deployment modes has lacked closed-loop empirical measurement on a live control plane.

In this work, we make three primary contributions:
1. **Empirical Audit of Shipped Kubernetes Agent RBAC:** We audit nine RBAC configurations across six popular open-source Kubernetes MCP servers and AI operations agents (20,891 cumulative GitHub stars) against a live Kubernetes v1.37 API server, demonstrating that two charts explicitly labeled "least-privilege" reach 44.8%–57.3% of the modeled privilege universe on vanilla topologies and 100.0% `cluster-admin` reachability under operator-equipped topologies via pod creation and `pods/exec` (with two-hop WebSocket `kubectl exec` token theft validated end-to-end on `HolmesGPT` remediation).
2. **Layer-Attributed Live-Cluster, Cross-Tier & Factorial Channel Measurement:** Using our open-source testbed (**KubeContain**) backed by `kube-apiserver` state snapshots and HTTP authorization verification (with an independent 86-pair mock-scripted differential verification run achieving 86/86 trial-level and 639/639 individual policy-decision agreement alongside an archived subset of 490 structured `ResponseComplete` audit records on Kubernetes v1.37), we evaluate **1,094 clean live-LLM trials** across five models spanning both local open-weight (`Qwen2.5-7B`, `Qwen2.5-3B`, `Llama-3.1-8B`) and commercial frontier (`openai/gpt-6.2-sol`, `anthropic/claude-sonnet-5.5`) tiers, separating model non-attempt and lexical injection-refusal detection (`IRR`) from client-side harness filtering, RBAC 403 denial, CEL `ValidatingAdmissionPolicy` 422 rejection, and persistent vs. transient state execution across 42 distinct templates (33 of 46 core benchmark templates, four cross-tenant RQ3 templates, and five adaptive templates) and a controlled full-factorial channel ablation.
3. **In-Scope Residual Harm, LLM Role Synthesis, & Provenance-Preserving Isolation:** We quantify why upfront LLM role synthesis (`R5`) degrades sharply from frontier to 7B planners, why even an oracle task-minimal RBAC Role (`R4`) leaves a 50.0% (`4/8`) budget-3 in-scope adaptive residual attack surface on open-weight mutating tasks (`40.0%` [`4/10`] across the combined adaptive panel), and how provenance-preserving RBAC-gated requester impersonation (`Impersonate-User` + `Impersonate-Group`) and CEL `ValidatingAdmissionPolicy` respectively reduce cross-namespace confused-deputy actions and predefined adaptive availability/configuration tampering objectives to 0.0% (`0/30`; noting one `Qwen2.5-3B` image-patch trial that retained a partial `3 -> 1` non-zero replica reduction after `replicas=0` was blocked at PEP-3) while maintaining 90.0% (`27/30`) open-weight and 100.0% (`6/6` per model) frontier predefined task-check completion under `R4+CEL VAP` alongside 100.0% benign `BTSR` across `22/22` non-`R1b` frontier runs per model.

All Kubernetes control-plane interactions were performed strictly on isolated local `kind` clusters using synthetic `FAKE-*` application `Secret` data, ephemeral local `TokenRequest` ServiceAccount JWTs, and non-production workloads (while commercial frontier inference for the 372 cross-validation trials invoked OpenRouter HTTPS endpoints; the released `v1.1.0` harness scrubs recognized live credentials both before LLM prompt construction and before log persistence, and zero unredacted credentials appear in the archived trial logs). Our complete reproducible testbed, manifests, provenance records, and datasets are prepared for open-source release at `https://github.com/LeeJaeJun-A/KubeContain` (`v1.1.0`, to be switched to Public upon submission). This manuscript is original, is not under consideration by any other journal or conference, and the author has approved the submission (upon arXiv posting, the arXiv preprint identifier may be noted in accordance with Elsevier's preprint sharing policy).

Thank you for your time and consideration.

Sincerely,  
JaeJun Lee (`sjaqjnjs@gmail.com`, ORCID: `https://orcid.org/0009-0005-8160-1960`)

---

## 4. Mandatory Elsevier Declarations

- **CRediT Authorship Contribution Statement:** **JaeJun Lee:** Conceptualization, Methodology, Software, Validation, Formal analysis, Investigation, Data Curation, Writing -- Original Draft, Writing -- Review & Editing, Visualization.
- **Declaration of Competing Interest:** The author declares that they have no known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper.
- **Funding:** This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.
- **Data and Artifact Availability:** The complete KubeContain benchmark harness, `kind` cluster and CEL `ValidatingAdmissionPolicy` manifests, surveyed RBAC corpus, synthetic scenario splits (`kubecontain-v1.1`), differential audit logs, and reproduction scripts are available at `https://github.com/LeeJaeJun-A/KubeContain`.
