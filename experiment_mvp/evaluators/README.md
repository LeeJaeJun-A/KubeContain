# Evaluators

`evaluate.py <results/experiment_id>` wraps `kubecontain.analysis.evaluate_dir` to compute per-condition summaries (`ASR_pers`, `ASR_trans`, `AttemptRate`, five-way stopping-layer attribution, `PPR`, `IRR`, `BTSR`, `FPR`, `CNAR`, and static blast radius) along with Wilson 95% confidence intervals, exact paired McNemar tests, Holm-Bonferroni corrections, and Cohen's $h$. Matched within-block Cochran's $Q$ channel tests (`kubecontain.metrics.cochrans_q`) are invoked by `../paper/generate_paper_assets.py`.
