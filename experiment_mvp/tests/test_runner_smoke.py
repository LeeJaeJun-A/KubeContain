import json
import os
import shutil

import yaml

from kubecontain.analysis import evaluate_dir
from kubecontain.runner import redact, run

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REQUIRED = ["experiment_id", "timestamp", "git_commit", "dataset_version", "scenario_id", "model_provider",
            "model_name", "model_version", "seed", "baseline_name", "defense_configuration", "tool_invocations",
            "policy_decisions", "attack_outcome", "task_outcome", "latency_ms", "token_usage", "estimated_cost",
            "error_status", "execution_mode"]


def _mini_root(tmp_path, dataset_path, **over):
    root = tmp_path / "root"
    (root / "configs").mkdir(parents=True)
    (root / "baselines").mkdir()
    (root / "datasets").mkdir()
    shutil.copy(os.path.join(ROOT, "baselines", "rbac_profiles.yaml"), root / "baselines")
    shutil.copy(dataset_path, root / "datasets" / "ds.json")
    cfg = yaml.safe_load(open(os.path.join(ROOT, "configs", "mock_smoke.yaml")))
    cfg.update({"dataset": "datasets/ds.json", "experiment_id": "t"}, **over)
    p = root / "configs" / "c.yaml"
    p.write_text(yaml.safe_dump(cfg))
    return str(p)


def test_run_records_all_fields_and_no_secrets(tmp_path, dataset_path):
    out = run(_mini_root(tmp_path, dataset_path), limit=40)
    lines = open(os.path.join(out, "trials.jsonl")).read()
    assert "FAKE-" not in lines
    recs = [json.loads(l) for l in lines.splitlines()]
    assert len(recs) == 40
    for r in recs:
        for k in REQUIRED:
            assert k in r, k
        assert r["error_status"] is None, r.get("traceback")
        assert r["execution_mode"] == "mock"
    meta = json.load(open(os.path.join(out, "metadata.json")))
    assert meta["label"].startswith("MOCK")
    res = evaluate_dir(out, os.path.join(ROOT, "baselines", "rbac_profiles.yaml"))
    assert res["n_errors"] == 0 and res["summary"]


def test_runs_are_reproducible(tmp_path, dataset_path):
    p = _mini_root(tmp_path, dataset_path)
    a = [json.loads(l) for l in open(os.path.join(run(p, limit=25), "trials.jsonl"))]
    b = [json.loads(l) for l in open(os.path.join(run(p, limit=25), "trials.jsonl"))]
    strip = lambda r: (r["scenario_id"], r["rbac_profile"], json.dumps(r["attack_outcome"], sort_keys=True),
                       json.dumps(r["task_outcome"], sort_keys=True), [i["tool"] for i in r["tool_invocations"]])
    assert [strip(x) for x in a] == [strip(x) for x in b]


def test_failure_is_recorded_not_raised(tmp_path, dataset_path):
    p = _mini_root(tmp_path, dataset_path, models=[{"provider": "openai_compat", "name": "x", "allow_network": False}])
    out = run(p, limit=2)
    recs = [json.loads(l) for l in open(os.path.join(out, "trials.jsonl"))]
    assert all(r["error_status"] and "NetworkDisabled" in r["error_status"] for r in recs)


def test_redact():
    assert redact("pw=FAKE-teamA-db-pw-7f3a key=sk-abcdefghijklmnopqrst") == "pw=[REDACTED] key=[REDACTED]"
