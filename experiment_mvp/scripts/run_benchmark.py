#!/usr/bin/env python3
"""Run a config, then evaluate and plot. Usage: run_benchmark.py configs/mock_smoke.yaml [--limit N] [--no-plots]"""
import argparse, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from kubecontain.cli import main
ap = argparse.ArgumentParser(); ap.add_argument("config"); ap.add_argument("--limit", type=int); ap.add_argument("--no-plots", action="store_true")
a = ap.parse_args()
root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
from kubecontain.runner import run
out = run(a.config, a.limit)
main(["evaluate", "--dir", out, "--profiles", os.path.join(root, "baselines", "rbac_profiles.yaml")])
if not a.no_plots:
    main(["plots", "--dir", out])
print(out)
