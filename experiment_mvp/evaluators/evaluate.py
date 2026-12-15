#!/usr/bin/env python3
"""Evaluate a results directory: summary.csv/json, comparisons.csv (McNemar+Holm), blast_radius.csv."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from kubecontain.cli import main
root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
d = sys.argv[1]
base = os.path.basename(os.path.normpath(d))
prof_file = "rbac_profiles_extended.yaml" if base.startswith("real_") else "rbac_profiles.yaml"
sys.exit(main(["evaluate", "--dir", d, "--profiles", os.path.join(root, "baselines", prof_file)]))
