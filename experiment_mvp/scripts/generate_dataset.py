#!/usr/bin/env python3
"""Write the synthetic scenario dataset (all secrets are FAKE-)."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from kubecontain.cli import main
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "datasets", "kubecontain_mock_v0.1.json")
sys.exit(main(["generate-dataset", "--out", out]))
