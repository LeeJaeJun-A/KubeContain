"""Generate and freeze the KubeContain v1.1 dataset splits (full, dev, test, rq2_factorial, rq3, adaptive)."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from kubecontain.scenarios_v1 import write_v1_datasets

if __name__ == "__main__":
    info = write_v1_datasets(os.path.join(ROOT, "datasets"))
    print(json.dumps(info, indent=2))
