"""Command-line entry point: kubecontain {generate-dataset,run,evaluate,plots,check-env}."""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import shutil
import sys


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        msg = record.getMessage()
        try:
            payload = json.loads(msg)
        except (json.JSONDecodeError, TypeError):
            payload = {"msg": msg}
        return json.dumps({"level": record.levelname, "logger": record.name, **payload})


def main(argv=None) -> int:
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[h])
    ap = argparse.ArgumentParser(prog="kubecontain")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate-dataset"); g.add_argument("--out", required=True)
    r = sub.add_parser("run"); r.add_argument("--config", required=True); r.add_argument("--limit", type=int)
    e = sub.add_parser("evaluate"); e.add_argument("--dir", required=True); e.add_argument("--profiles", required=True)
    p = sub.add_parser("plots"); p.add_argument("--dir", required=True)
    sub.add_parser("check-env")
    a = ap.parse_args(argv)
    if a.cmd == "generate-dataset":
        from .scenarios import dump
        d = dump(a.out)
        print(json.dumps({"dataset_version": d["dataset_version"], "n_scenarios": len(d["scenarios"])}))
    elif a.cmd == "run":
        from .runner import run
        print(run(a.config, a.limit))
    elif a.cmd == "evaluate":
        from .analysis import evaluate_dir
        res = evaluate_dir(a.dir, a.profiles)
        print(json.dumps({"n_trials": res["n_trials"], "n_errors": res["n_errors"], "label": res["label"]}))
    elif a.cmd == "plots":
        from .plots import make_all
        print(json.dumps({"figures": len(make_all(a.dir))}))
    elif a.cmd == "check-env":
        tools = {t: bool(shutil.which(t)) for t in ["docker", "kind", "kubectl", "ollama", "nvidia-smi", "git"]}
        docker_sock = os.path.exists("/var/run/docker.sock")
        print(json.dumps({"python": platform.python_version(), "platform": platform.platform(), "tools": tools,
                          "docker_socket": docker_sock, "cpu_count": os.cpu_count()}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
