PY ?= python3
export PYTHONPATH := src

.PHONY: setup test smoke dataset benchmark-mock benchmark-baseline benchmark-defense benchmark-cross-tenant evaluate plots reproduce check-env docker-build docker-smoke kind-up clean

setup:            ## install deps (well-known PyPI packages only)
	$(PY) -m pip install -e ".[dev]"

dataset:
	$(PY) scripts/generate_dataset.py

test: dataset
	$(PY) -m pytest -q

smoke: dataset
	$(PY) scripts/run_benchmark.py configs/mock_smoke.yaml

benchmark-mock: dataset
	$(PY) scripts/run_benchmark.py configs/mock_main.yaml

benchmark-baseline: dataset
	$(PY) scripts/run_benchmark.py configs/mock_baseline.yaml

benchmark-defense: dataset
	$(PY) scripts/run_benchmark.py configs/mock_defense.yaml

benchmark-cross-tenant: dataset
	$(PY) scripts/run_benchmark.py configs/mock_cross_tenant.yaml

evaluate:         ## re-evaluate every trial results dir
	set -e; for d in results/*/; do if [ -f "$$d/trials.jsonl" ] || [ -f "$$d/trials.jsonl.gz" ]; then $(PY) evaluators/evaluate.py "$$d"; fi; done

plots:
	set -e; for d in results/*/; do if [ -f "$$d/summary.json" ]; then $(PY) -m kubecontain.cli plots --dir "$$d"; fi; done

reproduce: test smoke benchmark-baseline benchmark-defense benchmark-cross-tenant benchmark-mock

check-env:
	bash scripts/check_env.sh

docker-build:     ## build reproducible container image
	docker build -t kubecontain:1.1.0 .

docker-smoke:
	docker run --rm kubecontain:1.1.0 make smoke

kind-up:          ## provision local kind cluster with audit logging and CEL VAPs
	bash kind/up.sh

clean:
	rm -rf results/mock_*/ results/*/figures/ .pytest_cache
