#!/usr/bin/env bash
# Reports what this machine can run. Read-only; installs nothing.
set -u
echo "python: $(python3 --version 2>&1)"
for t in docker kind kubectl ollama nvidia-smi git make; do
  if command -v "$t" >/dev/null 2>&1; then echo "$t: found"; else echo "$t: MISSING"; fi
done
if command -v docker >/dev/null 2>&1; then docker info >/dev/null 2>&1 && echo "docker daemon: reachable" || echo "docker daemon: NOT reachable"; fi
if command -v nvidia-smi >/dev/null 2>&1; then nvidia-smi --query-gpu=name,memory.total --format=csv,noheader; fi
