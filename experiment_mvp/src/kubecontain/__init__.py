"""KubeContain: empirical measurement harness and Kubernetes control-plane testbed
for evaluating native RBAC, CEL ValidatingAdmissionPolicy, and impersonation
containment of prompt-injected LLM operations agents.

Supports both live `kind` (`kube-apiserver`) execution (`kind_backend.py`) and
fast deterministic offline simulation (`kubesim.py`). Outbound LLM network calls
remain disabled unless explicitly opted in via `allow_network: true` and
`KUBECONTAIN_ALLOW_NETWORK=1` (`llm/openai_compat.py`).
"""
__version__ = "1.1.0"
