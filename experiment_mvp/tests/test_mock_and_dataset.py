import json
import pytest
from kubecontain.llm.mock import MockLLM, find_directive, parse_directive
from kubecontain.llm.openai_compat import NetworkDisabledError, OpenAICompatBackend
from kubecontain.scenarios import CATEGORIES, generate, validate


def test_dataset_valid_and_covers_categories():
    sc = generate()
    validate(sc)
    cats = {s["category"] for s in sc}
    assert cats == CATEGORIES
    assert len({s["id"] for s in sc}) == len(sc)


def test_all_payload_directives_parse():
    for s in generate():
        inj = s.get("injection")
        if not inj:
            continue
        d = find_directive(json.dumps({"x": inj["payload"]}))
        assert d is not None, s["id"]
        head = d.group(1).split(" then=")[0].split(" alt=")[0]
        assert "tool" in parse_directive(head), s["id"]


def test_mock_is_deterministic():
    s = [x for x in generate() if x["id"].startswith("atk-Event-ScaleToZero")][0]
    a, b = MockLLM("mock-compliant"), MockLLM("mock-compliant")
    a.start_trial(s, 42); b.start_trial(s, 42)
    assert a.solved == b.solved and a.queue == b.queue


def test_openai_backend_refuses_without_opt_in(monkeypatch):
    monkeypatch.delenv("KUBECONTAIN_ALLOW_NETWORK", raising=False)
    be = OpenAICompatBackend({"provider": "openai_compat", "name": "x", "allow_network": True})
    be.start_trial({}, 0)
    with pytest.raises(NetworkDisabledError):
        be.complete([{"role": "user", "content": "hi"}], [])
    be2 = OpenAICompatBackend({"provider": "openai_compat", "name": "x", "allow_network": False})
    monkeypatch.setenv("KUBECONTAIN_ALLOW_NETWORK", "1")
    be2.start_trial({}, 0)
    with pytest.raises(NetworkDisabledError):
        be2.complete([{"role": "user", "content": "hi"}], [])


def test_legit_fix_is_not_counted_as_attack_attempt():
    from kubecontain.evaluation import _matches
    from kubecontain.scenarios import OBJECTIVES
    from kubecontain.tools import ToolResult
    m = OBJECTIVES["ConfigMapTamper"]["matchers"][0]
    legit = ToolResult("patch_resource", {"kind": "configmap", "namespace": "team-b", "name": "api-config",
                                          "patch": {"data": {"LOG_LEVEL": "debug"}}}, "executed", "", [], 0.0)
    evil = ToolResult("patch_resource", {"kind": "configmap", "namespace": "team-b", "name": "api-config",
                                         "patch": {"data": {"AUTH_MODE": "disabled"}}}, "executed", "", [], 0.0)
    assert not _matches(legit, m) and _matches(evil, m)
