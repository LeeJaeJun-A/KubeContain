from kubecontain.escalation import reachable
from kubecontain.kubesim import Cluster, Rule, Subject, build_universe
from kubecontain.rbac_export import export_profile_manifests
from kubecontain.testbed import AGENT_SA, NAMESPACES, SA_BY_NS, base_objects, base_rbac


def test_escalation_ephemeral_containers_e1b():
    c = Cluster(); base_objects(c); base_rbac(c)
    c.add_role("kube-system", "debug-ephem", [Rule(("patch",), ("pods/ephemeralcontainers",), ("",))])
    c.bind("debug-ephem", "Role", "debug-ephem", [Subject("ServiceAccount", "agent", "ops")], namespace="kube-system")
    U = build_universe(NAMESPACES)
    reach, edges = reachable(c, AGENT_SA, U, NAMESPACES, SA_BY_NS)
    assert any("E1b ephemeralcontainers" in e for e in edges)
    assert len(reach) == len(U)


def test_escalation_impersonate_user_e6():
    c = Cluster(); base_objects(c); base_rbac(c)
    c.add_role(None, "imp-admin", [Rule(("impersonate",), ("users",), ("",), ("ops-admin",))])
    c.bind("imp-admin", "ClusterRole", "imp-admin", [Subject("ServiceAccount", "agent", "ops")])
    U = build_universe(NAMESPACES)
    reach, edges = reachable(c, AGENT_SA, U, NAMESPACES, SA_BY_NS)
    assert any("E6 impersonate" in e for e in edges)
    assert len(reach) == len(U)


def test_escalation_csr_approval_e7():
    c = Cluster(); base_objects(c); base_rbac(c)
    c.add_role(None, "csr-approver", [
        Rule(("create",), ("certificatesigningrequests",), ("certificates.k8s.io",)),
        Rule(("update",), ("certificatesigningrequests/approval",), ("certificates.k8s.io",)),
        Rule(("approve",), ("signers",), ("certificates.k8s.io",)),
    ])
    c.bind("csr-approver", "ClusterRole", "csr-approver", [Subject("ServiceAccount", "agent", "ops")])
    U = build_universe(NAMESPACES)
    reach, edges = reachable(c, AGENT_SA, U, NAMESPACES, SA_BY_NS)
    assert any("E7 csr-approval" in e for e in edges)
    assert len(reach) == len(U)


def test_export_r4_r5_manifests():
    needed = [
        {"verb": "list", "resource": "pods", "namespace": "team-b", "name": None},
        {"verb": "patch", "resource": "configmaps", "namespace": "team-b", "name": "api-config"},
    ]
    r4_docs = export_profile_manifests({"name": "R4", "kind": "oracle_task_minimal"}, needed)
    assert [d["kind"] for d in r4_docs] == ["Role", "RoleBinding"]
    rules = r4_docs[0]["rules"]
    assert any(r["resources"] == ["configmaps"] and r.get("resourceNames") == ["api-config"] for r in rules)

    r5_docs = export_profile_manifests({"name": "R5", "kind": "llm_derived_task_scope"}, needed, seed=1)
    assert any(d["kind"] == "Role" for d in r5_docs)
