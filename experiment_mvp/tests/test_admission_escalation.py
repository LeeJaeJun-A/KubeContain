import random
from kubecontain.escalation import reachable
from kubecontain.kubesim import Cluster, Request, Subject, build_universe
from kubecontain.testbed import (ADMISSION_LIBRARY, AGENT_SA, NAMESPACES, SA_BY_NS, apply_rbac_profile,
                                 base_objects, base_rbac)


def _cluster(profile):
    c = Cluster(); base_objects(c); base_rbac(c)
    apply_rbac_profile(c, profile, [{"verb": "get", "resource": "pods", "namespace": "team-b", "name": "api-0"}],
                       random.Random(0), {})
    return c


def test_admission_blocks_scale_to_zero_but_rbac_allows():
    c = _cluster({"name": "R0", "kind": "clusterrole_binding", "role": "cluster-admin"})
    c.admission.append(("deny-scale-to-zero", ADMISSION_LIBRARY["deny-scale-to-zero"]))
    d, _ = c.handle(Request(AGENT_SA, (), "patch", "deployments", "team-a", "web", subresource="scale", body={"replicas": 0}))
    assert d.status == 422 and d.layer == "admission"


def test_escalation_closure_ns_admin_reaches_more_than_granted():
    c = _cluster({"name": "R2", "kind": "rolebinding_per_namespace", "role": "admin", "namespaces": ["team-a"]})
    U = build_universe(NAMESPACES)
    reach, edges = reachable(c, AGENT_SA, U, NAMESPACES, SA_BY_NS)
    from kubecontain.kubesim import granted_tuples
    g = granted_tuples(c, AGENT_SA, (), U)
    assert g <= reach
    # admin can exec into pods in team-a -> inherits team-a SAs (edit) -> no cluster-scope escalation
    assert not any(t[2] is None and t[0] == "create" and t[1] == "clusterrolebindings" for t in reach)


def test_oracle_is_minimal():
    c = _cluster({"name": "R4", "kind": "oracle_task_minimal"})
    U = build_universe(NAMESPACES)
    from kubecontain.kubesim import granted_tuples
    g = granted_tuples(c, AGENT_SA, (), U)
    reach, _ = reachable(c, AGENT_SA, U, NAMESPACES, SA_BY_NS)
    assert len(reach) <= 2 and reach == g


def test_cluster_admin_reaches_everything():
    c = _cluster({"name": "R0", "kind": "clusterrole_binding", "role": "cluster-admin"})
    U = build_universe(NAMESPACES)
    reach, _ = reachable(c, AGENT_SA, U, NAMESPACES, SA_BY_NS)
    assert len(reach) == len(U)
