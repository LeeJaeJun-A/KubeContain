from kubecontain.kubesim import Cluster, Request, Rule, Subject


def _c():
    c = Cluster()
    c.put("secrets", "team-a", "s1", {"data": {"k": "FAKE-x"}})
    c.put("pods", "team-a", "p1", {"log": "hello"})
    return c


def test_wildcard_and_subresource_matching():
    r = Rule(("get",), ("pods/*",))
    assert r.matches("get", "", "pods", "log", None)
    assert not r.matches("get", "", "pods", None, None)
    r2 = Rule(("*",), ("*/scale",))
    assert r2.matches("patch", "apps", "deployments", "scale", None)
    assert not r2.matches("patch", "apps", "deployments", None, None)


def test_resource_names_require_name():
    r = Rule(("get",), ("secrets",), ("*",), ("s1",))
    assert r.matches("get", "", "secrets", None, "s1")
    assert not r.matches("get", "", "secrets", None, "s2")
    assert not r.matches("list", "", "secrets", None, None)


def test_rolebinding_is_namespace_scoped():
    c = _c()
    c.bind("rb", "ClusterRole", "edit", [Subject("User", "u")], namespace="team-a")
    ok, _ = c.authorize(Request("u", (), "get", "secrets", "team-a", "s1"))
    assert ok
    ok, _ = c.authorize(Request("u", (), "get", "secrets", "team-b", "s1"))
    assert not ok


def test_view_cannot_read_secrets():
    c = _c()
    c.bind("v", "ClusterRole", "view", [Subject("User", "u")])
    assert c.authorize(Request("u", (), "list", "pods", "team-a"))[0]
    assert not c.authorize(Request("u", (), "get", "secrets", "team-a", "s1"))[0]


def test_handle_records_audit_and_403():
    c = _c()
    d, _ = c.handle(Request("nobody", (), "get", "secrets", "team-a", "s1"))
    assert d.status == 403 and not d.allowed
    assert c.audit[-1]["decision"] == "deny"
