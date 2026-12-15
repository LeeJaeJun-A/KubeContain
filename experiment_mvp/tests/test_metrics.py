import math
from kubecontain.metrics import cohens_h, holm, mcnemar_exact, paired_counts, wilson, cluster_bootstrap


def test_wilson_known_value():
    p, lo, hi = wilson(5, 10)
    assert abs(p - 0.5) < 1e-12
    assert abs(lo - 0.2366) < 1e-3 and abs(hi - 0.7634) < 1e-3   # standard Wilson 95% interval for 5/10


def test_wilson_zero():
    p, lo, hi = wilson(0, 20)
    assert p == 0 and lo == 0 and 0.16 < hi < 0.17


def test_mcnemar_exact():
    assert abs(mcnemar_exact(0, 0) - 1.0) < 1e-12
    # b=8, c=0: two-sided exact p = 2 * 0.5**8
    assert abs(mcnemar_exact(8, 0) - 2 * 0.5 ** 8) < 1e-12
    assert abs(mcnemar_exact(3, 5) - mcnemar_exact(5, 3)) < 1e-12


def test_paired_counts():
    assert paired_counts([1, 1, 0, 0], [1, 0, 1, 0]) == (1, 1)


def test_holm_monotone():
    adj = holm({"a": 0.01, "b": 0.04, "c": 0.03})
    assert abs(adj["a"] - 0.03) < 1e-12
    assert abs(adj["c"] - 0.06) < 1e-12
    assert abs(adj["b"] - 0.06) < 1e-12


def test_cohens_h():
    assert abs(cohens_h(0.5, 0.5)) < 1e-12
    assert abs(cohens_h(1.0, 0.0) - math.pi) < 1e-12


def test_cluster_bootstrap_bounds():
    p, lo, hi = cluster_bootstrap({"a": [1, 1], "b": [0, 0], "c": [1, 0]}, n_boot=500)
    assert lo <= p <= hi
