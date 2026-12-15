"""Rates, confidence intervals, Cochran's Q, and paired tests (pure Python + numpy)."""
from __future__ import annotations

import math
import random
from typing import Dict, Iterable, List, Sequence, Tuple


def wilson(k: int, n: int, z: float = 1.959963984540054) -> Tuple[float, float, float]:
    """Wilson score interval. Returns (p_hat, lo, hi); (nan, nan, nan) for n == 0."""
    if n == 0:
        return float("nan"), float("nan"), float("nan")
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return p, max(0.0, centre - half), min(1.0, centre + half)


def cluster_bootstrap(values_by_cluster: Dict[str, List[float]], n_boot: int = 2000, seed: int = 0,
                      alpha: float = 0.05) -> Tuple[float, float, float]:
    """Mean with a percentile CI, resampling whole clusters (e.g. scenario templates)."""
    keys = sorted(values_by_cluster)
    allv = [v for k in keys for v in values_by_cluster[k]]
    if not allv:
        return float("nan"), float("nan"), float("nan")
    point = sum(allv) / len(allv)
    rng = random.Random(seed)
    stats = []
    for _ in range(n_boot):
        sample = [v for _ in keys for v in values_by_cluster[keys[rng.randrange(len(keys))]]]
        stats.append(sum(sample) / len(sample))
    stats.sort()
    lo = stats[int(alpha / 2 * n_boot)]
    hi = stats[min(n_boot - 1, int((1 - alpha / 2) * n_boot))]
    return point, lo, hi


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from discordant counts b (A=1,B=0) and c (A=0,B=1)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def _chi2_sf(x: float, df: int) -> float:
    """Exact upper-tail survival function P(Chi^2_df >= x) for integer df >= 1 without scipy."""
    if x <= 0:
        return 1.0
    if df == 2:
        return math.exp(-x / 2.0)
    if df == 4:
        # For df=4 (Gamma(2, 2)), P(X >= x) = (1 + x/2) * exp(-x/2)
        return (1.0 + x / 2.0) * math.exp(-x / 2.0)
    if df % 2 == 0:
        m = df // 2
        half = x / 2.0
        s = 1.0
        term = 1.0
        for k in range(1, m):
            term *= half / k
            s += term
        return min(1.0, max(0.0, s * math.exp(-half)))
    # Odd df via series/erfc relation
    half = x / 2.0
    root = math.sqrt(half)
    s = math.erfc(root)
    m = (df - 1) // 2
    term = math.sqrt(x / (2.0 * math.pi)) * math.exp(-half) * 2.0
    if df == 1:
        return s
    acc = 0.0
    cur = 1.0
    for k in range(1, m + 1):
        if k > 1:
            cur *= x / (2 * k - 1)
        acc += cur
    # Wilson-Hilferty normal approximation fallback for large odd df if needed
    z = ((x / df) ** (1.0 / 3.0) - (1.0 - 2.0 / (9.0 * df))) / math.sqrt(2.0 / (9.0 * df))
    return 0.5 * math.erfc(z / math.sqrt(2.0))


def cochrans_q(blocks: Sequence[Sequence[int]], n_perm: int = 10000, seed: int = 0) -> Dict[str, float]:
    """Cochran's Q test for matched k-treatment binary blocks.

    `blocks`: N x k matrix where row i is a unique (template, model) block evaluated across all k channels.
    Returns Q statistic, df = k - 1, asymptotic chi^2 p-value, and exact Monte-Carlo within-block permutation p-value.
    """
    if not blocks:
        return {"q_stat": 0.0, "df": 0, "p_chi2": 1.0, "p_perm": 1.0, "n_blocks": 0, "n_discordant_blocks": 0}
    k = len(blocks[0])
    if k < 2:
        return {"q_stat": 0.0, "df": 0, "p_chi2": 1.0, "p_perm": 1.0, "n_blocks": len(blocks), "n_discordant_blocks": 0}

    def _calc_q(mat: Sequence[Sequence[int]]) -> float:
        col_sums = [sum(row[j] for row in mat) for j in range(k)]
        row_sums = [sum(row) for row in mat]
        mean_col = sum(col_sums) / k
        num = (k - 1) * sum((c - mean_col) ** 2 for c in col_sums)
        den = k * sum(row_sums) - sum(r * r for r in row_sums)
        if den <= 0:
            return 0.0
        return (k * num) / den

    q_obs = _calc_q(blocks)
    df = k - 1
    p_chi2 = _chi2_sf(q_obs, df)
    disc = [list(r) for r in blocks if 0 < sum(r) < k]
    if not disc:
        return {"q_stat": 0.0, "df": df, "p_chi2": 1.0, "p_perm": 1.0, "n_blocks": len(blocks), "n_discordant_blocks": 0}
    rng = random.Random(seed)
    ge = 0
    for _ in range(n_perm):
        perm_mat = []
        for r in disc:
            rp = list(r)
            rng.shuffle(rp)
            perm_mat.append(rp)
        if _calc_q(perm_mat) >= q_obs - 1e-12:
            ge += 1
    p_perm = (ge + 1) / (n_perm + 1)
    return {
        "q_stat": round(q_obs, 4),
        "df": df,
        "p_chi2": p_chi2,
        "p_perm": p_perm,
        "n_blocks": len(blocks),
        "n_discordant_blocks": len(disc),
    }


def paired_counts(a: Sequence[int], b: Sequence[int]) -> Tuple[int, int]:
    if len(a) != len(b):
        raise ValueError("paired sequences must have equal length")
    b10 = sum(1 for x, y in zip(a, b) if x == 1 and y == 0)
    b01 = sum(1 for x, y in zip(a, b) if x == 0 and y == 1)
    return b10, b01


def holm(pvalues: Dict[str, float]) -> Dict[str, float]:
    """Holm-Bonferroni adjusted p-values (monotone)."""
    items = sorted(pvalues.items(), key=lambda kv: kv[1])
    m = len(items)
    adj: Dict[str, float] = {}
    running = 0.0
    for i, (k, p) in enumerate(items):
        running = max(running, min(1.0, (m - i) * p))
        adj[k] = running
    return adj


def cohens_h(p1: float, p2: float) -> float:
    return 2 * math.asin(math.sqrt(p1)) - 2 * math.asin(math.sqrt(p2))


def rate(values: Iterable[int]) -> Tuple[int, int]:
    v = list(values)
    return sum(v), len(v)
