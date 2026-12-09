"""Deterministic rules over in-scope observations.

A rule never decides breach, fault or causation. It reports structured
mismatches (evidence that did not match a customer-configured expectation),
structured conflicts (evidence that contradicts itself or cannot be read) and
whether a conditional rule found any qualifying samples. The engine, not the
rule, decides coverage, inputs and status.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Callable

from .model import Observation, dec_sub, is_decimal


@dataclass
class Ctx:
    nodes: list[str]
    by_metric: dict[str, list[Observation]]

    def metric(self, name: str) -> list[Observation]:
        return self.by_metric.get(name, [])


@dataclass
class Outcome:
    mismatches: list[dict[str, Any]] = field(default_factory=list)
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    no_qualifying_samples: bool = False


def entry(node: str, gpu: str | None, gpu_uuid: str | None, at: str | None, metric: str, value: str,
          n: int | None = None) -> dict[str, Any]:
    """One mismatch. `at` is null for window aggregates; `n` counts aggregated samples."""
    return {"node": node, "gpu": gpu, "gpu_uuid": gpu_uuid, "at": at, "metric": metric, "value": value, "n": n}


def conflict(reason: str, o: Observation | None = None, **kw: Any) -> dict[str, Any]:
    base = entry(o.node, o.gpu, o.gpu_uuid, o.observed_at, o.metric, o.value) if o else entry(**kw)
    base["reason"] = reason
    return base


def coverage_metrics(rule: str, p: dict[str, Any]) -> list[str]:
    """Metrics whose presence in a slot counts as evidence for the rule. ["*"] means any metric."""
    fixed = {"gpu_count_eq": ["gpu.model"], "gpu_model_in": ["gpu.model"], "mig_disabled": ["gpu.mig_mode"],
             "driver_version_in": ["node.driver_version"], "sample_coverage_min": ["*"]}
    if rule in fixed:
        return fixed[rule]
    out = [p["metric"]]
    if rule == "min_percentile" and p.get("when") and p["when"]["metric"] != p["metric"]:
        out.append(p["when"]["metric"])
    return out


def _num(o: Observation, out: Outcome) -> Decimal | None:
    """The value as a number if it is a decimal string in spec-2.3 form; otherwise record a conflict."""
    if not is_decimal(o.value):
        out.conflicts.append(conflict("not_a_number", o))
        return None
    return Decimal(o.value)


def gpu_key(o: Observation) -> tuple[str, str, str]:
    """The one notion of "the same GPU" (spec 6.4): (node, gpu_uuid or "", gpu or "")."""
    return (o.node, o.gpu_uuid or "", o.gpu or "")


def _per_gpu(obs: list[Observation]) -> dict[tuple[str, str, str], list[Observation]]:
    """Group by GPU key, each group in section-3.3 order."""
    g: dict[tuple[str, str, str], list[Observation]] = defaultdict(list)
    for o in obs:
        g[gpu_key(o)].append(o)
    for v in g.values():
        v.sort(key=lambda o: o.sort_key())
    return g


def gpu_count_eq(p: dict[str, Any], ctx: Ctx) -> Outcome:
    want = int(p["count"])
    out = Outcome()
    seen: dict[tuple[str, str], set[tuple[str, str, str]]] = defaultdict(set)
    for o in ctx.metric("gpu.model"):
        seen[(o.node, o.observed_at)].add(gpu_key(o))
    for (node, at), gpus in sorted(seen.items()):
        if len(gpus) != want:
            out.mismatches.append(entry(node, None, None, at, "gpu.count", str(len(gpus))))
    return out


def gpu_model_in(p: dict[str, Any], ctx: Ctx) -> Outcome:
    allowed = set(p["models"])
    out = Outcome()
    for (node, uuid, gpu), obs in sorted(_per_gpu(ctx.metric("gpu.model")).items()):
        models = sorted({o.value for o in obs})
        if len(models) > 1:
            for m in models:
                out.conflicts.append(conflict("multiple_values", node=node, gpu=gpu or None, gpu_uuid=uuid or None,
                                              at=None, metric="gpu.model", value=m, n=sum(o.value == m for o in obs)))
        elif models[0] not in allowed:
            out.mismatches.append(entry(node, gpu or None, uuid or None, None, "gpu.model", models[0], len(obs)))
    return out


def mig_disabled(p: dict[str, Any], ctx: Ctx) -> Outcome:
    out = Outcome()
    for o in ctx.metric("gpu.mig_mode"):
        if o.value != "0":
            out.mismatches.append(entry(o.node, o.gpu, o.gpu_uuid, o.observed_at, o.metric, o.value))
    return out


def driver_version_in(p: dict[str, Any], ctx: Ctx) -> Outcome:
    allowed = set(p["versions"])
    out = Outcome()
    for o in ctx.metric("node.driver_version"):
        if o.value not in allowed:
            out.mismatches.append(entry(o.node, o.gpu, o.gpu_uuid, o.observed_at, o.metric, o.value))
    return out


def _threshold(p: dict[str, Any], ctx: Ctx, ok: Callable[[Decimal, Decimal], bool], key: str) -> Outcome:
    bound = Decimal(str(p[key]))
    out = Outcome()
    for o in ctx.metric(p["metric"]):
        v = _num(o, out)
        if v is not None and not ok(v, bound):
            out.mismatches.append(entry(o.node, o.gpu, o.gpu_uuid, o.observed_at, o.metric, o.value))
    return out


def min_value(p: dict[str, Any], ctx: Ctx) -> Outcome:
    return _threshold(p, ctx, lambda v, b: v >= b, "min")


def max_value(p: dict[str, Any], ctx: Ctx) -> Outcome:
    return _threshold(p, ctx, lambda v, b: v <= b, "max")


def min_percentile(p: dict[str, Any], ctx: Ctx) -> Outcome:
    """Per GPU, the nearest-rank percentile of qualifying samples of `metric` must be >= min."""
    metric, pct, bound = p["metric"], int(p["percentile"]), Decimal(str(p["min"]))
    when = p.get("when")
    out = Outcome()
    cond: dict[tuple[tuple[str, str, str], str], Decimal] = {}   # (gpu key, observed_at) -> max condition value
    if when:
        for o in ctx.metric(when["metric"]):
            c = _num(o, out)
            if c is not None:
                k = (gpu_key(o), o.observed_at)
                cond[k] = max(c, cond.get(k, c))
    same_metric = bool(when) and when["metric"] == metric
    groups = _per_gpu(ctx.metric(metric))
    any_qualifying = False
    for (node, uuid, gpu), obs in sorted(groups.items()):
        vals: list[tuple[Decimal, str]] = []
        for o in obs:
            if when:
                c = cond.get((gpu_key(o), o.observed_at))
                if c is None or c < Decimal(str(when["gte"])):
                    continue
            # When `when` tests the same metric, unreadable values were already reported above.
            v = Decimal(o.value) if same_metric else _num(o, out)
            if v is not None:
                vals.append((v, o.value))
        if not vals:
            continue
        any_qualifying = True
        vals.sort()
        k = max(1, -(-pct * len(vals) // 100))   # ceil(pct * n / 100), at least 1
        got, got_text = vals[k - 1]
        if got < bound:
            out.mismatches.append(entry(node, gpu or None, uuid or None, None, f"{metric}.p{pct}", got_text, len(vals)))
    if groups and not any_qualifying:
        out.no_qualifying_samples = True
    return out


def counter_increase_max(p: dict[str, Any], ctx: Ctx) -> Outcome:
    limit = Decimal(str(p["max"]))
    out = Outcome()
    for (node, uuid, gpu), obs in sorted(_per_gpu(ctx.metric(p["metric"])).items()):
        nums = [_num(o, out) for o in obs]
        if any(v is None for v in nums):
            continue
        by_time: dict[str, set[str]] = defaultdict(set)
        for o in obs:
            by_time[o.observed_at].add(o.value)
        clashes = [o for o in obs if len(by_time[o.observed_at]) > 1]
        if clashes:
            for o in clashes:
                out.conflicts.append(conflict("multiple_values", o))
            continue
        dec = next((o for o, a, b in zip(obs[1:], nums, nums[1:]) if b < a), None)
        if dec is not None:
            out.conflicts.append(conflict("counter_decreased", dec))
            continue
        inc = dec_sub(obs[-1].value, obs[0].value)
        if Decimal(inc) > limit:
            out.mismatches.append(entry(node, gpu or None, uuid or None, None, f"{p['metric']}.increase", inc, len(obs)))
    return out


def no_nonzero(p: dict[str, Any], ctx: Ctx) -> Outcome:
    out = Outcome()
    for o in ctx.metric(p["metric"]):
        v = _num(o, out)
        if v is not None and v != 0:
            out.mismatches.append(entry(o.node, o.gpu, o.gpu_uuid, o.observed_at, o.metric, o.value))
    return out


def sample_coverage_min(p: dict[str, Any], ctx: Ctx) -> Outcome:
    """Coverage-only rule: any observation in a slot counts as evidence for that node."""
    return Outcome()


RULES: dict[str, Callable[[dict[str, Any], Ctx], Outcome]] = {
    "gpu_count_eq": gpu_count_eq,
    "gpu_model_in": gpu_model_in,
    "mig_disabled": mig_disabled,
    "driver_version_in": driver_version_in,
    "min_value": min_value,
    "max_value": max_value,
    "min_percentile": min_percentile,
    "counter_increase_max": counter_increase_max,
    "no_nonzero": no_nonzero,
    "sample_coverage_min": sample_coverage_min,
}

# Identity and configuration rules stay meaningful on hardware outside the
# supported profile; every other rule is calibrated to that profile.
IDENTITY_RULES = frozenset({"gpu_count_eq", "gpu_model_in", "mig_disabled", "driver_version_in", "sample_coverage_min"})

# Required parameters per rule. Every rule also accepts an optional
# "min_coverage" decimal string that overrides sampling.min_coverage.
PARAMS: dict[str, tuple[str, ...]] = {
    "gpu_count_eq": ("count",),
    "gpu_model_in": ("models",),
    "mig_disabled": (),
    "driver_version_in": ("versions",),
    "min_value": ("metric", "min"),
    "max_value": ("metric", "max"),
    "min_percentile": ("metric", "percentile", "min"),
    "counter_increase_max": ("metric", "max"),
    "no_nonzero": ("metric",),
    "sample_coverage_min": (),
}


def is_number(x: Any) -> bool:
    """An integer, or a decimal string already in plain normalized form (spec 2.3)."""
    if isinstance(x, bool):
        return False
    if isinstance(x, int):
        return True
    return is_decimal(x)


def is_ratio(x: Any) -> bool:
    return isinstance(x, str) and is_number(x) and 0 <= Decimal(x) <= 1


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def check_params(rule: str, p: dict[str, Any]) -> list[str]:
    """Return problems with an expectation's params; empty means usable."""
    errs = [f"missing param {k!r}" for k in PARAMS[rule] if k not in p]
    if errs:
        return errs
    for k in ("min", "max"):
        if k in p and not is_number(p[k]):
            errs.append(f"{k} must be an integer or a plain decimal string")
    if "min_coverage" in p and not is_ratio(p["min_coverage"]):
        errs.append("min_coverage must be a plain decimal string between 0 and 1")
    if rule == "gpu_count_eq" and not (_is_int(p["count"]) and p["count"] >= 0):
        errs.append("count must be a non-negative integer")
    if rule == "min_percentile":
        if not (_is_int(p["percentile"]) and 1 <= p["percentile"] <= 100):
            errs.append("percentile must be an integer between 1 and 100")
        w = p.get("when")
        if w is not None and not (isinstance(w, dict) and isinstance(w.get("metric"), str) and is_number(w.get("gte"))):
            errs.append("when must be {metric, gte}")
    if rule in ("gpu_model_in", "driver_version_in"):
        key = "models" if rule == "gpu_model_in" else "versions"
        if not isinstance(p[key], list) or not p[key] or not all(isinstance(x, str) for x in p[key]):
            errs.append(f"{key} must be a non-empty list of strings")
    return errs
