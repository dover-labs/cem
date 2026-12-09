"""Local policy engine: observations x contract profile -> four-state results (spec section 6)."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from decimal import Decimal
from typing import Any

from . import ENGINE
from .canonical import canonical_bytes, merkle_root
from .model import (INDETERMINATE, MATCHED, POTENTIAL_DISCREPANCY, STATUSES, UNOBSERVED,
                    Observation, fmt_time, parse_time, ratio4)
from .profile import profile_digest, validate
from .rules import IDENTITY_RULES, RULES, Ctx, coverage_metrics

EVALUATION_SCHEMA = "cem.evaluation/1"
MAX_LISTED = 20

# Hardware profiles this engine is calibrated for. Anything else fails closed.
SUPPORTED_PROFILES: dict[str, frozenset[str]] = {
    "h100-sxm-8x-dedicated": frozenset({"NVIDIA H100 80GB HBM3"}),
}

# Reason codes (spec 6.5). Each explains why a result is not simply matched.
R_INCOMPATIBLE = "incompatible_hardware"
R_UNCONFIRMED = "hardware_unconfirmed"
R_CONFLICT = "conflicting_evidence"
R_NO_EVIDENCE = "no_evidence"
R_NO_QUALIFYING = "no_qualifying_samples"
R_LOW_COVERAGE = "coverage_below_minimum"


def select(profile: dict[str, Any], observations: list[Observation], start: str, end: str) -> list[Observation]:
    """Observations in scope (node in scope.nodes, start <= observed_at < end), duplicates removed, in 3.3 order."""
    nodes = set(profile["scope"]["nodes"])
    t0, t1 = parse_time(start), parse_time(end)
    unique = {o.digest(): o for o in observations if o.node in nodes and t0 <= parse_time(o.observed_at) < t1}
    return sorted(unique.values(), key=lambda o: o.sort_key())


def _slots(start: str, end: str, interval: int) -> list[str]:
    t0, t1 = parse_time(start), parse_time(end)
    n = int((t1 - t0).total_seconds()) // interval
    return [fmt_time(t0 + timedelta(seconds=i * interval)) for i in range(n)]


def _gaps(expected: list[str], present: set[str], interval: int) -> list[list[str]]:
    gaps: list[list[str]] = []
    for ts in expected:
        if ts in present:
            continue
        end = fmt_time(parse_time(ts) + timedelta(seconds=interval))
        if gaps and gaps[-1][1] == ts:
            gaps[-1][1] = end
        else:
            gaps.append([ts, end])
    return gaps


def _listed(items: list[dict[str, Any]]) -> tuple[int, list[dict[str, Any]]]:
    """(number of distinct entries, the first MAX_LISTED of them in canonical-byte order)."""
    unique = {canonical_bytes(i): i for i in items}
    return len(unique), [unique[k] for k in sorted(unique)][:MAX_LISTED]


def _compatibility(supported_profile: str, observed_models: list[str]) -> dict[str, Any]:
    models = SUPPORTED_PROFILES.get(supported_profile)
    if models is None:
        status, reasons = "incompatible", [{"code": "unknown_supported_profile", "value": supported_profile}]
    elif not observed_models:
        status, reasons = "unknown", [{"code": "no_model_observed", "value": None}]
    else:
        reasons = [{"code": "model_outside_profile", "value": m} for m in observed_models if m not in models]
        status = "incompatible" if reasons else "compatible"
    return {"status": status, "reasons": reasons, "supported_profile": supported_profile, "observed_models": observed_models}


def evaluate(profile: dict[str, Any], observations: list[Observation], start: str, end: str) -> dict[str, Any]:
    validate(profile)
    scope, sampling = profile["scope"], profile["sampling"]
    interval = int(sampling["interval_seconds"])
    nodes = list(scope["nodes"])
    if (parse_time(end) - parse_time(start)).total_seconds() < interval:
        raise ValueError("window must contain at least one sampling interval")

    in_scope = select(profile, observations, start, end)
    expected = _slots(start, end, interval)
    expected_set = set(expected)

    by_metric: dict[str, list[Observation]] = defaultdict(list)
    present: dict[tuple[str, str], set[str]] = defaultdict(set)   # (node, metric) -> aligned slots
    any_present: dict[str, set[str]] = defaultdict(set)            # node -> aligned slots
    for o in in_scope:
        by_metric[o.metric].append(o)
        if o.observed_at in expected_set:
            present[(o.node, o.metric)].add(o.observed_at)
            any_present[o.node].add(o.observed_at)

    observed_models = sorted({o.value for o in by_metric.get("gpu.model", [])})
    compat = _compatibility(scope["supported_profile"], observed_models)

    ctx = Ctx(nodes=nodes, by_metric=by_metric)
    results = []
    for e in profile["expectations"]:
        rule, params = e["rule"], e["params"]
        outcome = RULES[rule](params, ctx)
        metrics = coverage_metrics(rule, params)
        need_text = params.get("min_coverage", sampling["min_coverage"])
        need = Decimal(need_text)

        per_node = []
        for n in nodes:
            if metrics == ["*"]:
                got = len(any_present[n])
            else:   # slots where every coverage metric has evidence
                got = len(set.intersection(*(present[(n, m)] for m in metrics)))
            per_node.append(ratio4(got, len(expected)))
        coverage_text = min(per_node, key=Decimal)
        coverage = Decimal(coverage_text)

        inputs = in_scope if metrics == ["*"] else [o for o in in_scope if o.metric in metrics]
        identity = rule in IDENTITY_RULES
        if compat["status"] == "incompatible" and not identity:
            status, reason = INDETERMINATE, R_INCOMPATIBLE
        elif compat["status"] == "unknown" and not identity and inputs:
            status, reason = INDETERMINATE, R_UNCONFIRMED
        elif outcome.conflicts:
            status, reason = INDETERMINATE, R_CONFLICT
        elif outcome.mismatches:
            status, reason = POTENTIAL_DISCREPANCY, None
        elif coverage == 0:
            status, reason = UNOBSERVED, R_NO_EVIDENCE
        elif outcome.no_qualifying_samples:
            status, reason = UNOBSERVED, R_NO_QUALIFYING
        elif coverage < need:
            status, reason = UNOBSERVED, R_LOW_COVERAGE
        else:
            status, reason = MATCHED, None

        n_viol, mismatches = _listed(outcome.mismatches)
        n_conf, conflicts = _listed(outcome.conflicts)
        results.append({
            "expectation_id": e["id"],
            "rule": rule,
            "params": params,
            "origin": e["origin"],
            "status": status,
            "reason": reason,
            "coverage": coverage_text,
            "min_coverage": need_text,
            "mismatch_count": n_viol,
            "mismatches": mismatches,
            "conflict_count": n_conf,
            "conflicts": conflicts,
            "inputs": {"count": len(inputs), "root": merkle_root([o.digest() for o in inputs])},
            "source_classes": sorted({o.source_class for o in inputs}),
        })

    coverage_report = {n: {"expected": len(expected), "received": len(any_present[n]),
                           "gaps": _gaps(expected, any_present[n], interval)} for n in nodes}
    return {
        "schema": EVALUATION_SCHEMA,
        "engine": ENGINE,
        "profile": {"id": profile["profile_id"], "version": profile["version"], "digest": profile_digest(profile)},
        "window": {"start": start, "end": end},
        "sampling": {"interval_seconds": interval, "expected_slots_per_node": len(expected)},
        "compatibility": compat,
        "coverage": coverage_report,
        "results": results,
        "summary": {s: sum(1 for r in results if r["status"] == s) for s in STATUSES},
    }
