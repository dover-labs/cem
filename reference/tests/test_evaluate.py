import pytest

from cem.evaluate import evaluate
from cem.profile import ProfileError, validate

from conftest import END, START, observe


def statuses(ev):
    return {r["expectation_id"]: r["status"] for r in ev["results"]}


def test_healthy_all_matched(profile, healthy):
    ev = evaluate(profile, healthy, START, END)
    assert ev["compatibility"]["status"] == "compatible"
    assert set(statuses(ev).values()) == {"matched"}
    assert ev["coverage"]["node-a"] == {"expected": 60, "received": 60, "gaps": []}
    assert all(r["coverage"] == "1" and r["reason"] is None for r in ev["results"])


@pytest.mark.parametrize("scenario,expect", [
    ("gpu_missing", {"gpu-count": "potential_discrepancy"}),
    ("mig_enabled", {"no-mig": "potential_discrepancy"}),
    ("clock_capped", {"sm-clock-busy": "potential_discrepancy"}),
    ("xid_event", {"no-xid": "potential_discrepancy"}),
    ("ecc_dbe", {"no-dbe": "potential_discrepancy"}),
    ("power_capped", {"power-limit": "potential_discrepancy"}),
    ("no_power_limit", {"power-limit": "unobserved"}),
    ("idle", {"sm-clock-busy": "unobserved"}),
])
def test_each_fault_moves_only_its_rule(profile, scenario, expect):
    got = statuses(evaluate(profile, observe(scenario), START, END))
    for eid, status in got.items():
        assert status == expect.get(eid, "matched"), (scenario, eid, status)


def test_clock_capped_names_the_gpus(profile):
    ev = evaluate(profile, observe("clock_capped"), START, END)
    r = next(r for r in ev["results"] if r["expectation_id"] == "sm-clock-busy")
    assert r["mismatch_count"] == 2
    assert [(v["gpu"], v["metric"], v["value"], v["n"], v["at"]) for v in r["mismatches"]] == [
        ("2", "gpu.sm_clock.p50", "1410", 60, None), ("5", "gpu.sm_clock.p50", "1410", 60, None)]


def test_wrong_model_fails_closed(profile):
    ev = evaluate(profile, observe("wrong_model"), START, END)
    s = statuses(ev)
    assert ev["compatibility"]["status"] == "incompatible"
    assert s["gpu-model"] == "potential_discrepancy"          # identity rule still evaluated
    assert s["gpu-count"] == "matched" and s["no-mig"] == "matched" and s["heartbeat"] == "matched"
    for eid in ("fb-total", "power-limit", "sm-clock-busy", "no-xid", "no-dbe", "no-row-remap-failure"):
        assert s[eid] == "indeterminate", eid                   # calibrated rules not applied


def test_model_conflict_is_indeterminate(profile):
    ev = evaluate(profile, observe("model_conflict"), START, END)
    r = next(r for r in ev["results"] if r["expectation_id"] == "gpu-model")
    assert r["status"] == "indeterminate" and r["reason"] == "conflicting_evidence"
    assert {(c["reason"], c["value"], c["n"]) for c in r["conflicts"]} == {
        ("multiple_values", "NVIDIA H100 80GB HBM3", 30), ("multiple_values", "NVIDIA H100 PCIe", 30)}


def test_counter_reset_is_a_conflict_not_a_pass(profile, healthy):
    from dataclasses import replace
    obs = [replace(o, value="5") if o.metric == "gpu.ecc_dbe_volatile" and o.gpu == "1" and o.observed_at < "2026-10-16T00:30:00Z" else o
           for o in healthy]
    ev = evaluate(profile, obs, START, END)
    r = next(r for r in ev["results"] if r["expectation_id"] == "no-dbe")
    assert r["status"] == "indeterminate"
    assert r["conflicts"][0]["reason"] == "counter_decreased" and r["conflicts"][0]["at"] == "2026-10-16T00:30:00Z"


def test_missing_slots_lower_coverage_to_unobserved(profile):
    ev = evaluate(profile, observe(drop={10, 11, 12}), START, END)
    assert set(statuses(ev).values()) == {"unobserved"}
    assert {r["coverage"] for r in ev["results"]} == {"0.95"}
    assert {r["reason"] for r in ev["results"]} == {"coverage_below_minimum"}
    assert ev["coverage"]["node-a"]["gaps"] == [["2026-10-16T00:10:00Z", "2026-10-16T00:13:00Z"]]
    assert ev["coverage"]["node-a"]["received"] == 57


def test_mismatch_outranks_low_coverage(profile):
    s = statuses(evaluate(profile, observe("xid_event", drop={30}), START, END))
    assert s["no-xid"] == "potential_discrepancy"
    assert s["gpu-count"] == "unobserved"


def test_per_expectation_coverage_override(fresh_profile):
    for e in fresh_profile["expectations"]:
        e["params"]["min_coverage"] = "0.9"
    s = statuses(evaluate(fresh_profile, observe(drop={10, 11, 12}), START, END))
    assert set(s.values()) == {"matched"}


def test_no_evidence_at_all_is_unobserved_never_matched(profile):
    ev = evaluate(profile, [], START, END)
    assert set(statuses(ev).values()) == {"unobserved"}
    assert ev["compatibility"]["status"] == "unknown"
    assert {r["reason"] for r in ev["results"]} == {"no_evidence"}


def test_metrics_without_model_labels_fail_closed(profile, healthy):
    # If the exporter stops sending modelName, hardware is unconfirmed: calibrated rules cannot match.
    obs = [o for o in healthy if o.metric != "gpu.model"]
    ev = evaluate(profile, obs, START, END)
    s = statuses(ev)
    assert ev["compatibility"]["status"] == "unknown"
    assert s["sm-clock-busy"] == "indeterminate" and s["fb-total"] == "indeterminate"
    assert s["gpu-count"] == "unobserved" and s["gpu-model"] == "unobserved"
    assert s["no-mig"] == "matched" and s["heartbeat"] == "matched"


def test_inputs_are_all_coverage_metric_observations(profile, healthy):
    ev = evaluate(profile, healthy, START, END)
    by = {r["expectation_id"]: r for r in ev["results"]}
    assert by["heartbeat"]["inputs"]["count"] == len(healthy)
    assert by["sm-clock-busy"]["inputs"]["count"] == 2 * 8 * 60       # sm_clock + util
    assert by["fb-total"]["source_classes"] == ["derived"]
    assert by["heartbeat"]["source_classes"] == ["derived", "guest-observed"]


def test_mismatch_lists_are_capped_but_counted(profile):
    ev = evaluate(profile, observe("xid_event"), START, END)
    r = next(r for r in ev["results"] if r["expectation_id"] == "no-xid")
    assert r["mismatch_count"] == 57 and len(r["mismatches"]) == 20
    assert r["mismatches"][0]["at"] == "2026-10-16T00:03:00Z"


def test_out_of_scope_nodes_and_times_ignored(profile, healthy):
    other = observe("gpu_missing", node="node-b")
    later = observe("xid_event", start=END)
    s = statuses(evaluate(profile, healthy + other + later, START, END))
    assert set(s.values()) == {"matched"}


def test_unknown_supported_profile_fails_closed(fresh_profile, healthy):
    fresh_profile["scope"]["supported_profile"] = "b200-8x"
    ev = evaluate(fresh_profile, healthy, START, END)
    assert ev["compatibility"]["status"] == "incompatible"
    assert statuses(ev)["sm-clock-busy"] == "indeterminate"


def test_deterministic(profile, healthy):
    from cem.canonical import canonical_bytes
    a = evaluate(profile, healthy, START, END)
    b = evaluate(profile, list(reversed(healthy)), START, END)
    assert canonical_bytes(a) == canonical_bytes(b)


@pytest.mark.parametrize("mutate,msg", [
    (lambda p: p["expectations"][0].update(origin="vibes"), "origin"),
    (lambda p: p["expectations"][3]["params"].pop("min"), "missing param"),
    (lambda p: p["expectations"].append(dict(p["expectations"][0])), "duplicate"),
    (lambda p: p["scope"].pop("supported_profile"), "supported_profile"),
    (lambda p: p["sampling"].update(min_coverage=0.99), "float"),
    (lambda p: p["expectations"][5]["params"].update(percentile=0), "percentile"),
    (lambda p: p["expectations"][3]["params"].update(min="81559.0"), "plain decimal"),
    (lambda p: p["sampling"].update(min_coverage="1.5"), "min_coverage"),
])
def test_profile_validation(fresh_profile, mutate, msg):
    mutate(fresh_profile)
    with pytest.raises((ProfileError, TypeError), match=msg):
        validate(fresh_profile)


def test_non_numeric_value_is_indeterminate(profile, healthy):
    from dataclasses import replace
    obs = [replace(o, value="n/a") if o.metric == "gpu.power_limit" and o.gpu == "4" and o.observed_at.endswith("00:20:00Z") else o
           for o in healthy]
    ev = evaluate(profile, obs, START, END)
    r = next(r for r in ev["results"] if r["expectation_id"] == "power-limit")
    assert r["status"] == "indeterminate"
    assert r["conflicts"] == [{"node": "node-a", "gpu": "4", "gpu_uuid": "GPU-node-a-04-0000-0000-000000000000",
                               "at": "2026-10-16T00:20:00Z", "metric": "gpu.power_limit", "value": "n/a", "n": None,
                               "reason": "not_a_number"}]


def test_unknown_source_class_rejected(healthy):
    from dataclasses import replace
    with pytest.raises(ValueError, match="source class"):
        replace(healthy[0], source_class="trust-me")


def test_replayed_observations_count_once(profile, healthy):
    from cem.canonical import canonical_bytes
    assert canonical_bytes(evaluate(profile, healthy + healthy[:500], START, END)) == canonical_bytes(evaluate(profile, healthy, START, END))


@pytest.mark.parametrize("mutate,msg", [
    (lambda p: p["sampling"].update(tolerance_seconds=5), "unknown member"),
    (lambda p: p["expectations"][0].update(severity="high"), "unknown member"),
    (lambda p: p.update(expectations=[]), "non-empty"),
    (lambda p: p.update(version=1), "non-empty string"),
])
def test_profile_is_closed(fresh_profile, mutate, msg):
    mutate(fresh_profile)
    with pytest.raises(ProfileError, match=msg):
        validate(fresh_profile)


def test_short_window_refused(profile, healthy):
    with pytest.raises(ValueError, match="at least one"):
        evaluate(profile, healthy, START, "2026-10-16T00:00:30Z")


def test_empty_label_is_absent():
    from cem.adapters import dcgm
    text = 'DCGM_FI_DEV_SM_CLOCK{gpu="0",UUID="",GPU_I_ID="",Hostname="n",modelName="M"} 1980\n'
    obs, _ = dcgm.observations_from_scrape(text, "2026-10-16T00:00:00Z")
    mig = [o for o in obs if o.metric == "gpu.mig_mode"][0]
    assert mig.value == "0" and mig.gpu_uuid is None
