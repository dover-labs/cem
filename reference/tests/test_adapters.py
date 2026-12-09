from cem.adapters import dcgm, prometheus, synthetic


def test_prometheus_labels_with_escapes():
    text = '# HELP x y\nm{a="1",b="q\\"uote\\\\back\\nnl"} 3.5 1700000000000\nplain 7\n'
    s = prometheus.parse(text)
    assert [x.name for x in s] == ["m", "plain"]
    assert s[0].labels == {"a": "1", "b": 'q"uote\\back\nnl'}
    assert s[0].value == "3.5" and s[0].timestamp_ms == "1700000000000"
    assert s[1].labels == {} and s[1].value == "7"


def test_dcgm_mapping_one_scrape():
    text = synthetic.scrape_text("node-a", 0, {"healthy"})
    obs, rep = dcgm.observations_from_scrape(text, "2026-10-16T00:00:00Z")
    assert rep["skipped"] == [] and rep["unmapped_metrics"] == []
    by = {}
    for o in obs:
        by.setdefault(o.metric, []).append(o)
    assert len(by["gpu.model"]) == 8 and {o.value for o in by["gpu.model"]} == {synthetic.MODEL}
    assert {o.value for o in by["gpu.mig_mode"]} == {"0"}
    assert {o.value for o in by["gpu.fb_total"]} == {"81559"}
    assert {o.source_class for o in by["gpu.fb_total"]} == {"derived"}
    assert [o.value for o in by["node.driver_version"]] == [synthetic.DRIVER]
    assert all(o.raw_digest for o in by["gpu.sm_clock"])
    assert {o.definition for o in by["gpu.sm_clock"]} == {"dcgm:DCGM_FI_DEV_SM_CLOCK@1"}


def test_power_values_kept_as_exact_decimals():
    obs, _ = dcgm.observations_from_scrape(synthetic.scrape_text("n", 0, {"healthy"}), "2026-10-16T00:00:00Z")
    assert sorted(o.value for o in obs if o.metric == "gpu.power")[0] == "690.025"


def test_unmapped_and_missing_host_reported():
    text = 'DCGM_FI_DEV_NEW_THING{gpu="0",Hostname="n"} 1\nDCGM_FI_DEV_SM_CLOCK{gpu="0"} 1980\nDCGM_FI_DEV_GPU_TEMP{gpu="0",Hostname="n"} NaN\n'
    obs, rep = dcgm.observations_from_scrape(text, "2026-10-16T00:00:00Z")
    assert rep["unmapped_metrics"] == ["DCGM_FI_DEV_NEW_THING"]
    assert any("no Hostname" in s for s in rep["skipped"])
    assert any("non-finite" in s for s in rep["skipped"])
    obs2, rep2 = dcgm.observations_from_scrape(text, "2026-10-16T00:00:00Z", node_hint="n")
    assert any(o.metric == "gpu.sm_clock" and o.node == "n" for o in obs2)


def test_observation_roundtrip_and_digest_stable():
    from cem.model import Observation
    obs, _ = dcgm.observations_from_scrape(synthetic.scrape_text("n", 0, {"healthy"}), "2026-10-16T00:00:00Z")
    for o in obs[:20]:
        again = Observation.from_dict(o.to_dict())
        assert again == o and again.digest() == o.digest()


def test_parser_strictness():
    errs = []
    text = 'ok{a="1"} 1\r\nbad{a="x\\q"} 1\nbad2{a=1} 2\nbad3 1 2 3\n  # comment after spaces\n\tok2 5\n'
    s = prometheus.parse(text, errs)
    assert [x.name for x in s] == ["ok", "ok2"]
    assert len(errs) == 3
    import pytest
    with pytest.raises(prometheus.ParseError):
        prometheus.parse('dup{a="1",a="2"} 1')


def test_value_syntax():
    assert dcgm.number("1.98e3") == "1980"
    assert dcgm.number("0700") == "700"
    assert dcgm.number("690.500") == "690.5"
    assert dcgm.number("-0.0") == "0"
    for bad in ("NaN", "+Inf", "1e400", "0x1p3", "Infinity", " 5", "1_000"):
        assert dcgm.number(bad) is None, bad


def test_duplicate_fb_lines_suppress_total():
    text = ('DCGM_FI_DEV_FB_FREE{gpu="0",Hostname="n",GPU_I_ID="1"} 10\n'
            'DCGM_FI_DEV_FB_FREE{gpu="0",Hostname="n",GPU_I_ID="2"} 10\n'
            'DCGM_FI_DEV_FB_USED{gpu="0",Hostname="n",GPU_I_ID="1"} 5\n')
    obs, _ = dcgm.observations_from_scrape(text, "2026-10-16T00:00:00Z")
    assert not [o for o in obs if o.metric == "gpu.fb_total"]
