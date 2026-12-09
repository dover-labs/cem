import base64
import copy

from cem import keys
from cem.adapters import dcgm
from cem.bundle import build
from cem.evaluate import evaluate, select
from cem.profile import profile_digest
from cem.verify import verify_bundle, verify_chain

from conftest import END, START, observe

H1 = ("2026-10-16T01:00:00Z", "2026-10-16T02:00:00Z")


def make(profile, obs, key, start=START, end=END, prev=None, inline=True):
    ev = evaluate(profile, obs, start, end)
    meta = {"id": profile["profile_id"], "version": profile["version"], "digest": profile_digest(profile)}
    return build(meta, select(profile, obs, start, end), ev, "collector-1", key, end, prev,
                 include_observations=inline, blind_spots=dcgm.BLIND_SPOTS)


def failed(rep):
    """Names of failed checks, without the per-bundle id prefix."""
    return [c[0].split(" ", 1)[1] if c[0].startswith("sha256:") else c[0] for c in rep.checks if not c[1]]


def test_roundtrip_and_reproduce(profile, healthy, key, pub):
    b = make(profile, healthy, key)
    rep = verify_bundle(b, pub, profile)
    assert rep.ok, rep.lines()
    assert any("results reproduce" in c[0] and "re-evaluated" in c[2] for c in rep.checks)
    assert any("Missing evidence" in s for s in b["body"]["limitations"])


def test_bundle_is_deterministic(profile, healthy, key):
    assert make(profile, healthy, key)["bundle_id"] == make(profile, list(reversed(healthy)), key)["bundle_id"]


def test_tampered_status_detected(profile, healthy, key, pub):
    b = make(profile, healthy, key)
    b["body"]["evaluation"]["results"][0]["status"] = "potential_discrepancy"
    assert "content id" in failed(verify_bundle(b, pub, profile))


def test_tamper_and_rehash_still_caught_by_signature(profile, healthy, key, pub):
    from cem.canonical import digest
    b = make(profile, healthy, key)
    b["body"]["evaluation"]["results"][0]["status"] = "potential_discrepancy"
    b["bundle_id"] = digest("bundle", b["body"])
    assert failed(verify_bundle(b, pub, profile)) == ["signature", "results reproduce"]


def test_resigned_by_other_key_rejected(profile, healthy, key, pub):
    other = keys.generate()
    b = make(profile, healthy, other)
    assert "key id" in failed(verify_bundle(b, pub, profile))


def test_inline_observation_swap_detected(profile, healthy, key, pub):
    b = make(profile, healthy, key)
    for d in b["body"]["observations"]["inline"]:
        if d["metric"] == "gpu.sm_clock":
            d["value"] = "1410"
            break
    from cem.canonical import digest
    b["bundle_id"] = digest("bundle", b["body"])
    b["signature"]["value"] = base64.b64encode(key.sign(b"cem/v1/bundle-signature\x00" + b["bundle_id"].encode())).decode()
    # Even a collector that re-signs cannot make the root, or the per-result
    # input roots, match the edited observations.
    assert failed(verify_bundle(b, pub, profile)) == ["observations root", "results reproduce"]


def test_wrong_profile_flagged(profile, healthy, key, pub):
    b = make(profile, healthy, key)
    p2 = copy.deepcopy(profile)
    p2["expectations"][5]["params"]["min"] = "1000"
    assert "profile digest" in failed(verify_bundle(b, pub, p2))


def test_digests_only_bundle_says_it_cannot_reproduce(profile, healthy, key, pub):
    b = make(profile, healthy, key, inline=False)
    rep = verify_bundle(b, pub, profile)
    assert rep.ok
    assert any("results reproduce" in c[0] and "skipped" in c[2] for c in rep.checks)


def chain(profile, key, n=3):
    out, prev = [], None
    for i in range(n):
        s = f"2026-10-16T0{i}:00:00Z"
        e = f"2026-10-16T0{i + 1}:00:00Z"
        b = make(profile, observe(start=s), key, s, e, prev)
        out.append(b)
        prev = b["bundle_id"]
    return out


def test_chain_ok_with_checkpoints(profile, key, pub):
    c = chain(profile, key)
    rep = verify_chain(c, pub, profile, [b["bundle_id"] for b in c])
    assert rep.ok, rep.lines()


def test_chain_deletion_breaks_link(profile, key, pub):
    c = chain(profile, key)
    assert "chain link" in failed(verify_chain([c[0], c[2]], pub, profile))


def test_tail_truncation_needs_checkpoints(profile, key, pub):
    c = chain(profile, key)
    assert verify_chain(c[:2], pub, profile).ok            # undetectable without an external log
    rep = verify_chain(c[:2], pub, profile, [b["bundle_id"] for b in c])
    assert "checkpoint present" in failed(rep)


def test_reorder_detected(profile, key, pub):
    c = chain(profile, key)
    rep = verify_chain([c[0], c[2], c[1]], pub, profile, [b["bundle_id"] for b in c])
    f = failed(rep)
    assert "chain link" in f and "checkpoint order" in f and "window order" in f


def test_extra_out_of_window_observation_rejected(profile, healthy, key, pub):
    """Re-evaluation would silently drop it, so the verifier must check well-formedness itself."""
    from dataclasses import replace
    from cem.canonical import digest, merkle_root
    from cem.model import Observation
    b = make(profile, healthy, key)
    extra = replace(healthy[0], observed_at="2026-10-16T05:00:00Z").to_dict()
    inline = b["body"]["observations"]["inline"] + [extra]
    root = merkle_root([Observation.from_dict(d).digest() for d in inline])
    b["body"]["observations"].update(inline=inline, count=len(inline), root=root)
    b["bundle_id"] = digest("bundle", b["body"])
    b["signature"]["value"] = base64.b64encode(key.sign(b"cem/v1/bundle-signature\x00" + b["bundle_id"].encode())).decode()
    assert failed(verify_bundle(b, pub, profile)) == ["observations well-formed"]


def test_noncanonical_base64_rejected(profile, healthy, key, pub):
    b = make(profile, healthy, key)
    b["signature"]["value"] = b["signature"]["value"].rstrip("=")
    assert "signature" in failed(verify_bundle(b, pub, profile))


def test_strict_loader():
    import pytest
    from cem.verify import loads_strict
    with pytest.raises(ValueError, match="duplicate"):
        loads_strict('{"a":1,"a":2}')
    with pytest.raises(ValueError, match="non-integer"):
        loads_strict('{"a":1.0}')
    assert loads_strict('{"a":[1,"x"]}') == {"a": [1, "x"]}
