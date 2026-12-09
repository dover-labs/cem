import pytest

from cem.canonical import canonical_bytes, digest, merkle_root


def test_sorted_compact_utf8():
    assert canonical_bytes({"b": 1, "a": ["ç", None, True]}) == '{"a":["ç",null,true],"b":1}'.encode()


def test_floats_rejected_anywhere():
    with pytest.raises(TypeError):
        canonical_bytes({"x": [1, {"y": 0.5}]})


def test_non_string_keys_rejected():
    with pytest.raises(TypeError):
        canonical_bytes({1: "a"})


def test_digest_is_domain_separated():
    assert digest("observation", {"a": "1"}) != digest("profile", {"a": "1"})
    assert digest("observation", {"a": "1"}).startswith("sha256:")


def test_merkle_order_and_odd_promotion():
    a, b, c = "sha256:a", "sha256:b", "sha256:c"
    assert merkle_root([a, b]) != merkle_root([b, a])
    assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])  # odd node promoted, not duplicated
    assert merkle_root([]) != merkle_root([a])
    assert merkle_root([a]) != a


def test_integers_limited_to_safe_range():
    canonical_bytes({"n": 2**53 - 1})
    with pytest.raises(TypeError):
        canonical_bytes({"n": 2**53})


def test_matches_rfc8785_escaping_for_control_chars():
    assert canonical_bytes({"k": "\u001f\t\"\\é"}) == '{"k":"\\u001f\\t\\"\\\\é"}'.encode()
