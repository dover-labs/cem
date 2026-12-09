"""The published JSON Schemas accept what the reference emits and reject obvious breakage."""
import json
from pathlib import Path

import pytest

jsonschema = pytest.importorskip("jsonschema")
from referencing import Registry, Resource  # noqa: E402

from cem.bundle import build  # noqa: E402
from cem.evaluate import evaluate, select  # noqa: E402
from cem.profile import profile_digest  # noqa: E402

from conftest import END, START, observe  # noqa: E402

SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"
LOADED = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")}
REGISTRY = Registry().with_resources(
    [(s["$id"], Resource.from_contents(s)) for s in LOADED.values()]
)


def validator(name):
    s = LOADED[name]
    cls = jsonschema.validators.validator_for(s)
    cls.check_schema(s)
    return cls(s, registry=REGISTRY)


def test_profile_example_valid(profile):
    validator("profile.schema.json").validate(profile)


def test_profile_bad_params_rejected(fresh_profile):
    fresh_profile["expectations"][3]["params"] = {"metric": "gpu.fb_total"}
    assert list(validator("profile.schema.json").iter_errors(fresh_profile))


def test_fractional_number_rejected_by_schema(fresh_profile):
    fresh_profile["expectations"][3]["params"]["min"] = 81559.5
    assert list(validator("profile.schema.json").iter_errors(fresh_profile))


def test_integral_float_passes_schema_but_not_canonical_encoding(fresh_profile):
    # JSON Schema treats 81559.0 as an integer; the canonical encoder is the backstop.
    from cem.profile import validate
    fresh_profile["expectations"][3]["params"]["min"] = 81559.0
    assert not list(validator("profile.schema.json").iter_errors(fresh_profile))
    with pytest.raises(TypeError, match="float"):
        validate(fresh_profile)


def test_observations_valid(healthy):
    v = validator("observation.schema.json")
    for o in healthy[:500]:
        v.validate(o.to_dict())


@pytest.mark.parametrize("scenario", ["healthy", "clock_capped", "wrong_model", "model_conflict"])
def test_evaluation_and_bundle_valid(profile, key, scenario):
    obs = observe(scenario, count=10)
    end = "2026-10-16T00:10:00Z"
    ev = evaluate(profile, obs, START, end)
    validator("evaluation.schema.json").validate(ev)
    meta = {"id": profile["profile_id"], "version": profile["version"], "digest": profile_digest(profile)}
    b = build(meta, select(profile, obs, START, end), ev, "c1", key, end)
    validator("bundle.schema.json").validate(b)
