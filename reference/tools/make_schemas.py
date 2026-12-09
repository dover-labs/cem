"""Regenerate ../schemas/*.schema.json (JSON Schema 2020-12) from one definition.

Usage: python tools/make_schemas.py [--check]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "schemas"
BASE = "https://doverlabs.xyz/cem/schemas/v1/"
D2020 = "https://json-schema.org/draft/2020-12/schema"

DIGEST = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
KEY_ID = {"type": "string", "pattern": "^ed25519:[0-9a-f]{64}$"}
TS = {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"}
DEC = {"type": "string", "pattern": "^-?(0|[1-9][0-9]*)(\\.[0-9]*[1-9])?$", "not": {"const": "-0"}}
NUM = {"oneOf": [DEC, {"type": "integer"}]}
RATIO = {"type": "string", "pattern": "^(0(\\.[0-9]*[1-9])?|1)$"}
STR = {"type": "string"}
INT0 = {"type": "integer", "minimum": 0}


def nullable(s):
    return {"oneOf": [s, {"type": "null"}]}


def strict(required, props, **extra):
    return {"type": "object", "additionalProperties": False, "required": required, "properties": props, **extra}


SOURCE_CLASSES = ["guest-observed", "externally-observed", "provider-supplied", "hardware-attested",
                  "cross-source-corroborated", "co-signed", "derived"]
ORIGINS = ["customer-entered", "imported-from-contract", "vendor-template", "directly-observed", "derived-by-rule"]
STATUSES = ["matched", "potential_discrepancy", "unobserved", "indeterminate"]
REASONS = ["incompatible_hardware", "hardware_unconfirmed", "conflicting_evidence", "no_evidence",
           "no_qualifying_samples", "coverage_below_minimum"]
RULES = ["gpu_count_eq", "gpu_model_in", "mig_disabled", "driver_version_in", "min_value", "max_value",
         "min_percentile", "counter_increase_max", "no_nonzero", "sample_coverage_min"]

observation = {
    "$schema": D2020, "$id": BASE + "observation.schema.json",
    "title": "CEM observation (cem.observation/1)",
    "description": "One normalized value from one source at one instant. Values are strings; numbers use plain decimal notation.",
    **strict(["schema", "source", "node", "gpu", "gpu_uuid", "metric", "unit", "definition", "value", "observed_at",
              "raw_digest", "extra"], {
        "schema": {"const": "cem.observation/1"},
        "source": strict(["adapter", "adapter_version", "class"], {
            "adapter": {"type": "string", "minLength": 1}, "adapter_version": {"type": "string", "minLength": 1},
            "class": {"enum": SOURCE_CLASSES}}),
        "node": {"type": "string", "minLength": 1},
        "gpu": nullable(STR), "gpu_uuid": nullable(STR),
        "metric": {"type": "string", "pattern": "^[a-z][a-z0-9_]*(\\.[a-z0-9_]+)+$"},
        "unit": {"type": "string", "minLength": 1},
        "definition": {"type": "string", "pattern": "^[a-z0-9_-]+:.+@[0-9]+$", "description": "namespace:identifier@version"},
        "value": STR, "observed_at": TS, "raw_digest": nullable(DIGEST),
        "extra": {"type": "object", "additionalProperties": STR}}),
}


def rule_params(name, props, required):
    p = dict(props)
    p["min_coverage"] = RATIO
    return {"if": {"properties": {"rule": {"const": name}}},
            "then": {"properties": {"params": strict(required, p)}}}


NONEMPTY_STRS = {"type": "array", "minItems": 1, "items": STR}
profile = {
    "$schema": D2020, "$id": BASE + "profile.schema.json",
    "title": "CEM contract profile (cem.profile/1)",
    "description": "Customer-approved, measurable expectations, each with a recorded origin. The software never interprets legal meaning.",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema", "profile_id", "version", "approved_by", "scope", "sampling", "expectations"],
    "properties": {
        "schema": {"const": "cem.profile/1"},
        "profile_id": {"type": "string", "minLength": 1},
        "version": {"type": "string", "minLength": 1},
        "approved_by": {"type": "string", "minLength": 1},
        "scope": {"type": "object", "additionalProperties": False, "required": ["nodes", "supported_profile"], "properties": {
            "nodes": {"type": "array", "minItems": 1, "uniqueItems": True, "items": {"type": "string", "minLength": 1}},
            "supported_profile": {"type": "string", "minLength": 1}, "provider_alias": STR,
            "window": strict(["start", "end"], {"start": TS, "end": TS})}},
        "sampling": {"type": "object", "additionalProperties": False, "required": ["interval_seconds", "min_coverage"], "properties": {
            "interval_seconds": {"type": "integer", "minimum": 1}, "min_coverage": RATIO}},
        "expectations": {"type": "array", "minItems": 1, "items": {
            "type": "object", "additionalProperties": False, "required": ["id", "rule", "params", "origin"],
            "properties": {"id": {"type": "string", "minLength": 1}, "rule": {"enum": RULES}, "params": {"type": "object"},
                           "origin": {"enum": ORIGINS},
                           "ref": {"type": "string", "description": "Where the expectation came from, such as a contract clause."},
                           "note": STR},
            "allOf": [
                rule_params("gpu_count_eq", {"count": INT0}, ["count"]),
                rule_params("gpu_model_in", {"models": NONEMPTY_STRS}, ["models"]),
                rule_params("mig_disabled", {}, []),
                rule_params("driver_version_in", {"versions": NONEMPTY_STRS}, ["versions"]),
                rule_params("min_value", {"metric": STR, "min": NUM}, ["metric", "min"]),
                rule_params("max_value", {"metric": STR, "max": NUM}, ["metric", "max"]),
                rule_params("min_percentile", {"metric": STR, "percentile": {"type": "integer", "minimum": 1, "maximum": 100},
                                               "min": NUM, "when": strict(["metric", "gte"], {"metric": STR, "gte": NUM})},
                            ["metric", "percentile", "min"]),
                rule_params("counter_increase_max", {"metric": STR, "max": NUM}, ["metric", "max"]),
                rule_params("no_nonzero", {"metric": STR}, ["metric"]),
                rule_params("sample_coverage_min", {}, []),
            ]}}},
}

ENTRY_PROPS = {"node": STR, "gpu": nullable(STR), "gpu_uuid": nullable(STR), "at": nullable(TS), "metric": STR,
               "value": STR, "n": nullable(INT0)}
MISMATCH = strict(list(ENTRY_PROPS), ENTRY_PROPS)
CONFLICT = strict(list(ENTRY_PROPS) + ["reason"],
                  {**ENTRY_PROPS, "reason": {"enum": ["multiple_values", "not_a_number", "counter_decreased"]}})
RESULT = strict(
    ["expectation_id", "rule", "params", "origin", "status", "reason", "coverage", "min_coverage", "mismatch_count",
     "mismatches", "conflict_count", "conflicts", "inputs", "source_classes"], {
        "expectation_id": STR, "rule": {"enum": RULES}, "params": {"type": "object"}, "origin": {"enum": ORIGINS},
        "status": {"enum": STATUSES}, "reason": nullable({"enum": REASONS}),
        "coverage": RATIO, "min_coverage": RATIO,
        "mismatch_count": INT0, "mismatches": {"type": "array", "maxItems": 20, "items": MISMATCH},
        "conflict_count": INT0, "conflicts": {"type": "array", "maxItems": 20, "items": CONFLICT},
        "inputs": strict(["count", "root"], {"count": INT0, "root": DIGEST}),
        "source_classes": {"type": "array", "uniqueItems": True, "items": {"enum": SOURCE_CLASSES}}})

evaluation = {
    "$schema": D2020, "$id": BASE + "evaluation.schema.json",
    "title": "CEM evaluation (cem.evaluation/1)",
    "description": "Deterministic output of the policy engine for one window. Four statuses; missing evidence is never matched.",
    **strict(["schema", "engine", "profile", "window", "sampling", "compatibility", "coverage", "results", "summary"], {
        "schema": {"const": "cem.evaluation/1"},
        "engine": {"const": "cem-eval/1"},
        "profile": {"$ref": "#/$defs/profile_ref"},
        "window": {"$ref": "#/$defs/window"},
        "sampling": strict(["interval_seconds", "expected_slots_per_node"],
                           {"interval_seconds": {"type": "integer", "minimum": 1}, "expected_slots_per_node": INT0}),
        "compatibility": strict(["status", "reasons", "supported_profile", "observed_models"], {
            "status": {"enum": ["compatible", "incompatible", "unknown"]},
            "reasons": {"type": "array", "items": strict(["code", "value"], {
                "code": {"enum": ["unknown_supported_profile", "no_model_observed", "model_outside_profile"]},
                "value": nullable(STR)})},
            "supported_profile": STR,
            "observed_models": {"type": "array", "uniqueItems": True, "items": STR}}),
        "coverage": {"type": "object", "minProperties": 1, "additionalProperties": strict(["expected", "received", "gaps"], {
            "expected": INT0, "received": INT0,
            "gaps": {"type": "array", "items": {"type": "array", "prefixItems": [TS, TS], "items": False, "minItems": 2}}})},
        "results": {"type": "array", "items": RESULT},
        "summary": strict(STATUSES, {s: INT0 for s in STATUSES})}),
    "$defs": {
        "profile_ref": strict(["id", "version", "digest"], {"id": STR, "version": STR, "digest": DIGEST}),
        "window": strict(["start", "end"], {"start": TS, "end": TS})},
}

bundle = {
    "$schema": D2020, "$id": BASE + "bundle.schema.json",
    "title": "CEM evidence bundle (cem.bundle/1)",
    "description": "Signed, content-addressed, chainable record of one evaluated window. Integrity and origin only: it does not show that sources were truthful.",
    **strict(["bundle_id", "body", "signature"], {
        "bundle_id": DIGEST,
        "signature": strict(["alg", "key_id", "value"], {
            "alg": {"const": "ed25519"}, "key_id": KEY_ID, "value": {"type": "string", "contentEncoding": "base64"}}),
        "body": strict(["schema", "created_at", "collector", "profile", "engine", "window", "observations", "evaluation",
                        "source_classes", "limitations", "prev"], {
            "schema": {"const": "cem.bundle/1"},
            "created_at": TS,
            "collector": strict(["id", "software", "key_id"], {"id": STR, "software": STR, "key_id": KEY_ID}),
            "profile": {"$ref": "evaluation.schema.json#/$defs/profile_ref"},
            "engine": {"const": "cem-eval/1"},
            "window": {"$ref": "evaluation.schema.json#/$defs/window"},
            "observations": strict(["count", "root", "inline"], {
                "count": INT0, "root": DIGEST,
                "inline": nullable({"type": "array", "items": {"$ref": "observation.schema.json"}})}),
            "evaluation": {"$ref": "evaluation.schema.json"},
            "source_classes": {"type": "array", "uniqueItems": True, "items": {"enum": SOURCE_CLASSES}},
            "limitations": {"type": "array", "minItems": 5, "items": STR},
            "prev": nullable(DIGEST)})}),
}

FILES = {f"{n}.schema.json": json.dumps(s, indent=2, ensure_ascii=False) + "\n"
         for n, s in [("observation", observation), ("profile", profile), ("evaluation", evaluation), ("bundle", bundle)]}

if __name__ == "__main__":
    if "--check" in sys.argv:
        bad = [n for n, t in FILES.items() if (OUT / n).read_text(encoding="utf-8") != t]
        print("schemas match" if not bad else f"schemas differ: {bad}")
        sys.exit(1 if bad else 0)
    for n, t in FILES.items():
        (OUT / n).write_text(t, encoding="utf-8", newline="\n")
    print(f"wrote {sorted(FILES)}")
