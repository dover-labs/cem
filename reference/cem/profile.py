"""Contract profiles: customer-approved, measurable expectations with recorded origins."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes, digest
from .model import ORIGINS, parse_time
from .rules import RULES, check_params, is_ratio

PROFILE_SCHEMA = "cem.profile/1"


class ProfileError(ValueError):
    pass


TOP = {"schema", "profile_id", "version", "approved_by", "scope", "sampling", "expectations"}
SCOPE = {"nodes", "supported_profile", "provider_alias", "window"}
SAMPLING = {"interval_seconds", "min_coverage"}
EXPECTATION = {"id", "rule", "params", "origin", "ref", "note"}


def _closed(obj: Any, allowed: set[str], where: str) -> None:
    if not isinstance(obj, dict):
        raise ProfileError(f"{where} must be an object")
    extra = set(obj) - allowed
    if extra:
        raise ProfileError(f"{where}: unknown member(s) {sorted(extra)} (cem-eval/1 fails closed on fields it does not implement)")


def _text(obj: dict[str, Any], key: str, where: str) -> None:
    if not isinstance(obj.get(key), str) or not obj[key]:
        raise ProfileError(f"{where}.{key} must be a non-empty string")


def validate(p: dict[str, Any]) -> dict[str, Any]:
    canonical_bytes(p)  # rejects floats and odd types
    _closed(p, TOP, "profile")
    if p.get("schema") != PROFILE_SCHEMA:
        raise ProfileError(f"schema must be {PROFILE_SCHEMA}")
    for key in ("profile_id", "version", "approved_by", "scope", "sampling", "expectations"):
        if key not in p:
            raise ProfileError(f"missing {key}")
    for key in ("profile_id", "version", "approved_by"):
        _text(p, key, "profile")
    _closed(p["scope"], SCOPE, "scope")
    _closed(p["sampling"], SAMPLING, "sampling")
    if not isinstance(p["expectations"], list) or not p["expectations"]:
        raise ProfileError("expectations must be a non-empty list")
    scope = p["scope"]
    if not scope.get("nodes"):
        raise ProfileError("scope.nodes must list at least one node")
    if not isinstance(scope.get("supported_profile"), str):
        raise ProfileError("scope.supported_profile is required (fail closed on unsupported hardware)")
    if not all(isinstance(n, str) and n for n in scope["nodes"]) or len(set(scope["nodes"])) != len(scope["nodes"]):
        raise ProfileError("scope.nodes must be distinct non-empty strings")
    sampling = p["sampling"]
    iv = sampling.get("interval_seconds")
    if not (isinstance(iv, int) and not isinstance(iv, bool) and iv > 0):
        raise ProfileError("sampling.interval_seconds must be a positive integer")
    if not is_ratio(sampling.get("min_coverage")):
        raise ProfileError("sampling.min_coverage is required, as a plain decimal string in [0, 1] such as \"0.99\"")
    seen = set()
    for e in p["expectations"]:
        _closed(e, EXPECTATION, f"expectation {e.get('id') if isinstance(e, dict) else e!r}")
        for key in ("ref", "note"):
            if key in e and not isinstance(e[key], str):
                raise ProfileError(f"{e.get('id')}: {key} must be a string")
        for key in ("id", "rule", "params", "origin"):
            if key not in e:
                raise ProfileError(f"expectation missing {key}: {e}")
        if not isinstance(e["id"], str) or not e["id"]:
            raise ProfileError("expectation id must be a non-empty string")
        if e["id"] in seen:
            raise ProfileError(f"duplicate expectation id {e['id']}")
        seen.add(e["id"])
        if e["origin"] not in ORIGINS:
            raise ProfileError(f"{e['id']}: origin must be one of {ORIGINS}")
        if e["rule"] not in RULES:
            raise ProfileError(f"{e['id']}: unknown rule {e['rule']}")
        if not isinstance(e["params"], dict):
            raise ProfileError(f"{e['id']}: params must be an object")
        problems = check_params(e["rule"], e["params"])
        if problems:
            raise ProfileError(f"{e['id']}: " + "; ".join(problems))
    if "provider_alias" in scope and not isinstance(scope["provider_alias"], str):
        raise ProfileError("scope.provider_alias must be a string")
    if "window" in scope:
        _closed(scope["window"], {"start", "end"}, "scope.window")
        parse_time(scope["window"]["start"])
        parse_time(scope["window"]["end"])
    return p


def load(path: str | Path) -> dict[str, Any]:
    return validate(json.loads(Path(path).read_text(encoding="utf-8")))


def profile_digest(p: dict[str, Any]) -> str:
    return digest("profile", p)
