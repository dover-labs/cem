"""Offline verification of evidence bundles and bundle chains. Needs no vendor service."""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import ENGINE
from .bundle import BUNDLE_SCHEMA, SIGNATURE_DOMAIN
from .canonical import canonical_bytes, digest, merkle_root
from .evaluate import evaluate
from .keys import key_id
from .model import Observation, parse_time
from .profile import profile_digest


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError(f"duplicate JSON key(s): {sorted({k for k in keys if keys.count(k) > 1})}")
    return dict(pairs)


def _no_floats(text: str) -> Any:
    raise ValueError(f"non-integer JSON number {text}")


def loads_strict(text: str) -> Any:
    """Parse JSON the way a verifier must (spec 8.3): no duplicate keys, no fractions or exponents."""
    return json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_float=_no_floats)


def _b64_strict(value: str) -> bytes:
    raw = base64.b64decode(value, validate=True)
    if base64.b64encode(raw).decode("ascii") != value:
        raise binascii.Error("non-canonical base64")
    return raw


@dataclass
class Report:
    checks: list[tuple[str, bool, str]] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, ok, detail))
        return ok

    @property
    def ok(self) -> bool:
        return all(ok for _, ok, _ in self.checks)

    def lines(self) -> list[str]:
        return [f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else "") for name, ok, detail in self.checks]


def verify_bundle(bundle: dict[str, Any], public_key: bytes, profile: dict[str, Any] | None = None,
                  prev: dict[str, Any] | None = None, report: Report | None = None) -> Report:
    r = report or Report()
    body = bundle.get("body", {})
    tag = bundle.get("bundle_id", "?")[:19]
    r.add(f"{tag} schema", body.get("schema") == BUNDLE_SCHEMA, str(body.get("schema")))
    try:
        recomputed = digest("bundle", body)
    except TypeError as exc:
        r.add(f"{tag} canonical body", False, str(exc))
        return r
    r.add(f"{tag} content id", recomputed == bundle.get("bundle_id"), "body digest matches bundle_id" if recomputed == bundle.get("bundle_id") else "body was changed after signing")
    sig = bundle.get("signature", {})
    r.add(f"{tag} key id", sig.get("key_id") == key_id(public_key) == body.get("collector", {}).get("key_id"), "pinned key matches bundle")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            _b64_strict(sig.get("value", "")), SIGNATURE_DOMAIN + bundle.get("bundle_id", "").encode("ascii"))
        r.add(f"{tag} signature", True, "ed25519")
    except (InvalidSignature, ValueError, binascii.Error) as exc:
        r.add(f"{tag} signature", False, type(exc).__name__)

    ev = body.get("evaluation") or {}
    r.add(f"{tag} metadata consistent", ev.get("window") == body.get("window") and ev.get("profile") == body.get("profile")
          and ev.get("engine") == body.get("engine"), "window, profile and engine agree with the embedded evaluation")

    obs_block = body.get("observations", {})
    inline = obs_block.get("inline")
    observations: list[Observation] | None = None
    if inline is not None:
        try:
            observations = [Observation.from_dict(d) for d in inline]
        except (KeyError, TypeError, ValueError) as exc:
            r.add(f"{tag} observations root", False, f"malformed inline observation: {exc}")
            return r
        root = merkle_root([o.digest() for o in observations])
        r.add(f"{tag} observations root", root == obs_block.get("root") and len(observations) == obs_block.get("count"),
              f"{len(observations)} observations")
        keys = [o.sort_key() for o in observations]
        try:
            t0, t1 = parse_time(body["window"]["start"]), parse_time(body["window"]["end"])
            in_window = all(t0 <= parse_time(o.observed_at) < t1 for o in observations)
        except (KeyError, ValueError):
            in_window = False
        scope_ok = profile is None or all(o.node in profile["scope"]["nodes"] for o in observations)
        r.add(f"{tag} observations well-formed", all(a < b for a, b in zip(keys, keys[1:])) and in_window and scope_ok,
              "distinct, in canonical order, inside the window" + (" and scope" if profile is not None else ""))
    else:
        r.add(f"{tag} observations root", True, "observations not inline; integrity of results only")

    if profile is not None:
        same_profile = profile_digest(profile) == body.get("profile", {}).get("digest")
        r.add(f"{tag} profile digest", same_profile, "supplied profile matches the one evaluated")
        if same_profile and observations is None:
            r.add(f"{tag} results reproduce", True, "skipped: observations not inline, results cannot be re-derived")
        if same_profile and observations is not None:
            if body.get("engine") != ENGINE:
                r.add(f"{tag} results reproduce", True, f"skipped: bundle engine {body.get('engine')} differs from {ENGINE}")
            else:
                w = body["window"]
                try:
                    again = evaluate(profile, observations, w["start"], w["end"])
                except (ValueError, TypeError, KeyError) as exc:
                    r.add(f"{tag} results reproduce", False, f"engine refused: {exc}")
                else:
                    r.add(f"{tag} results reproduce", canonical_bytes(again) == canonical_bytes(body.get("evaluation")),
                          "re-evaluated from inline observations")

    if prev is not None:
        r.add(f"{tag} chain link", body.get("prev") == prev.get("bundle_id"), "prev points at the preceding bundle")
        try:
            ok = parse_time(prev["body"]["window"]["end"]) <= parse_time(body["window"]["start"])
        except (KeyError, ValueError):
            ok = False
        r.add(f"{tag} window order", ok, "windows do not overlap or run backwards")
    return r


def verify_chain(bundles: list[dict[str, Any]], public_key: bytes, profile: dict[str, Any] | None = None,
                 checkpoints: list[str] | None = None) -> Report:
    """Verify each bundle, each link, and (optionally) an external checkpoint log.

    Without checkpoints, a root attacker can rewrite or truncate the chain
    undetectably. With them, every checkpointed id must appear, in order.
    """
    r = Report()
    if not bundles:
        r.add("chain", False, "empty")
        return r
    r.add("chain start", bundles[0]["body"].get("prev") is None, "first bundle has no predecessor")
    for i, b in enumerate(bundles):
        verify_bundle(b, public_key, profile, bundles[i - 1] if i else None, r)
    if checkpoints is not None:
        ids = [b["bundle_id"] for b in bundles]
        positions = []
        for cp in checkpoints:
            if cp not in ids:
                r.add("checkpoint present", False, f"{cp[:19]} checkpointed but missing from chain (truncation or rewrite)")
            else:
                positions.append(ids.index(cp))
        if positions:
            r.add("checkpoint order", positions == sorted(positions), "checkpointed bundles appear in the logged order")
        if all(cp in ids for cp in checkpoints):
            r.add("checkpoint present", True, f"{len(checkpoints)} checkpointed ids found")
    return r
