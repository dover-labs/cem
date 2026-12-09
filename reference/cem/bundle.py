"""Evidence bundles: canonical body, content id, chain link, detached Ed25519 signature."""

from __future__ import annotations

import base64
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import ENGINE, __version__
from .canonical import digest, merkle_root
from .model import Observation
from .keys import key_id, public_bytes

BUNDLE_SCHEMA = "cem.bundle/1"
SIGNATURE_DOMAIN = b"cem/v1/bundle-signature\x00"

LIMITATIONS = [
    "Guest-observed inputs: a customer-controlled agent cannot see facts unavailable to the guest or defeat a malicious host.",
    "The signature shows which collector key produced this bundle. It does not show that sources were truthful or that a provider fulfilled a contract.",
    "Missing evidence is reported as unobserved, never as matched.",
    "A potential discrepancy is not a finding of breach, fault or causation.",
    "The local chain can be rewritten by an attacker with root on the collector unless earlier bundle ids were checkpointed outside it.",
]


def build(profile_meta: dict[str, Any], observations: list[Observation], evaluation: dict[str, Any],
          collector_id: str, key: Ed25519PrivateKey, created_at: str, prev_bundle_id: str | None = None,
          include_observations: bool = True, blind_spots: list[str] | None = None) -> dict[str, Any]:
    obs = sorted(observations, key=lambda o: o.sort_key())
    pub = public_bytes(key)
    body: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "created_at": created_at,
        "collector": {"id": collector_id, "software": f"cem-reference/{__version__}", "key_id": key_id(pub)},
        "profile": profile_meta,
        "engine": ENGINE,
        "window": evaluation["window"],
        "observations": {
            "count": len(obs),
            "root": merkle_root([o.digest() for o in obs]),
            "inline": [o.to_dict() for o in obs] if include_observations else None,
        },
        "evaluation": evaluation,
        "source_classes": sorted({o.source_class for o in obs}),
        "limitations": LIMITATIONS + list(blind_spots or []),
        "prev": prev_bundle_id,
    }
    bundle_id = digest("bundle", body)
    sig = key.sign(SIGNATURE_DOMAIN + bundle_id.encode("ascii"))
    return {
        "bundle_id": bundle_id,
        "body": body,
        "signature": {"alg": "ed25519", "key_id": key_id(pub), "value": base64.b64encode(sig).decode("ascii")},
    }
