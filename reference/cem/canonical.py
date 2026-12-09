"""Canonical encoding, domain-separated digests and a Merkle root.

Canonical form: JSON with sorted keys, no insignificant whitespace, UTF-8.
Signed and digested structures may contain only str, int (|n| <= 2^53-1), bool,
None, list and dict with str keys. Floats are rejected: measured values travel
as decimal strings so every implementation reproduces the same bytes. For such
documents the output equals RFC 8785 (JCS) whenever object keys are ASCII.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

DOMAIN = b"cem/v1/"
MAX_SAFE_INT = 2**53 - 1   # I-JSON / RFC 8785 interoperable integer range


def _check(obj: Any, path: str = "$") -> None:
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return
    if isinstance(obj, int):
        if abs(obj) > MAX_SAFE_INT:
            raise TypeError(f"integer out of range at {path}: use a decimal string")
        return
    if isinstance(obj, float):
        raise TypeError(f"float at {path}: use a decimal string")
    if isinstance(obj, list):
        for i, item in enumerate(obj):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"non-string key at {path}")
            _check(v, f"{path}.{k}")
        return
    raise TypeError(f"unsupported type {type(obj).__name__} at {path}")


def canonical_bytes(obj: Any) -> bytes:
    _check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(kind: str, obj: Any) -> str:
    h = hashlib.sha256(DOMAIN + kind.encode("ascii") + b"\x00" + canonical_bytes(obj))
    return "sha256:" + h.hexdigest()


def _h(prefix: bytes, data: bytes) -> bytes:
    return hashlib.sha256(DOMAIN + b"merkle\x00" + prefix + data).digest()


def merkle_root(leaves: list[str]) -> str:
    """Binary Merkle root over digest strings, in the order given.

    Leaf = H(0x00 || leaf), node = H(0x01 || left || right). An odd node is
    promoted unchanged rather than duplicated, so no two different leaf lists
    share a root through padding.
    """
    if not leaves:
        return "sha256:" + _h(b"\x02", b"").hex()
    level = [_h(b"\x00", leaf.encode("ascii")) for leaf in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(_h(b"\x01", level[i] + level[i + 1]))
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return "sha256:" + level[0].hex()
