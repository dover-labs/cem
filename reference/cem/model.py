"""Core records: observations, result statuses, source classes, time helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from typing import Any

from .canonical import digest

OBSERVATION_SCHEMA = "cem.observation/1"
FIELDS = {"schema", "source", "node", "gpu", "gpu_uuid", "metric", "unit", "definition", "value", "observed_at",
          "raw_digest", "extra"}
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

# Four non-legal result statuses. Missing evidence is never a pass.
MATCHED = "matched"
POTENTIAL_DISCREPANCY = "potential_discrepancy"
UNOBSERVED = "unobserved"
INDETERMINATE = "indeterminate"
STATUSES = (MATCHED, POTENTIAL_DISCREPANCY, UNOBSERVED, INDETERMINATE)

# Where an input came from. A guest observation never becomes hardware-attested.
SOURCE_CLASSES = (
    "guest-observed",
    "externally-observed",
    "provider-supplied",
    "hardware-attested",
    "cross-source-corroborated",
    "co-signed",
    "derived",
)

# Where an expectation came from. The software never decides which clause controls.
ORIGINS = (
    "customer-entered",
    "imported-from-contract",
    "vendor-template",
    "directly-observed",
    "derived-by-rule",
)


def parse_time(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"timestamp without timezone: {s}")
    return dt.astimezone(timezone.utc)


def fmt_time(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


DECIMAL = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?")
MAX_EXPONENT_DIGITS = 10_000   # internal guard against pathological exponents


def is_decimal(s: Any) -> bool:
    """True exactly for a decimal string in spec-2.3 form (plain, normalized, not "-0")."""
    return isinstance(s, str) and DECIMAL.fullmatch(s) is not None and s != "-0"


def norm_decimal(value: str) -> str | None:
    """Exact plain-decimal form of a numeric string, with no rounding; None if not a finite number."""
    if not isinstance(value, str):
        return None
    try:
        d = Decimal(value)
    except (InvalidOperation, ValueError):
        return None
    if not d.is_finite():
        return None
    sign, digits, exp = d.as_tuple()
    if abs(exp) > MAX_EXPONENT_DIGITS:
        return None
    s = "".join(map(str, digits))
    if exp >= 0:
        whole, frac = s + "0" * exp, ""
    else:
        k = -exp
        s = s.rjust(k + 1, "0")
        whole, frac = s[:-k], s[-k:]
    whole = whole.lstrip("0") or "0"
    frac = frac.rstrip("0")
    out = whole + ("." + frac if frac else "")
    return "-" + out if sign and out != "0" else out


def _frac(s: str) -> Fraction:
    return Fraction(Decimal(s))


def _frac_to_decimal(f: Fraction) -> str:
    """Exact decimal string of a fraction whose denominator divides a power of ten."""
    n, d = f.numerator, f.denominator
    twos = fives = 0
    while d % 2 == 0:
        d //= 2
        twos += 1
    while d % 5 == 0:
        d //= 5
        fives += 1
    if d != 1:
        raise ValueError("not a terminating decimal")
    k = max(twos, fives)
    scaled = n * 10**k // f.denominator
    sign = "-" if scaled < 0 else ""
    digits = str(abs(scaled)).rjust(k + 1, "0")
    text = sign + (digits[:-k] + "." + digits[-k:] if k else digits)
    return norm_decimal(text)


def dec_add(*values: str) -> str:
    """Exact sum of decimal strings."""
    return _frac_to_decimal(sum((_frac(v) for v in values), Fraction(0)))


def dec_sub(a: str, b: str) -> str:
    """Exact a - b of decimal strings."""
    return _frac_to_decimal(_frac(a) - _frac(b))


def ratio4(num: int, den: int) -> str:
    """num/den rounded half-even to 4 decimal places, as a decimal string; "0" when den is 0."""
    if den == 0:
        return "0"
    q, r = divmod(num * 10000, den)
    if 2 * r > den or (2 * r == den and q % 2 == 1):
        q += 1
    return norm_decimal(f"{q // 10000}.{q % 10000:04d}")


@dataclass(frozen=True)
class Observation:
    node: str
    metric: str
    unit: str
    value: str
    observed_at: str
    definition: str
    source_adapter: str
    source_adapter_version: str
    source_class: str = "guest-observed"
    gpu: str | None = None
    gpu_uuid: str | None = None
    raw_digest: str | None = None
    extra: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.source_class not in SOURCE_CLASSES:
            raise ValueError(f"unknown source class {self.source_class!r}")
        if not isinstance(self.value, str):
            raise ValueError("observation value must be a string (decimal string for numbers)")
        parse_time(self.observed_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": OBSERVATION_SCHEMA,
            "source": {
                "adapter": self.source_adapter,
                "adapter_version": self.source_adapter_version,
                "class": self.source_class,
            },
            "node": self.node,
            "gpu": self.gpu,
            "gpu_uuid": self.gpu_uuid,
            "metric": self.metric,
            "unit": self.unit,
            "definition": self.definition,
            "value": self.value,
            "observed_at": self.observed_at,
            "raw_digest": self.raw_digest,
            "extra": dict(sorted(self.extra.items())),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Observation":
        if not isinstance(d, dict) or d.get("schema") != OBSERVATION_SCHEMA:
            raise ValueError(f"not an observation: {d.get('schema') if isinstance(d, dict) else d!r}")
        if set(d) != FIELDS or not isinstance(d["source"], dict) or set(d["source"]) != {"adapter", "adapter_version", "class"}:
            raise ValueError("observation must have exactly the cem.observation/1 members")
        if not isinstance(d["extra"], dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in d["extra"].items()):
            raise ValueError("extra must be an object of strings")
        for k in ("node", "metric", "unit", "definition", "value", "observed_at"):
            if not isinstance(d[k], str):
                raise ValueError(f"{k} must be a string")
        for k in ("gpu", "gpu_uuid", "raw_digest"):
            if d[k] is not None and not isinstance(d[k], str):
                raise ValueError(f"{k} must be a string or null")
        if not TIMESTAMP.fullmatch(d["observed_at"]):
            raise ValueError("observed_at must be YYYY-MM-DDTHH:MM:SSZ")
        src = d["source"]
        return cls(
            node=d["node"],
            metric=d["metric"],
            unit=d["unit"],
            value=d["value"],
            observed_at=d["observed_at"],
            definition=d["definition"],
            source_adapter=src["adapter"],
            source_adapter_version=src["adapter_version"],
            source_class=src["class"],
            gpu=d.get("gpu"),
            gpu_uuid=d.get("gpu_uuid"),
            raw_digest=d.get("raw_digest"),
            extra=dict(d.get("extra") or {}),
        )

    def digest(self) -> str:
        cached = self.__dict__.get("_digest")
        if cached is None:
            cached = digest("observation", self.to_dict())
            object.__setattr__(self, "_digest", cached)  # memo only; not a dataclass field
        return cached

    def sort_key(self) -> tuple:
        """Total order used for every Merkle root: time, node, gpu, metric, value, digest."""
        return (self.observed_at, self.node, self.gpu or "", self.metric, self.value, self.digest())
