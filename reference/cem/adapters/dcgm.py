"""DCGM Exporter adapter: Prometheus scrape text -> normalized observations.

Collects only device health and configuration counters exposed by NVIDIA DCGM
Exporter. It never reads processes, prompts, datasets, weights, outputs or
application payloads. Blind spots are declared in BLIND_SPOTS and in every
evidence bundle.
"""

from __future__ import annotations

import re
from collections import defaultdict
from decimal import Decimal

from ..canonical import digest
from ..model import Observation, dec_add, norm_decimal
from . import prometheus

ADAPTER = "dcgm-prometheus"
ADAPTER_VERSION = "0.1.0"

# DCGM field -> (normalized metric, unit)
METRICS: dict[str, tuple[str, str]] = {
    "DCGM_FI_DEV_SM_CLOCK": ("gpu.sm_clock", "MHz"),
    "DCGM_FI_DEV_MEM_CLOCK": ("gpu.mem_clock", "MHz"),
    "DCGM_FI_DEV_GPU_TEMP": ("gpu.temp", "Cel"),
    "DCGM_FI_DEV_POWER_USAGE": ("gpu.power", "W"),
    "DCGM_FI_DEV_ENFORCED_POWER_LIMIT": ("gpu.power_limit", "W"),
    "DCGM_FI_DEV_GPU_UTIL": ("gpu.util", "%"),
    "DCGM_FI_DEV_FB_FREE": ("gpu.fb_free", "MiB"),
    "DCGM_FI_DEV_FB_USED": ("gpu.fb_used", "MiB"),
    "DCGM_FI_DEV_FB_RESERVED": ("gpu.fb_reserved", "MiB"),
    "DCGM_FI_DEV_XID_ERRORS": ("gpu.xid_last", "code"),
    "DCGM_FI_DEV_ECC_DBE_VOL_TOTAL": ("gpu.ecc_dbe_volatile", "count"),
    "DCGM_FI_DEV_UNCORRECTABLE_REMAPPED_ROWS": ("gpu.remapped_rows_uncorrectable", "count"),
    "DCGM_FI_DEV_ROW_REMAP_FAILURE": ("gpu.row_remap_failure", "bool"),
    "DCGM_FI_DEV_PCIE_REPLAY_COUNTER": ("gpu.pcie_replay", "count"),
    "DCGM_FI_DEV_NVLINK_BANDWIDTH_TOTAL": ("gpu.nvlink_bandwidth_total", "count"),
}

DEF_MODEL = "dcgm:label:modelName@1"
DEF_MIG = "dcgm:label:GPU_I_ID-present@1"
DEF_DRIVER = "dcgm:label:DCGM_FI_DRIVER_VERSION@1"
DEF_FB_TOTAL = "derived:fb_free+fb_used+fb_reserved@1"

FIELDS_COLLECTED = sorted(METRICS) + ["labels: gpu, UUID, modelName, Hostname, DCGM_FI_DRIVER_VERSION, GPU_I_ID"]

BLIND_SPOTS = [
    "Sees only what DCGM reports to the guest; cannot detect host-side substitution or a malicious hypervisor.",
    "No multi-node fabric, external storage or network quality.",
    "MIG is detected from exporter labels only; MIG-based capacity is outside the supported profile.",
]


# Prometheus float syntax this adapter accepts as a number: plain or exponent
# notation with |exponent| <= 30. NaN and +/-Inf are non-finite and skipped.
VALUE = re.compile(r"[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?")
NON_FINITE = {"NaN", "+Inf", "-Inf", "Inf"}
MAX_EXPONENT = 30


def number(text: str) -> str | None:
    """Exact decimal-string form of a sample value, or None if it is not an accepted finite number."""
    m = VALUE.fullmatch(text)
    if not m:
        return None
    if m.group(3) and abs(int(m.group(3)[1:])) > MAX_EXPONENT:
        return None
    return norm_decimal(text)


def _obs(node, gpu, uuid, metric, unit, value, at, definition, raw, cls="guest-observed") -> Observation:
    return Observation(
        node=node, gpu=gpu, gpu_uuid=uuid, metric=metric, unit=unit, value=value,
        observed_at=at, definition=definition, source_adapter=ADAPTER,
        source_adapter_version=ADAPTER_VERSION, source_class=cls, raw_digest=raw,
    )


def observations_from_scrape(text: str, observed_at: str, node_hint: str | None = None) -> tuple[list[Observation], dict]:
    """Parse one scrape. Returns (observations, report). observed_at is the collector's clock."""
    skipped: list[str] = []
    samples = prometheus.parse(text, skipped)
    obs: list[Observation] = []
    unmapped: set[str] = set()
    # First sample line (scrape order) for each GPU, each (GPU, model), each MIG-labelled GPU, each (node, driver).
    gpu_first: dict[tuple[str, str], tuple[str | None, str]] = {}
    model_first: dict[tuple[str, str, str], str] = {}
    mig_first: dict[tuple[str, str], str] = {}
    driver_first: dict[tuple[str, str], str] = {}
    fb: dict[tuple[str, str], dict[str, tuple[str, str]]] = defaultdict(dict)
    fb_seen: dict[tuple[str, str], list[str]] = defaultdict(list)

    for s in samples:
        if not s.name.startswith("DCGM_FI_"):
            continue
        node = s.labels.get("Hostname") or node_hint
        if not node:
            skipped.append(f"{s.name}: no Hostname label and no node hint")
            continue
        gpu = s.labels.get("gpu")
        uuid = s.labels.get("UUID")
        raw = digest("raw-sample", {"line": s.line})
        if gpu is not None:
            gpu_first.setdefault((node, gpu), (uuid, raw))
            if s.labels.get("modelName"):
                model_first.setdefault((node, gpu, s.labels["modelName"]), raw)
            if "GPU_I_ID" in s.labels:
                mig_first.setdefault((node, gpu), raw)
        if s.labels.get("DCGM_FI_DRIVER_VERSION"):
            driver_first.setdefault((node, s.labels["DCGM_FI_DRIVER_VERSION"]), raw)
        if s.name not in METRICS:
            unmapped.add(s.name)
            continue
        value = number(s.value)
        if value is None:
            kind = "non-finite" if s.value in NON_FINITE else "unsupported"
            skipped.append(f"{s.name}: {kind} value {s.value!r}")
            continue
        metric, unit = METRICS[s.name]
        obs.append(_obs(node, gpu, uuid, metric, unit, value, observed_at, f"dcgm:{s.name}@1", raw))
        if metric in ("gpu.fb_free", "gpu.fb_used", "gpu.fb_reserved") and gpu is not None:
            fb_seen[(node, gpu)].append(metric)
            fb[(node, gpu)][metric] = (value, raw)

    for (node, gpu), (uuid, first_raw) in sorted(gpu_first.items()):
        for (n2, g2, model), raw in sorted(model_first.items()):
            if (n2, g2) == (node, gpu):
                obs.append(_obs(node, gpu, uuid, "gpu.model", "label", model, observed_at, DEF_MODEL, raw))
        mig_raw = mig_first.get((node, gpu))
        obs.append(_obs(node, gpu, uuid, "gpu.mig_mode", "bool", "1" if mig_raw else "0", observed_at, DEF_MIG,
                        mig_raw or first_raw))
        parts = fb.get((node, gpu), {})
        seen = fb_seen.get((node, gpu), [])
        ambiguous = len(seen) != len(set(seen))   # e.g. one line per MIG instance: no single total
        if "gpu.fb_free" in parts and "gpu.fb_used" in parts and not ambiguous:
            total = dec_add(*(v for v, _ in parts.values()))
            inputs = sorted(r for _, r in parts.values())
            obs.append(_obs(node, gpu, uuid, "gpu.fb_total", "MiB", total, observed_at,
                            DEF_FB_TOTAL, digest("derived-inputs", inputs), cls="derived"))
    for (node, version), raw in sorted(driver_first.items()):
        obs.append(_obs(node, None, None, "node.driver_version", "label", version, observed_at, DEF_DRIVER, raw))

    obs.sort(key=lambda o: o.sort_key())
    report = {"adapter": ADAPTER, "adapter_version": ADAPTER_VERSION, "samples": len(samples),
              "observations": len(obs), "unmapped_metrics": sorted(unmapped), "skipped": skipped}
    return obs, report
