"""Deterministic synthetic DCGM Exporter scrapes for an 8x H100 SXM node.

Used for tests, demos and calibration fixtures. Scenarios switch on specific
faults so each rule and each result status can be exercised.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from ..model import fmt_time, parse_time

MODEL = "NVIDIA H100 80GB HBM3"
DRIVER = "550.90.07"

SCENARIOS = {
    "healthy", "gpu_missing", "mig_enabled", "clock_capped", "xid_event", "ecc_dbe",
    "no_power_limit", "model_conflict", "idle", "wrong_model", "power_capped",
}


def _labels(node: str, gpu: int, model: str, mig: bool) -> str:
    uuid = f"GPU-{node}-{gpu:02d}-0000-0000-000000000000"
    parts = [
        f'gpu="{gpu}"', f'UUID="{uuid}"', f'pci_bus_id="00000000:{0x18 + gpu * 0x10:02X}:00.0"',
        f'device="nvidia{gpu}"', f'modelName="{model}"', f'Hostname="{node}"', f'DCGM_FI_DRIVER_VERSION="{DRIVER}"',
    ]
    if mig:
        parts += ['GPU_I_PROFILE="1g.10gb"', 'GPU_I_ID="1"']
    return "{" + ",".join(parts) + "}"


def scrape_text(node: str, t_index: int, scenario: set[str]) -> str:
    unknown = scenario - SCENARIOS
    if unknown:
        raise ValueError(f"unknown scenario(s): {sorted(unknown)}")
    gpus = 7 if "gpu_missing" in scenario else 8
    lines = ["# HELP DCGM_FI_DEV_SM_CLOCK SM clock frequency (in MHz).", "# TYPE DCGM_FI_DEV_SM_CLOCK gauge"]
    for g in range(gpus):
        model = MODEL
        if "wrong_model" in scenario:
            model = "NVIDIA H100 PCIe"
        if "model_conflict" in scenario and g == 0 and t_index % 2 == 1:
            model = "NVIDIA H100 PCIe"
        lab = _labels(node, g, model, "mig_enabled" in scenario)
        busy = "idle" not in scenario
        util = 96 if busy else 0
        clock = 1410 if "clock_capped" in scenario and g in (2, 5) else (1980 if busy else 345)
        power = 690 if busy else 70
        limit = 450 if "power_capped" in scenario else 700
        xid = 79 if ("xid_event" in scenario and g == 3 and t_index >= 3) else 0
        dbe = (t_index // 2) if ("ecc_dbe" in scenario and g == 6) else 0
        used = 61000 if busy else 0
        reserved = 591
        free = 81559 - used - reserved
        metrics = [
            ("DCGM_FI_DEV_SM_CLOCK", clock), ("DCGM_FI_DEV_MEM_CLOCK", 2619), ("DCGM_FI_DEV_GPU_TEMP", 61 + g),
            ("DCGM_FI_DEV_POWER_USAGE", f"{power}.{g}25"), ("DCGM_FI_DEV_GPU_UTIL", util),
            ("DCGM_FI_DEV_FB_FREE", free), ("DCGM_FI_DEV_FB_USED", used), ("DCGM_FI_DEV_FB_RESERVED", reserved),
            ("DCGM_FI_DEV_XID_ERRORS", xid), ("DCGM_FI_DEV_ECC_DBE_VOL_TOTAL", dbe),
            ("DCGM_FI_DEV_UNCORRECTABLE_REMAPPED_ROWS", 0), ("DCGM_FI_DEV_ROW_REMAP_FAILURE", 0),
            ("DCGM_FI_DEV_PCIE_REPLAY_COUNTER", 0), ("DCGM_FI_DEV_NVLINK_BANDWIDTH_TOTAL", 1000000 * (t_index + 1)),
        ]
        if "no_power_limit" not in scenario:
            metrics.append(("DCGM_FI_DEV_ENFORCED_POWER_LIMIT", limit))
        for name, value in metrics:
            lines.append(f"{name}{lab} {value}")
    return "\n".join(lines) + "\n"


def generate_window(node: str, start: str, count: int, interval_s: int, scenario: set[str],
                    drop: set[int] | None = None) -> list[tuple[str, str]]:
    """Return [(observed_at, scrape_text)] for count slots, skipping indices in drop."""
    t0: datetime = parse_time(start)
    out = []
    for i in range(count):
        if drop and i in drop:
            continue
        out.append((fmt_time(t0 + timedelta(seconds=i * interval_s)), scrape_text(node, i, scenario)))
    return out
