"""Regenerate the cross-implementation test vectors in ../testvectors/v1.

Any implementation of the CEM evidence format (for example a production
collector in another language) must reproduce every expected value from the
inputs. The signing key below is public and for test vectors only; never use it
to sign real evidence.

Usage: python tools/make_vectors.py [--check]
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from cem import keys  # noqa: E402
from cem.adapters import dcgm, prometheus, synthetic  # noqa: E402
from cem.bundle import build  # noqa: E402
from cem.canonical import canonical_bytes, digest, merkle_root  # noqa: E402
from cem.evaluate import evaluate, select  # noqa: E402
from cem.model import fmt_time, parse_time  # noqa: E402
from cem.profile import profile_digest  # noqa: E402

OUT = HERE.parent.parent / "testvectors" / "v1"
SEED = hashlib.sha256(b"cem/v1 public test-vector key - never use for real evidence").digest()
START = "2026-10-16T00:00:00Z"
PROFILE = HERE.parent / "profiles" / "h100-8x-sxm-dedicated.example.json"

def _set(text: str, field: str, gpu: int, value: str) -> str:
    """Replace the value of FIELD for one GPU in a synthetic scrape."""
    pat = re.compile(rf'^({field}\{{gpu="{gpu}",[^\n]*\}}) \S+$', re.M)
    out, n = pat.subn(lambda m: f"{m.group(1)} {value}", text)
    assert n == 1, (field, gpu, n)
    return out


def _drop_line(text: str, field: str, gpu: int) -> str:
    out = "\n".join(line for line in text.split("\n") if not line.startswith(f'{field}{{gpu="{gpu}",'))
    assert out != text
    return out


def case_d_scrape(t: int) -> str:
    """Healthy base with targeted edits; see CASES['case-d']['about']."""
    s = synthetic.scrape_text("node-a", t, {"healthy"})
    s = _set(s, "DCGM_FI_DEV_SM_CLOCK", 1, ["1980", "1500", "1600", "1400", "1980", "1990"][t])
    s = _set(s, "DCGM_FI_DEV_GPU_UTIL", 1, ["96", "96", "96", "50", "96", "96"][t])
    s = _set(s, "DCGM_FI_DEV_SM_CLOCK", 2, ["1650", "1650", "1990", "1990", "1650", "1650"][t])
    s = _set(s, "DCGM_FI_DEV_ECC_DBE_VOL_TOTAL", 6, ["0", "2", "1", "1", "1", "1"][t])
    s = _set(s, "DCGM_FI_DEV_MEM_CLOCK", 0, "2.619e3")
    if t == 0:
        s = _set(s, "DCGM_FI_DEV_POWER_USAGE", 0, "690.500")
    if t == 1:
        s = _set(s, "DCGM_FI_DEV_GPU_TEMP", 0, "NaN")
    if t == 4:
        s = _set(s, "DCGM_FI_DEV_GPU_TEMP", 3, "91")
    s = s.replace('UUID="GPU-node-a-04-0000-0000-000000000000"', 'UUID="GPU-node-a-04\\\\bs"')
    s = s.replace('UUID="GPU-node-a-05-0000-0000-000000000000",', "")
    s = _drop_line(s, "DCGM_FI_DEV_FB_RESERVED", 7)
    if t == 0:
        s += ('DCGM_FI_DEV_NEW_FIELD{gpu="0",UUID="GPU-node-a-00-0000-0000-000000000000",modelName="NVIDIA H100 80GB HBM3",'
              'Hostname="node-a"} 1\n')
        s += 'DCGM_FI_DEV_SM_CLOCK{gpu="0" 1980\n'
        s = s.replace("\n", "\r\n")
    return s


def case_g_scrape(variant: int) -> str:
    """Parser edge cases (variant 0) and a same-instant counter clash (variants 0 and 1 share a slot)."""
    s = synthetic.scrape_text("node-a", 0, {"healthy"})
    if variant == 1:
        return _set(s, "DCGM_FI_DEV_ECC_DBE_VOL_TOTAL", 6, "1")
    if variant == 2:
        s = synthetic.scrape_text("node-a", 1, {"healthy"})
        return _set(s, "DCGM_FI_DEV_ECC_DBE_VOL_TOTAL", 6, "1")
    s = _set(s, "DCGM_FI_DEV_GPU_TEMP", 0, "1e31")
    s = s.replace('{gpu="1",', '{gpu="1",GPU_I_ID="",')
    s = "\n".join(re.sub(r'^(\w+)\{gpu="2",(.*)\}( \S+)$', r'\1{ gpu="2", \2, }\3', line) for line in s.split("\n"))
    s += 'DCGM_FI_DEV_GPU_TEMP{gpu="3",gpu="3",Hostname="node-a"} 60\n'
    s += 'DCGM_FI_DEV_GPU_TEMP{gpu="4",Hostname="node\\x"} 60\n'
    return "\ufeff" + s


CASES = {
    "case-a": {"about": "One slot, two GPUs clock-capped. Includes a signed bundle.",
               "window_slots": 1, "bundle": True,
               "scrapes": [(0, "node-a", lambda: synthetic.scrape_text("node-a", 0, {"clock_capped"}))]},
    "case-b": {"about": "Four slots, slot 1 missing. MIG labels, a GPU reporting two models (hardware incompatible), "
                        "XID and ECC faults that calibrated rules must not judge.",
               "window_slots": 4,
               "scrapes": [(i, "node-a", (lambda i=i: synthetic.scrape_text(
                   "node-a", i, {"mig_enabled", "model_conflict", "ecc_dbe", "xid_event"}))) for i in (0, 2, 3)]},
    "case-c": {"about": "Four slots, slot 1 missing. Supported hardware with ECC, XID and clock faults; low coverage elsewhere.",
               "window_slots": 4,
               "scrapes": [(i, "node-a", (lambda i=i: synthetic.scrape_text(
                   "node-a", i, {"ecc_dbe", "xid_event", "clock_capped"}))) for i in (0, 2, 3)]},
    "case-d": {"about": "Six slots, own profile. GPU1 has one low clock sample that the `when` filter excludes (util 50), so "
                        "its p50 passes only with the filter and nearest rank; GPU2 p50 fails at 1650. GPU6 ECC counter "
                        "decreases (conflict). GPU3 overheats once (max_value). Driver not in the contract list. Values in "
                        "exponent and trailing-zero form, one NaN, an escaped backslash in GPU4's UUID, no UUID on GPU5, "
                        "no fb_reserved on GPU7 (fb_total below the template), an unmapped field, an unparseable line "
                        "and CRLF line endings in slot 0.",
               "window_slots": 6, "profile": "case-d",
               "scrapes": [(i, "node-a", (lambda i=i: case_d_scrape(i))) for i in range(6)]},
    "case-e": {"about": "32-slot window with one aligned scrape (coverage 1/32 rounds half-even to 0.0312), a duplicate of "
                        "it, an off-slot scrape at :30 with an XID (rules see it, coverage does not), and a scrape from "
                        "out-of-scope node-b. Gap runs to the window end.",
               "window_slots": 32,
               "scrapes": [(0, "node-a", lambda: synthetic.scrape_text("node-a", 0, {"healthy"})),
                           (0, "node-a", lambda: synthetic.scrape_text("node-a", 0, {"healthy"})),
                           (0.5, "node-a", lambda: synthetic.scrape_text("node-a", 3, {"xid_event"})),
                           (1, "node-b", lambda: synthetic.scrape_text("node-b", 1, {"gpu_missing"}))]},
    "case-g": {"about": "Parser edge cases: a BOM before the first line (that line becomes unparseable), an exponent "
                        "beyond 30 (unsupported value; labels still count), an empty GPU_I_ID label (absent, so MIG off), "
                        "spaces and a trailing comma inside GPU2's braces (valid), a repeated label and an unknown escape "
                        "(unparseable). A second scrape at the same instant reports a different ECC counter for GPU6 "
                        "(multiple_values conflict).",
               "window_slots": 2,
               "scrapes": [(0, "node-a", lambda: case_g_scrape(0)), (0, "node-a", lambda: case_g_scrape(1)),
                           (1, "node-a", lambda: case_g_scrape(2))]},
    "case-f": {"about": "Two slots without modelName labels: hardware unconfirmed, so calibrated rules are indeterminate "
                        "and model-based identity rules have no evidence.",
               "window_slots": 2,
               "scrapes": [(i, "node-a", (lambda i=i: re.sub(r',modelName="[^"]*"', "", synthetic.scrape_text(
                   "node-a", i, {"healthy"})))) for i in (0, 1)]},
}


def case_profile(name: str, base: dict) -> dict:
    if name != "case-d":
        return base
    p = json.loads(json.dumps(base))
    p["profile_id"] = "example-provider-x-h100-reservation-case-d"
    for e in p["expectations"]:
        if e["id"] == "heartbeat":
            e["params"] = {"min_coverage": "0.5"}
    p["expectations"] += [
        {"id": "driver-pinned", "rule": "driver_version_in", "params": {"versions": ["560.35.03"]},
         "origin": "imported-from-contract", "ref": "Order form, item 4: driver 560.35.03"},
        {"id": "temp-ceiling", "rule": "max_value", "params": {"metric": "gpu.temp", "max": 85},
         "origin": "customer-entered"},
    ]
    return p


def _end(slots: int) -> str:
    from datetime import timedelta
    return fmt_time(parse_time(START) + timedelta(seconds=60 * slots))


def generate() -> dict[str, str]:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = keys.public_bytes(key)
    profile = json.loads(PROFILE.read_text(encoding="utf-8"))
    files: dict[str, str] = {"profile.json": PROFILE.read_text(encoding="utf-8")}
    leaves = [digest("observation", {"n": str(i)}) for i in range(5)]
    example = {"b": [1, True, None], "a": "ç\t"}
    files["common.json"] = json.dumps({
        "test_key_seed_hex": SEED.hex(),
        "public_key_hex": pub.hex(),
        "key_id": keys.key_id(pub),
        "canonical_example": {"input": example, "canonical_utf8": canonical_bytes(example).decode("utf-8"),
                              "digest_kind": "test", "digest": digest("test", example)},
        "merkle": {"leaves": leaves, "roots": {str(n): merkle_root(leaves[:n]) for n in range(0, 6)}},
        "profile_digest": profile_digest(profile),
    }, indent=2, ensure_ascii=False) + "\n"

    for name, c in CASES.items():
        end = _end(c["window_slots"])
        prof = case_profile(name, profile)
        if prof is not profile:
            files[f"{name}/profile.json"] = json.dumps(prof, indent=2, ensure_ascii=False) + "\n"
        scrapes, obs = [], []
        for idx, (slot, node, make) in enumerate(c["scrapes"]):
            from datetime import timedelta
            at = fmt_time(parse_time(START) + timedelta(seconds=int(60 * slot)))
            text = make()
            fname = f"scrape-{idx:02d}-{node}-{at.replace(':', '')}.prom"
            files[f"{name}/{fname}"] = text
            scrapes.append({"file": fname, "observed_at": at, "node_hint": None})
            o, _ = dcgm.observations_from_scrape(text, at)
            obs += o
        ev = evaluate(prof, obs, START, end)
        in_scope = select(prof, obs, START, end)
        files[f"{name}/evaluation.json"] = json.dumps(ev, indent=2, ensure_ascii=False) + "\n"
        first_text = files[f"{name}/{scrapes[0]['file']}"]
        first_line = prometheus.parse(first_text, [])[0].line   # first line that parses as a sample
        expected = {
            "about": c["about"],
            "profile": "profile.json" if prof is not profile else "../profile.json",
            "scrapes": scrapes,
            "window": {"start": START, "end": end},
            "first_sample_line": first_line,
            "first_sample_raw_digest": digest("raw-sample", {"line": first_line}),
            "observation_count_all_scrapes": len(obs),
            "observation_count_in_scope": len(in_scope),
            "first_in_scope_observation_digest": in_scope[0].digest(),
            "in_scope_observations_root": merkle_root([o.digest() for o in in_scope]),
            "evaluation_canonical_sha256": hashlib.sha256(canonical_bytes(ev)).hexdigest(),
            "summary": ev["summary"],
        }
        if c.get("bundle"):
            meta = {"id": prof["profile_id"], "version": prof["version"], "digest": profile_digest(prof)}
            b = build(meta, in_scope, ev, "collector-test", key, end, None, blind_spots=dcgm.BLIND_SPOTS)
            files[f"{name}/bundle.json"] = json.dumps(b, indent=2, ensure_ascii=False) + "\n"
            expected.update({"created_at": end, "collector_id": "collector-test", "bundle_id": b["bundle_id"],
                             "signature_b64": b["signature"]["value"]})
        files[f"{name}/expected.json"] = json.dumps(expected, indent=2, ensure_ascii=False) + "\n"
    return files


def main() -> int:
    files = generate()
    if "--check" in sys.argv:
        on_disk = {str(p.relative_to(OUT)).replace("\\", "/") for p in OUT.rglob("*") if p.is_file() and p.name != "README.md"}
        bad = sorted(n for n, t in files.items() if not (OUT / n).exists() or (OUT / n).read_bytes() != t.encode("utf-8"))
        bad += sorted(on_disk - set(files))
        print("vectors match" if not bad else f"vectors differ: {bad}")
        return 1 if bad else 0
    readme = (OUT / "README.md").read_text(encoding="utf-8") if (OUT / "README.md").exists() else None
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    if readme:
        (OUT / "README.md").write_text(readme, encoding="utf-8", newline="\n")
    for n, t in files.items():
        (OUT / n).parent.mkdir(parents=True, exist_ok=True)
        (OUT / n).write_bytes(t.encode("utf-8"))   # exact bytes: case-d keeps CRLF on purpose
    print(f"wrote {len(files)} files to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
