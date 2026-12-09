"""Command line: synth -> ingest -> evaluate -> bundle -> verify."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import keys
from .adapters import dcgm, synthetic
from .bundle import build
from .evaluate import evaluate, select
from .model import Observation, fmt_time
from .profile import load, profile_digest
from .verify import loads_strict, verify_bundle, verify_chain


def _read_jsonl(path: str) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def _write(path: str | None, obj) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def cmd_keygen(a):
    k = keys.generate()
    keys.save_private(k, a.out)
    pub = keys.public_bytes(k).hex()
    Path(a.out + ".pub").write_text(pub + "\n", encoding="utf-8")
    print(f"private key: {a.out}\npublic key:  {a.out}.pub\nkey id:      {keys.key_id(bytes.fromhex(pub))}")


def cmd_synth(a):
    drop = {int(x) for x in a.drop.split(",")} if a.drop else set()
    scen = set(a.scenario.split(","))
    rows = synthetic.generate_window(a.node, a.start, a.count, a.interval, scen, drop)
    Path(a.out).write_text("".join(json.dumps({"node": a.node, "observed_at": t, "text": x}) + "\n" for t, x in rows), encoding="utf-8")
    print(f"{len(rows)} scrapes -> {a.out}")


def cmd_ingest(a):
    out, total = [], 0
    for row in _read_jsonl(a.scrapes):
        obs, rep = dcgm.observations_from_scrape(row["text"], row["observed_at"], row.get("node"))
        out += obs
        total += 1
        if rep["skipped"] or rep["unmapped_metrics"]:
            print(f"{row['observed_at']}: unmapped={rep['unmapped_metrics']} skipped={rep['skipped']}", file=sys.stderr)
    Path(a.out).write_text("".join(json.dumps(o.to_dict(), ensure_ascii=False) + "\n" for o in out), encoding="utf-8")
    print(f"{total} scrapes -> {len(out)} observations -> {a.out}")


def _obs(path: str) -> list[Observation]:
    return [Observation.from_dict(d) for d in _read_jsonl(path)]


def cmd_evaluate(a):
    ev = evaluate(load(a.profile), _obs(a.observations), a.start, a.end)
    _write(a.out, ev)
    if a.out:
        print(json.dumps(ev["summary"]))


def cmd_bundle(a):
    p = load(a.profile)
    obs = _obs(a.observations)
    ev = evaluate(p, obs, a.start, a.end)
    prev = json.loads(Path(a.prev).read_text(encoding="utf-8"))["bundle_id"] if a.prev else None
    b = build({"id": p["profile_id"], "version": p["version"], "digest": profile_digest(p)}, select(p, obs, a.start, a.end),
              ev, a.collector, keys.load_private(a.key), a.created_at or fmt_time(datetime.now(timezone.utc)), prev,
              include_observations=not a.digests_only, blind_spots=dcgm.BLIND_SPOTS)
    _write(a.out, b)
    print(f"{b['bundle_id']}  {json.dumps(ev['summary'])}")


def cmd_verify(a):
    pub = keys.load_public_hex(Path(a.pub).read_text(encoding="utf-8"))
    profile = load(a.profile) if a.profile else None
    try:
        bundles = [loads_strict(Path(f).read_text(encoding="utf-8")) for f in a.bundles]
    except ValueError as exc:
        print(f"FAIL  parse  ({exc})\nNOT VERIFIED")
        return 1
    if len(bundles) == 1 and not a.checkpoints:
        rep = verify_bundle(bundles[0], pub, profile)
    else:
        cps = [line.strip() for line in Path(a.checkpoints).read_text(encoding="utf-8").splitlines() if line.strip()] if a.checkpoints else None
        rep = verify_chain(bundles, pub, profile, cps)
    print("\n".join(rep.lines()))
    print("VERIFIED" if rep.ok else "NOT VERIFIED")
    return 0 if rep.ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cem", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("keygen"); s.add_argument("--out", required=True); s.set_defaults(f=cmd_keygen)
    s = sub.add_parser("synth"); s.add_argument("--node", default="node-a"); s.add_argument("--start", required=True)
    s.add_argument("--count", type=int, default=60); s.add_argument("--interval", type=int, default=60)
    s.add_argument("--scenario", default="healthy"); s.add_argument("--drop", default=""); s.add_argument("--out", required=True)
    s.set_defaults(f=cmd_synth)
    s = sub.add_parser("ingest"); s.add_argument("scrapes"); s.add_argument("--out", required=True); s.set_defaults(f=cmd_ingest)
    for name, fn in (("evaluate", cmd_evaluate), ("bundle", cmd_bundle)):
        s = sub.add_parser(name); s.add_argument("observations"); s.add_argument("--profile", required=True)
        s.add_argument("--start", required=True); s.add_argument("--end", required=True); s.add_argument("--out")
        if name == "bundle":
            s.add_argument("--key", required=True); s.add_argument("--collector", default="collector-1")
            s.add_argument("--prev"); s.add_argument("--created-at"); s.add_argument("--digests-only", action="store_true")
        s.set_defaults(f=fn)
    s = sub.add_parser("verify"); s.add_argument("bundles", nargs="+"); s.add_argument("--pub", required=True)
    s.add_argument("--profile"); s.add_argument("--checkpoints"); s.set_defaults(f=cmd_verify)
    a = ap.parse_args(argv)
    return a.f(a) or 0


if __name__ == "__main__":
    sys.exit(main())
