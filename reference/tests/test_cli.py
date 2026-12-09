from cem.cli import main

from conftest import ROOT

PROFILE = str(ROOT / "profiles" / "h100-8x-sxm-dedicated.example.json")


def test_end_to_end(tmp_path, capsys):
    d = tmp_path
    assert main(["keygen", "--out", str(d / "k.pem")]) == 0
    assert main(["synth", "--start", "2026-10-16T00:00:00Z", "--count", "60", "--scenario", "clock_capped", "--out", str(d / "s.jsonl")]) == 0
    assert main(["ingest", str(d / "s.jsonl"), "--out", str(d / "o.jsonl")]) == 0
    common = [str(d / "o.jsonl"), "--profile", PROFILE, "--start", "2026-10-16T00:00:00Z", "--end", "2026-10-16T01:00:00Z"]
    assert main(["bundle", *common, "--key", str(d / "k.pem"), "--created-at", "2026-10-16T01:00:05Z", "--out", str(d / "b.json")]) == 0
    capsys.readouterr()
    assert main(["verify", str(d / "b.json"), "--pub", str(d / "k.pem.pub"), "--profile", PROFILE]) == 0
    assert capsys.readouterr().out.strip().endswith("VERIFIED")
    text = (d / "b.json").read_text().replace('"potential_discrepancy"', '"matched"', 1)
    (d / "b.json").write_text(text)
    assert main(["verify", str(d / "b.json"), "--pub", str(d / "k.pem.pub"), "--profile", PROFILE]) == 1
