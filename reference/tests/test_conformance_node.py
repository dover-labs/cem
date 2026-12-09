"""Run the independent Node.js implementation against the vectors, if Node is installed."""
import shutil
import subprocess

import pytest

from conftest import ROOT

CHECK = ROOT.parent / "conformance" / "node" / "check.mjs"


@pytest.mark.skipif(shutil.which("node") is None or not CHECK.exists(), reason="node or checker not available")
def test_independent_node_implementation_agrees():
    r = subprocess.run(["node", str(CHECK)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0 and r.stdout.strip().endswith("0 failed"), r.stdout[-2000:] + r.stderr[-2000:]
