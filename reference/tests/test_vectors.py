import subprocess
import sys

from conftest import ROOT


def test_vectors_reproduce():
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "make_vectors.py"), "--check"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
