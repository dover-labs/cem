import copy
import json
from pathlib import Path

import pytest

from cem import keys
from cem.adapters import dcgm, synthetic

ROOT = Path(__file__).resolve().parents[1]
START = "2026-10-16T00:00:00Z"
END = "2026-10-16T01:00:00Z"
NODE = "node-a"


def observe(scenario="healthy", count=60, drop=None, start=START, node=NODE):
    out = []
    for at, text in synthetic.generate_window(node, start, count, 60, set(scenario.split(",")), drop):
        obs, _ = dcgm.observations_from_scrape(text, at)
        out += obs
    return out


@pytest.fixture(scope="session")
def profile():
    return json.loads((ROOT / "profiles" / "h100-8x-sxm-dedicated.example.json").read_text(encoding="utf-8"))


@pytest.fixture
def fresh_profile(profile):
    return copy.deepcopy(profile)


@pytest.fixture(scope="session")
def healthy():
    return observe()


@pytest.fixture(scope="session")
def key():
    return keys.generate()


@pytest.fixture(scope="session")
def pub(key):
    return keys.public_bytes(key)
