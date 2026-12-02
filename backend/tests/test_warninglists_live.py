"""The live MISP warning lists, read from the real GitHub repository (T1.47, ADR-0014).

These checks used to run on a copy committed in the repository. The lists are now read live, so
they need the network: run them with `TIA_LIVE_TESTS=1 uv run --extra dev pytest
tests/test_warninglists_live.py` (about 5 MB from raw.githubusercontent.com, one GitHub REST call).
The same eval check runs on what the stack serves with `tia noise warninglists --check-eval`.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from tia.engine.noise.filter import NoiseFilter, load_noise_filter
from tia.engine.noise.warninglist_feed import WarningListFeed
from tia.engine.noise.warninglists import _normalise, load_config
from tia.eval.warninglists import blocked_eval_values, eval_values

REPO_ROOT = Path(__file__).resolve().parents[2]
NOISE_DIR = REPO_ROOT / "config" / "noise"

pytestmark = pytest.mark.skipif(
    os.environ.get("TIA_LIVE_TESTS") != "1", reason="reads GitHub: set TIA_LIVE_TESTS=1"
)


@pytest.fixture(scope="module")
def feed(tmp_path_factory: pytest.TempPathFactory) -> WarningListFeed:
    import asyncio

    live = WarningListFeed(
        config=load_config(NOISE_DIR), cache_dir=tmp_path_factory.mktemp("warninglists")
    )
    status = asyncio.run(live.refresh())
    assert status["error"] is None, status["error"]
    return live


@pytest.fixture(scope="module")
def noise(feed: WarningListFeed) -> NoiseFilter:
    return load_noise_filter(NOISE_DIR, feed)


def test_every_selected_list_exists_upstream_and_loads(feed: WarningListFeed) -> None:
    status = feed.status()
    assert status["state"] == "fresh" and status["missing_lists"] == []
    assert {r["list"] for r in status["lists"]} == set(load_config(NOISE_DIR).lists)


def test_every_pinned_entry_is_on_its_list(feed: WarningListFeed) -> None:
    """A `block_only` entry must be citable: an entry of the MISP list it pins."""
    config = yaml.safe_load((NOISE_DIR / "warninglists.yaml").read_text(encoding="utf-8"))
    for slug, choice in config["lists"].items():
        if not isinstance(choice, dict) or not choice.get("block_only"):
            continue
        wl = feed.lists[slug][0]
        for entry in choice["block_only"]:
            assert _normalise(entry, wl.type) in wl.entries, (slug, entry)
    assert feed.missing_pins() == {}


def test_the_lists_block_public_resolvers_and_spare_the_documentation_ranges(
    noise: NoiseFilter,
) -> None:
    assert noise.blocked("shodan.ip_lookup", {"type": "ipv4", "value": "8.8.8.8"}) is not None
    for etype, value in (
        ("ipv4", "192.0.2.10"),
        ("ipv4", "198.51.100.23"),
        ("ipv4", "203.0.113.5"),
        ("ipv6", "2001:db8::7"),
        ("domain", "example.com"),
    ):
        entity = {"type": etype, "value": value, "attributes": {}}
        assert not [t for t in noise.classify(entity) if t.category == "warninglist"], value


def test_no_eval_world_indicator_is_blocked(noise: NoiseFilter) -> None:
    """The council's measure: every seed, expected and stretch host of the analyst's eval cases
    (Volt Typhoon's routers, Pikabot's C2s…) stays pivotable with today's upstream lists."""
    cases = REPO_ROOT / "eval" / "infra" / "cases"
    assert len(eval_values(cases)) > 30
    assert blocked_eval_values(noise, cases) == []
