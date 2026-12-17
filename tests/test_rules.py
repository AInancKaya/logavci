"""Checks the rules that ship with the program."""

from pathlib import Path

from logavci.attack import NAMES
from logavci.correlate import load_correlations
from logavci.sigma import load_rules

FOLDER = Path(__file__).parent.parent / "rules"
RULES, FAILED = load_rules(FOLDER)
CORRELATIONS = load_correlations(FOLDER)


def test_every_rule_loads_and_names_real_techniques():
    assert FAILED == []
    assert len(RULES) + len(CORRELATIONS) == len(list(FOLDER.glob("*.yml")))
    for rule in RULES + [c.rule for c in CORRELATIONS]:
        assert all(t in NAMES for t in rule.techniques), rule.title
        assert rule.level == "informational" or rule.tags, rule.title


def test_correlations_point_at_existing_rules():
    ids = {r.id for r in RULES}
    for correlation in CORRELATIONS:
        assert set(correlation.sources) <= ids, correlation.rule.title
