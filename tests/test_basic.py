from backend.adaptive import level_for
from backend.detector import RULES
from backend.features import NAMES, extract


def test_features():
    f = extract("http://10.0.0.1/login")
    assert list(f) == NAMES and f["is_ip"] == 1 and f["https"] == 0


def test_rules_quiet_on_plain_url():
    assert not [r for t, _, r in RULES if t(extract("https://www.example.com/"))]


def test_levels():
    assert [level_for(s) for s in (0, 40, 70)] == ["standard", "elevated", "high"]
