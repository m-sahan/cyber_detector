import pytest

from cyber_detector.config import SEVERITY

pytest.importorskip("flask")

from cyber_detector.web.catalog import ATTACK_CATALOG  # noqa: E402


def test_catalog_covers_every_attack_type_in_config():
    assert {c["key"] for c in ATTACK_CATALOG} == set(SEVERITY)


def test_catalog_is_ordered_by_severity():
    severities = [SEVERITY[c["key"]] for c in ATTACK_CATALOG]
    assert severities == sorted(severities, reverse=True)


def test_each_type_has_its_own_color_and_shape():
    # Color alone is not enough: both must be unique
    assert len({c["color"] for c in ATTACK_CATALOG}) == len(ATTACK_CATALOG)
    assert len({c["shape"] for c in ATTACK_CATALOG}) == len(ATTACK_CATALOG)
