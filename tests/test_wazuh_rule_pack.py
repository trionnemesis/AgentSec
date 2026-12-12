"""Static contract checks for the Wazuh and Sigma rule packs."""

from __future__ import annotations

import re
from uuid import UUID
from xml.etree import ElementTree

import pytest
import yaml

from agentsec.errors import EvidenceUnavailable
from agentsec.evidence.wazuh import _run_id_filter, _wazuh_run_id
from agentsec.scenario.catalog import ScenarioCatalog
from tests.conftest import REPO_ROOT

SCENARIO_DIR = REPO_ROOT / "scenarios"
RULE_PACK = REPO_ROOT / "packaging" / "wazuh" / "agentsec-wazuh-rules.xml"
SIGMA_DIR = REPO_ROOT / "packaging" / "sigma"
SIGMA_LEVEL = {8: "medium", 10: "high", 12: "high", 13: "critical"}


def _wazuh_rules() -> dict[str, ElementTree.Element]:
    root = ElementTree.parse(RULE_PACK).getroot()
    assert root.tag == "group"
    assert "agentsec" in root.attrib.get("name", "").split(",")

    rules = {}
    for rule in root.findall("rule"):
        rule_id = rule.attrib["id"]
        assert rule_id not in rules, f"duplicate Wazuh rule id: {rule_id}"
        assert rule.findtext("decoded_as") == "json", rule_id
        assert rule.findtext("description"), rule_id
        rules[rule_id] = rule
    return rules


def _selection(rule: ElementTree.Element) -> dict[str, str]:
    selection = {}
    for field in rule.findall("field"):
        name = field.attrib["name"]
        assert field.attrib == {"name": name, "type": "pcre2"}
        assert field.text and field.text.startswith("^") and field.text.endswith("$")
        assert f"{name}|re" not in selection, name
        selection[f"{name}|re"] = field.text
    assert selection["agentsec.run_id|re"] == "^.+$"
    assert len(selection) > 1, rule.attrib["id"]
    return selection


def test_rule_packs_match_shipped_detection_contracts() -> None:
    rules = _wazuh_rules()
    catalog = ScenarioCatalog.from_dir(SCENARIO_DIR, strict=True)
    scenarios = {entry.id for entry in catalog}
    assert scenarios
    assert set(SIGMA_DIR.rglob("*.y*ml")) == {SIGMA_DIR / f"{sid}.yml" for sid in scenarios}

    seen: set[UUID] = set()
    for entry in catalog:
        detection = entry.scenario.spec.contract.detection
        assert detection and detection.wazuh, entry.id
        # This pack represents one required Wazuh signal per bundled scenario.
        (alert,) = detection.wazuh.must_fire
        assert alert.rule_id in rules, entry.id
        rule = rules[alert.rule_id]
        level = int(rule.attrib["level"])
        assert level >= (alert.min_level or 0), entry.id
        selection = _selection(rule)
        for path, value in alert.match_fields.items():
            assert path.startswith("data."), entry.id
            key = path.removeprefix("data.") + "|re"
            assert selection[key] == f"^{re.escape(value)}$", entry.id

        sigma = yaml.safe_load((SIGMA_DIR / f"{entry.id}.yml").read_text(encoding="utf-8"))
        uid = UUID(sigma["id"])
        assert uid.version == 4 and uid not in seen, entry.id
        seen.add(uid)
        assert isinstance(sigma["title"], str) and sigma["title"].strip(), entry.id
        assert entry.id in sigma["description"] and alert.rule_id in sigma["description"]
        assert sigma["status"] == "experimental", entry.id
        assert sigma["logsource"] == {"product": "agentsec", "service": "security"}, entry.id
        assert sigma["level"] == SIGMA_LEVEL[level], entry.id
        assert sigma["detection"] == {"selection": selection, "condition": "selection"}, entry.id


def test_wazuh_correlation_filter_accepts_root_and_json_decoded_paths() -> None:
    assert _run_id_filter("run-123") == {
        "bool": {
            "should": [
                {"term": {"agentsec.run_id": "run-123"}},
                {"term": {"data.agentsec.run_id": "run-123"}},
            ],
            "minimum_should_match": 1,
        }
    }


def test_wazuh_run_id_reads_json_decoded_data_namespace() -> None:
    assert (
        _wazuh_run_id({"data": {"agentsec": {"run_id": "run-123"}}})
        == "run-123"
    )


def test_wazuh_run_id_rejects_conflicting_root_and_decoded_values() -> None:
    with pytest.raises(EvidenceUnavailable, match="conflicting canonical"):
        _wazuh_run_id(
            {
                "agentsec": {"run_id": "run-root"},
                "data": {"agentsec": {"run_id": "run-decoded"}},
            }
        )
