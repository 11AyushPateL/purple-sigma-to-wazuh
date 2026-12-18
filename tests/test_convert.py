"""Tests for rule loading, conversion correctness, and the CLI."""

from __future__ import annotations

import re
from pathlib import Path
from xml.etree import ElementTree

import pytest

from sigma_wazuh.cli import main
from sigma_wazuh.convert import (
    LEVEL_MAP,
    ConversionError,
    convert_rule,
    convert_rules,
    map_field,
    render_document,
    render_selection,
    split_field,
)
from sigma_wazuh.model import Selection, SigmaError, SigmaRule, load_rule, load_rules

RULES_DIR = Path(__file__).resolve().parents[1] / "rules"
POWERSHELL = RULES_DIR / "win_powershell_encoded.yml"
FAILED_LOGON = RULES_DIR / "win_failed_logon_network.yml"
SCHTASKS = RULES_DIR / "win_schtasks_create.yml"


def make_rule(detection: dict, *, condition: str = "selection", level: str = "high") -> SigmaRule:
    selections = []
    for name, body in detection.items():
        selections.append(Selection(name=name, items=tuple(body.items())))
    return SigmaRule(
        path=Path("test.yml"),
        title="Test rule",
        id="00000000-0000-0000-0000-000000000000",
        level=level,
        product="windows",
        category="process_creation",
        condition=condition,
        selections=tuple(selections),
    )


# ----------------------------------------------------------------- loading


def test_loads_all_example_rules():
    rules, errors = load_rules([RULES_DIR])
    assert errors == []
    assert len(rules) == 3
    titles = {rule.title for rule in rules}
    assert "PowerShell Encoded Command Execution" in titles


def test_loaded_rule_keeps_metadata():
    rule = load_rule(POWERSHELL)
    assert rule.level == "high"
    assert rule.category == "process_creation"
    assert rule.condition == "selection"
    assert "attack.t1059.001" in rule.tags
    assert rule.falsepositives


def test_unsupported_product_is_rejected(tmp_path: Path):
    bad = tmp_path / "bad.yml"
    bad.write_text(
        "title: Linux rule\nid: x\nlogsource:\n  product: linux\ndetection:\n  sel:\n    a: b\n"
        "  condition: sel\n",
        encoding="utf-8",
    )
    with pytest.raises(SigmaError, match="unsupported logsource product"):
        load_rule(bad)


def test_unsupported_condition_is_rejected(tmp_path: Path):
    bad = tmp_path / "bad.yml"
    bad.write_text(
        "title: t\nid: x\nlogsource:\n  product: windows\ndetection:\n  sel:\n    a: b\n"
        "  condition: sel and not filter\n",
        encoding="utf-8",
    )
    with pytest.raises(SigmaError, match="unsupported condition"):
        load_rule(bad)


def test_missing_detection_is_rejected(tmp_path: Path):
    bad = tmp_path / "bad.yml"
    bad.write_text("title: t\nid: x\nlogsource:\n  product: windows\n", encoding="utf-8")
    with pytest.raises(SigmaError, match="detection"):
        load_rule(bad)


def test_bad_yaml_is_reported_not_raised_by_batch_loader(tmp_path: Path):
    bad = tmp_path / "broken.yml"
    bad.write_text("title: [unclosed\n", encoding="utf-8")
    rules, errors = load_rules([bad])
    assert rules == []
    assert len(errors) == 1


# ----------------------------------------------------------------- field mapping


def test_field_mapping_is_explicit():
    assert map_field("Image") == "win.eventdata.image"
    assert map_field("CommandLine") == "win.eventdata.commandLine"
    assert map_field("TargetUserName") == "win.eventdata.targetUserName"
    assert map_field("EventID") == "win.system.eventID"


def test_unmapped_field_is_an_error():
    with pytest.raises(ConversionError, match="no Wazuh field mapping"):
        map_field("SomethingCustom")


def test_split_field_extracts_modifiers():
    assert split_field("Image|endswith") == ("Image", ("endswith",))
    assert split_field("CommandLine|contains|all") == ("CommandLine", ("contains", "all"))
    assert split_field("Image") == ("Image", ())


def test_unknown_modifier_is_rejected():
    with pytest.raises(ConversionError, match="unsupported field modifier"):
        split_field("Image|base64offset")


# ----------------------------------------------------------------- rendering


def test_contains_becomes_anchored_case_insensitive_pcre2():
    selection = Selection("selection", (("CommandLine|contains", [" -enc ", " -w hidden "]),))
    rendered = render_selection(selection)
    assert len(rendered) == 1
    assert 'type="pcre2"' in rendered[0]
    assert "win.eventdata.commandLine" in rendered[0]
    assert "(?i)" in rendered[0]
    # Values are regex-escaped on purpose (re.escape escapes spaces too), so the
    # expectation is built with the same escaping instead of hard-coding it.
    assert f".*{re.escape(' -enc ')}.*" in rendered[0]
    # Two values, one field: they must be alternated, because sibling fields AND.
    assert "|" in rendered[0]


def test_endswith_is_suffix_anchored():
    rendered = render_selection(Selection("selection", (("Image|endswith", r"\powershell.exe"),)))
    assert ".*\\\\powershell\\.exe$" in rendered[0]


def test_startswith_is_prefix_anchored():
    rendered = render_selection(Selection("selection", (("User|startswith", "svc_"),)))
    assert "^svc_.*" in rendered[0]


def test_all_modifier_produces_one_field_per_value():
    rendered = render_selection(
        Selection("selection", (("CommandLine|contains|all", ["alpha", "beta"]),))
    )
    assert len(rendered) == 2
    assert all("type=\"pcre2\"" in element for element in rendered)


def test_exact_value_is_plain_field():
    rendered = render_selection(Selection("selection", (("EventID", 4625),)))
    assert rendered == ['    <field name="win.system.eventID">4625</field>']


def test_multiple_exact_values_become_separate_fields():
    rendered = render_selection(Selection("selection", (("LogonType", [3, 8]),)))
    assert len(rendered) == 2


def test_special_characters_are_escaped():
    rendered = render_selection(
        Selection("selection", (("CommandLine|contains", "a<b & c>d"),))
    )
    assert "&lt;" in rendered[0]
    assert "&amp;" in rendered[0]
    assert "<b" not in rendered[0]


def test_regex_metacharacters_are_escaped():
    rendered = render_selection(
        Selection("selection", (("TargetFilename|endswith", "*\\Temp\\*.dll"),))
    )
    assert r"\\\*" in rendered[0] or r"\*" in rendered[0]
    # A literal dot must not stay as an unescaped regex wildcard.
    assert r"\." in rendered[0]


# ----------------------------------------------------------------- conversion


def test_single_selection_condition_produces_one_rule():
    rule = load_rule(FAILED_LOGON)
    converted = convert_rule(rule, rule_id=100000)
    assert len(converted) == 1
    assert converted[0].rule_id == 100000
    assert 'level="5"' in converted[0].xml  # low


def test_level_mapping_matches_policy():
    rule = load_rule(POWERSHELL)
    converted = convert_rule(rule, rule_id=100001)
    assert LEVEL_MAP["high"] == 11
    assert 'level="11"' in converted[0].xml


def test_one_of_them_produces_one_rule_per_selection():
    rule = load_rule(SCHTASKS)
    converted = convert_rule(rule, rule_id=100010)
    assert len(converted) == 2
    assert [item.rule_id for item in converted] == [100010, 100011]
    assert all("task_create" in item.xml or "task_change" in item.xml for item in converted)


def test_all_of_them_ands_selections():
    rule = make_rule(
        {
            "sel_a": {"Image|endswith": r"\cmd.exe"},
            "sel_b": {"CommandLine|contains": "/c"},
        },
        condition="all of them",
    )
    converted = convert_rule(rule, rule_id=100020)
    assert len(converted) == 1
    assert converted[0].xml.count("<field") == 2


def test_parent_sid_is_only_emitted_when_supplied():
    rule = load_rule(FAILED_LOGON)
    without = convert_rule(rule, rule_id=100000)[0].xml
    assert "<if_sid>" not in without
    with_parent = convert_rule(rule, rule_id=100000, parent_sid="60000")[0].xml
    assert "<if_sid>60000</if_sid>" in with_parent


def test_id_base_below_reserved_range_is_rejected():
    rules = [load_rule(FAILED_LOGON)]
    with pytest.raises(ConversionError, match="reserves rule IDs below 100000"):
        convert_rules(rules, id_base=1000)


def test_ids_are_allocated_sequentially_across_rules():
    rules, _ = load_rules([RULES_DIR])
    converted = convert_rules(rules, id_base=100000)
    ids = [item.rule_id for item in converted]
    assert ids == list(range(100000, 100000 + len(converted)))
    assert len(converted) == 4  # 2 single rules + 2 from '1 of them'


def test_generated_document_is_valid_xml():
    rules, _ = load_rules([RULES_DIR])
    converted = convert_rules(rules, id_base=100000)
    document = render_document(converted, description="test output")
    root = ElementTree.fromstring(document)
    assert root.tag == "group"
    assert len(root.findall("rule")) == len(converted)
    assert root.get("name").startswith("windows,sigma")


def test_comment_content_cannot_break_xml():
    rules, _ = load_rules([RULES_DIR])
    converted = convert_rules(rules, id_base=100000)
    document = render_document(converted, description="bad -- comment -- here")
    ElementTree.fromstring(document)  # must not raise


# ----------------------------------------------------------------- CLI


def test_cli_writes_xml(tmp_path: Path):
    output = tmp_path / "nested" / "wazuh.xml"
    exit_code = main([str(RULES_DIR), "-o", str(output), "--quiet"])
    assert exit_code == 0
    assert output.exists()
    root = ElementTree.fromstring(output.read_text(encoding="utf-8"))
    assert len(root.findall("rule")) == 4


def test_cli_reports_partial_failure_but_still_writes(tmp_path: Path):
    mixed = tmp_path / "rules"
    mixed.mkdir()
    (mixed / "good.yml").write_text(FAILED_LOGON.read_text(encoding="utf-8"), encoding="utf-8")
    (mixed / "bad.yml").write_text(
        "title: t\nid: x\nlogsource:\n  product: linux\ndetection:\n  s:\n    a: b\n"
        "  condition: s\n",
        encoding="utf-8",
    )
    output = tmp_path / "out.xml"
    exit_code = main([str(mixed), "-o", str(output), "--quiet"])
    assert exit_code == 1
    assert output.exists()


def test_cli_fails_when_nothing_converts(tmp_path: Path):
    only_bad = tmp_path / "bad"
    only_bad.mkdir()
    (only_bad / "bad.yml").write_text("title: [broken\n", encoding="utf-8")
    assert main([str(only_bad), "-o", str(tmp_path / "x.xml"), "--quiet"]) == 2


def test_cli_rejects_missing_path(tmp_path: Path):
    assert main([str(tmp_path / "nope"), "-o", str(tmp_path / "x.xml")]) == 2


def test_generated_pcre2_patterns_are_valid_regex():
    rules, _ = load_rules([RULES_DIR])
    converted = convert_rules(rules, id_base=100000)
    pattens = re.findall(r'type="pcre2">([^<]+)<', "\n".join(item.xml for item in converted))
    assert pattens
    for pattern in pattens:
        re.compile(pattern.replace("(?i)", ""))  # Python-compatible subset
