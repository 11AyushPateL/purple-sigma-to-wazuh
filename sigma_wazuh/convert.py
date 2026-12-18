"""Convert the supported Sigma subset into Wazuh XML rules.

Design constraints, stated because they bound what the output can be trusted to do:

* Wazuh has no ``<or>`` element. A Sigma condition of ``1 of them`` therefore
  becomes one Wazuh rule per selection, with adjacent IDs.
* Multiple ``<field>`` elements inside one rule are ANDed, which matches Sigma's
  implicit AND across different fields.
* ``contains``/``startswith``/``endswith`` are emitted as ``type="pcre2"`` with the
  anchors Wazuh needs. Wazuh matches the whole field value, so a plain
  ``<field>value</field>`` is an exact match only.
* ``<if_sid>`` is emitted only when a parent rule ID is supplied. Guessing Wazuh
  rule IDs from another ruleset would silently produce dead rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from xml.sax.saxutils import escape, quoteattr

from .model import SUPPORTED_MODIFIERS, Selection, SigmaError, SigmaRule

#: Sigma field name -> Wazuh/Windows decoder field path.
FIELD_MAP = {
    "image": "win.eventdata.image",
    "originalfilename": "win.eventdata.originalFileName",
    "commandline": "win.eventdata.commandLine",
    "parentimage": "win.eventdata.parentImage",
    "parentcommandline": "win.eventdata.parentCommandLine",
    "currentdirectory": "win.eventdata.currentDirectory",
    "user": "win.eventdata.targetUserName",
    "targetusername": "win.eventdata.targetUserName",
    "subjectusername": "win.eventdata.subjectUserName",
    "targetfilename": "win.eventdata.targetFileName",
    "destinationip": "win.eventdata.destinationIp",
    "destinationport": "win.eventdata.destinationPort",
    "sourceip": "win.eventdata.ipAddress",
    "logontype": "win.eventdata.logonType",
    "eventid": "win.system.eventID",
    "providername": "win.system.providerName",
    "channel": "win.system.channel",
    "computer": "win.system.computer",
}

#: Sigma level -> Wazuh level. 12+ is "high" in the default Wazuh severity scale.
LEVEL_MAP = {
    "informational": 3,
    "low": 5,
    "medium": 8,
    "high": 11,
    "critical": 14,
}

GROUP_SUFFIX = "windows,sigma,attack,"


class ConversionError(SigmaError):
    """Raised when a rule uses something the converter cannot express faithfully."""


@dataclass(frozen=True, slots=True)
class ConvertedRule:
    source_id: str
    title: str
    rule_id: int
    xml: str


def split_field(spec: str) -> tuple[str, tuple[str, ...]]:
    """Split ``CommandLine|contains|all`` into field name and modifiers."""
    parts = [part.strip() for part in spec.split("|")]
    name = parts[0]
    modifiers = tuple(part.lower() for part in parts[1:] if part.strip())
    unknown = [modifier for modifier in modifiers if modifier not in SUPPORTED_MODIFIERS]
    if unknown:
        raise ConversionError(
            f"unsupported field modifier(s) {unknown} on {spec!r} "
            f"(supported: {', '.join(SUPPORTED_MODIFIERS)})"
        )
    return name, modifiers


def map_field(name: str) -> str:
    key = re.sub(r"[^a-z0-9]", "", name.strip().lower())
    if key not in FIELD_MAP:
        raise ConversionError(
            f"no Wazuh field mapping for Sigma field {name!r}; add it to FIELD_MAP deliberately"
        )
    return FIELD_MAP[key]


def _values(value: object) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return [str(value)]


def _comment_safe(text: str) -> str:
    """XML comments may not contain '--'; sanitise before escaping."""
    return escape(str(text).replace("--", "-"))


def _pcre2_patterns(operator: str, values: list[str]) -> str:
    """Build one alternated pcre2 pattern, since sibling <field> elements are ANDed."""
    alternatives = []
    for value in values:
        escaped = re.escape(value)
        if operator == "contains":
            alternatives.append(f".*{escaped}.*")
        elif operator == "endswith":
            alternatives.append(f".*{escaped}$")
        elif operator == "startswith":
            alternatives.append(f"^{escaped}.*")
        else:  # exact via pcre2, used when multiple exact values are ORed together
            alternatives.append(f"^{escaped}$")
    return "(?i)" + "|".join(f"(?:{pattern})" for pattern in alternatives)


def render_selection(selection: Selection) -> list[str]:
    """Render one selection as Wazuh <field> elements (ANDed by the rule engine)."""
    elements: list[str] = []
    for spec, value in selection.items:
        field, modifiers = split_field(spec)
        field_path = map_field(field)
        values = _values(value)
        require_all = "all" in modifiers
        operators = [modifier for modifier in modifiers if modifier != "all"]

        if len(operators) > 1:
            raise ConversionError(
                f"{selection.name}: multiple comparison modifiers are not supported on {spec!r}"
            )

        if not modifiers:
            if require_all:
                raise ConversionError(f"{selection.name}: 'all' requires a comparison modifier")
            for single in values:
                elements.append(
                    f'    <field name={quoteattr(field_path)}>{escape(single)}</field>'
                )
            continue

        operator = operators[0]
        if require_all and len(values) > 1:
            for single in values:
                pattern = _pcre2_patterns(operator, [single])
                elements.append(
                    f'    <field name={quoteattr(field_path)} type="pcre2">'
                    f"{escape(pattern)}</field>"
                )
        else:
            pattern = _pcre2_patterns(operator, values)
            elements.append(
                f'    <field name={quoteattr(field_path)} type="pcre2">'
                f"{escape(pattern)}</field>"
            )
    return elements


def _rule_xml(
    rule: SigmaRule,
    *,
    rule_id: int,
    fields: list[str],
    parent_sid: str | None,
    suffix: str = "",
) -> str:
    level = LEVEL_MAP[rule.level]
    description = rule.title if not suffix else f"{rule.title} ({suffix})"
    lines = [
        f'  <rule id="{rule_id}" level="{level}">',
        f"    <description>{escape(description)}</description>",
    ]
    if parent_sid:
        lines.append(f"    <if_sid>{escape(parent_sid)}</if_sid>")
    lines.extend(fields)
    if rule.tags:
        lines.append(f"    <mitre>{escape(' '.join(rule.tags))}</mitre>")
    lines.append(
        f"    <!-- sigma: {_comment_safe(rule.id)} | level: {rule.level} | "
        f"source: {_comment_safe(rule.path.name)} -->"
    )
    lines.append("  </rule>")
    return "\n".join(lines)


def convert_rule(
    rule: SigmaRule,
    *,
    rule_id: int,
    parent_sid: str | None = None,
) -> list[ConvertedRule]:
    """Convert one Sigma rule into one or more Wazuh rules."""
    conditions = rule.condition

    if conditions == "1 of them":
        results: list[ConvertedRule] = []
        for offset, selection in enumerate(rule.selections):
            fields = render_selection(selection)
            xml = _rule_xml(
                rule,
                rule_id=rule_id + offset,
                fields=fields,
                parent_sid=parent_sid,
                suffix=selection.name,
            )
            results.append(
                ConvertedRule(
                    source_id=rule.id,
                    title=rule.title,
                    rule_id=rule_id + offset,
                    xml=xml,
                )
            )
        return results

    if conditions == "all of them":
        fields = []
        for selection in rule.selections:
            fields.extend(render_selection(selection))
        xml = _rule_xml(rule, rule_id=rule_id, fields=fields, parent_sid=parent_sid)
        return [ConvertedRule(rule.id, rule.title, rule_id, xml)]

    selection = rule.selection("selection")
    if selection is None:
        raise ConversionError(f"{rule.path.name}: condition 'selection' has no such selection")
    fields = render_selection(selection)
    xml = _rule_xml(rule, rule_id=rule_id, fields=fields, parent_sid=parent_sid)
    return [ConvertedRule(rule.id, rule.title, rule_id, xml)]


def convert_rules(
    rules: list[SigmaRule],
    *,
    id_base: int = 100000,
    parent_sid: str | None = None,
) -> list[ConvertedRule]:
    """Convert a batch, allocating sequential IDs from ``id_base``."""
    if id_base < 100000:
        raise ConversionError(
            "Wazuh reserves rule IDs below 100000 for the bundled ruleset; use 100000 or above"
        )

    converted: list[ConvertedRule] = []
    next_id = id_base
    for rule in rules:
        produced = convert_rule(rule, rule_id=next_id, parent_sid=parent_sid)
        converted.extend(produced)
        next_id += len(produced)
    return converted


def render_document(converted: list[ConvertedRule], *, description: str) -> str:
    body = "\n\n".join(item.xml for item in converted)
    return (
        f"<!-- {_comment_safe(description)} -->\n"
        f"<!-- WARNING: set <if_sid>/<if_group> to match your local decoder before deploying. -->\n"
        f'<group name="{GROUP_SUFFIX}">\n'
        f"{body}\n"
        f"</group>\n"
    )
