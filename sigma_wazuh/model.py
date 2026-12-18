"""Sigma rule loading for the Windows subset the converter supports.

Only what is needed is parsed, and anything unrecognised is reported rather than
ignored. A converter that silently drops half a rule produces false confidence in
a detection, which is worse than refusing to convert.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class SigmaError(ValueError):
    """Raised when a rule cannot be loaded."""


SUPPORTED_CONDITIONS = ("selection", "1 of them", "all of them")
SUPPORTED_MODIFIERS = ("contains", "startswith", "endswith", "all")
SUPPORTED_LEVELS = ("informational", "low", "medium", "high", "critical")

#: Sigma logsource constraints the converter knows how to handle.
SUPPORTED_PRODUCTS = ("windows",)
SUPPORTED_CATEGORIES = ("process_creation", "file_event", "network_connection", "registry_event")
SUPPORTED_SERVICES = ("security", "sysmon", "powershell")


@dataclass(frozen=True, slots=True)
class Selection:
    """One named selection: field specification -> value(s)."""

    name: str
    items: tuple[tuple[str, Any], ...]

    def as_dict(self) -> dict[str, Any]:
        return dict(self.items)


@dataclass(frozen=True, slots=True)
class SigmaRule:
    path: Path
    title: str
    id: str
    level: str = "medium"
    description: str = ""
    author: str = ""
    date: str = ""
    product: str = ""
    category: str = ""
    service: str = ""
    condition: str = "selection"
    selections: tuple[Selection, ...] = ()
    tags: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    falsepositives: tuple[str, ...] = ()
    extra: Mapping[str, Any] = field(default_factory=dict)

    def selection(self, name: str) -> Selection | None:
        for item in self.selections:
            if item.name == name:
                return item
        return None


def _require_mapping(value: Any, what: str, path: Path) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise SigmaError(f"{path.name}: {what} must be a mapping")
    return value


def _as_string_list(value: Any, what: str, path: Path) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise SigmaError(f"{path.name}: {what} must be a string or list of strings")


def load_rule(path: str | Path) -> SigmaRule:
    rule_path = Path(path)
    try:
        payload = yaml.safe_load(rule_path.read_text(encoding="utf-8-sig"))
    except yaml.YAMLError as exc:
        raise SigmaError(f"{rule_path.name}: invalid YAML ({exc})") from None

    data = _require_mapping(payload, "rule", rule_path)

    title = str(data.get("title", "")).strip()
    rule_id = str(data.get("id", "")).strip()
    if not title:
        raise SigmaError(f"{rule_path.name}: missing 'title'")
    if not rule_id:
        raise SigmaError(f"{rule_path.name}: missing 'id'")

    level = str(data.get("level", "medium")).strip().lower()
    if level not in SUPPORTED_LEVELS:
        raise SigmaError(
            f"{rule_path.name}: unsupported level {level!r} "
            f"(expected one of {', '.join(SUPPORTED_LEVELS)})"
        )

    logsource = _require_mapping(data.get("logsource") or {}, "logsource", rule_path)
    product = str(logsource.get("product", "")).strip().lower()
    category = str(logsource.get("category", "")).strip().lower()
    service = str(logsource.get("service", "")).strip().lower()
    if product and product not in SUPPORTED_PRODUCTS:
        raise SigmaError(
            f"{rule_path.name}: unsupported logsource product {product!r} "
            "(this converter targets Windows telemetry only)"
        )
    if category and category not in SUPPORTED_CATEGORIES:
        raise SigmaError(f"{rule_path.name}: unsupported logsource category {category!r}")
    if service and service not in SUPPORTED_SERVICES:
        raise SigmaError(f"{rule_path.name}: unsupported logsource service {service!r}")

    detection = _require_mapping(data.get("detection"), "detection", rule_path)
    condition = str(detection.get("condition", "selection")).strip()
    if condition not in SUPPORTED_CONDITIONS:
        raise SigmaError(
            f"{rule_path.name}: unsupported condition {condition!r} "
            f"(supported: {', '.join(SUPPORTED_CONDITIONS)})"
        )

    selections: list[Selection] = []
    for name, body in detection.items():
        if name == "condition":
            continue
        mapping = _require_mapping(body, f"selection {name!r}", rule_path)
        selections.append(Selection(name=name, items=tuple(mapping.items())))

    if not selections:
        raise SigmaError(f"{rule_path.name}: detection contains no selections")

    if condition in {"selection", "1 of them", "all of them"} and condition == "selection":
        if "selection" not in {selection.name for selection in selections}:
            raise SigmaError(
                f"{rule_path.name}: condition is 'selection' but no selection of that name exists"
            )

    return SigmaRule(
        path=rule_path,
        title=title,
        id=rule_id,
        level=level,
        description=str(data.get("description", "")).strip(),
        author=str(data.get("author", "")).strip(),
        date=str(data.get("date", "")).strip(),
        product=product,
        category=category,
        service=service,
        condition=condition,
        selections=tuple(selections),
        tags=_as_string_list(data.get("tags"), "tags", rule_path),
        references=_as_string_list(data.get("references"), "references", rule_path),
        falsepositives=_as_string_list(data.get("falsepositives"), "falsepositives", rule_path),
    )


def load_rules(paths: list[str | Path]) -> tuple[list[SigmaRule], list[str]]:
    """Load every rule in the given files/directories.

    Returns the rules that loaded plus one error string per rule that did not, so a
    single bad file cannot block a whole conversion run.
    """
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(p for p in path.iterdir() if p.suffix.lower() in {".yml", ".yaml"}))
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"rule path not found: {path}")

    rules: list[SigmaRule] = []
    errors: list[str] = []
    for file in files:
        try:
            rules.append(load_rule(file))
        except SigmaError as exc:
            errors.append(str(exc))
    return rules, errors
