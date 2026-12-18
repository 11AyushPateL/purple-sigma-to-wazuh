"""Convert Sigma rules into Wazuh XML for a purple-team deployment loop."""

from __future__ import annotations

__version__ = "1.0.0"

from .convert import (
    FIELD_MAP,
    LEVEL_MAP,
    ConversionError,
    ConvertedRule,
    convert_rule,
    convert_rules,
    map_field,
    render_document,
    render_selection,
    split_field,
)
from .model import SigmaError, SigmaRule, load_rule, load_rules

__all__ = [
    "FIELD_MAP",
    "LEVEL_MAP",
    "ConversionError",
    "ConvertedRule",
    "SigmaError",
    "SigmaRule",
    "convert_rule",
    "convert_rules",
    "load_rule",
    "load_rules",
    "map_field",
    "render_document",
    "render_selection",
    "split_field",
    "__version__",
]
