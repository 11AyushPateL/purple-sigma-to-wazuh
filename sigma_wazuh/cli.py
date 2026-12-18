"""Command line interface for the Sigma to Wazuh converter."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from xml.etree import ElementTree

from .convert import ConversionError, convert_rules, render_document
from .model import load_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigma2wazuh",
        description=(
            "Convert Sigma rules (Windows subset) into Wazuh XML. Unsupported features "
            "are reported instead of being silently dropped."
        ),
        epilog=(
            "Exit codes: 0 = every rule converted, 1 = some rules failed and were skipped, "
            "2 = nothing converted or input error."
        ),
    )
    parser.add_argument("rules", nargs="+", help="Sigma .yml files or directories.")
    parser.add_argument(
        "-o",
        "--output",
        default="out/wazuh_sigma.xml",
        help="Output XML path (default: out/wazuh_sigma.xml).",
    )
    parser.add_argument(
        "--id-base",
        type=int,
        default=100000,
        help="First local rule ID; Wazuh reserves anything below 100000 (default: 100000).",
    )
    parser.add_argument(
        "--parent-sid",
        default=None,
        help=(
            "Optional <if_sid> value to attach to every generated rule. Only use this when "
            "you have verified the parent rule in your own ruleset."
        ),
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress the console summary.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        rules, errors = load_rules(args.rules)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    for error in errors:
        print(f"skipped: {error}", file=sys.stderr)

    if not rules:
        print("error: no convertible Sigma rules were loaded", file=sys.stderr)
        return 2

    try:
        converted = convert_rules(rules, id_base=args.id_base, parent_sid=args.parent_sid)
    except ConversionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    document = render_document(
        converted,
        description=(
            f"Generated from {len(rules)} Sigma rule(s) by sigma2wazuh. "
            "Review before deployment."
        ),
    )

    # Refuse to emit XML that does not parse: a broken file fails silently in Wazuh.
    try:
        root = ElementTree.fromstring(document)
    except ElementTree.ParseError as exc:  # pragma: no cover - defensive
        print(f"error: generated XML is invalid ({exc})", file=sys.stderr)
        return 2

    output_path = Path(args.output)
    if output_path.parent and str(output_path.parent) not in {"", "."}:
        output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")

    if not args.quiet:
        declared = len(root.findall("rule"))
        print(f"sigma rules     : {len(rules)}")
        print(f"wazuh rules     : {declared}")
        print(f"id range        : {args.id_base}-{args.id_base + declared - 1}")
        print(f"parent sid      : {args.parent_sid or '(none - set before deploying)'}")
        print(f"written         : {output_path}")
        if errors:
            print(f"skipped rules   : {len(errors)}")

    return 1 if errors else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
