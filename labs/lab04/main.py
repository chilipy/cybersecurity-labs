from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04 import api_client
from labs.lab04.analysis import build_report, extract_record
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def _validate_variant(variant: Any) -> int:
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not (1 <= variant <= 15)
    ):
        raise ValueError("VARIANT_NUMBER must be an integer between 1 and 15.")
    return variant


def load_response(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"Cannot read input file: {file_path}.") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON in input file: {file_path}.") from exc

    if not isinstance(data, dict):
        raise RuntimeError("Input JSON root must be an object.")

    return data


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nvd-cve-analyzer",
        description="Query NVD CVE API or local JSON and apply variant CVSS v3.1 rule.",
    )
    parser.add_argument(
        "--cve", required=True, help="CVE ID matching CVE-[0-9]{4}-[0-9]{4,}."
    )
    parser.add_argument(
        "--input", default=None, help="Optional path to local JSON file."
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        variant = _validate_variant(VARIANT_NUMBER)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if not CVE_PATTERN.fullmatch(args.cve):
        print(f"Invalid --cve identifier '{args.cve}'.", file=sys.stderr)
        return 2

    try:
        payload = (
            load_response(args.input)
            if args.input is not None
            else api_client.fetch_response(args.cve)
        )
        record = extract_record(payload, args.cve)
        report = build_report(record, args.cve, variant)
    except (RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
