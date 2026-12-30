#!/usr/bin/env python3
"""Validate and format Shadowrocket .list rule files in this repository."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import date
import ipaddress
from pathlib import Path
import re
import sys

RULE_TYPES: tuple[str, ...] = (
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "USER-AGENT",
    "URL-REGEX",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "PROCESS-NAME",
)
TYPE_ORDER: dict[str, int] = {rule_type: idx for idx, rule_type in enumerate(RULE_TYPES)}
COUNT_HEADER_KEYS: set[str] = set(RULE_TYPES) | {"TOTAL"}
DOMAIN_RULE_TYPES: set[str] = {"DOMAIN", "DOMAIN-SUFFIX"}
IP_RULE_TYPES: set[str] = {"IP-CIDR", "IP-CIDR6", "IP-ASN"}

DOMAIN_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
)
HEADER_KV_RE = re.compile(r"^#\s*([A-Z0-9-]+):\s*(.*)$")
KNOWN_POLICY_SUFFIX_RE = re.compile(
    r",(DIRECT|PROXY|REJECT|REJECT-TINYGIF|REJECT-DROP|REJECT-DICT|REJECT-ARRAY|FINAL)$",
    re.IGNORECASE,
)


def parse_rule_file(text: str) -> tuple[list[tuple[str, str | None, str | None]], list[tuple[int, str]]]:
    """Split a rule file into header entries and (line_no, rule_line) tuples.

    Each header entry is (raw_line, key_or_none, value_or_none).
    """
    lines = text.splitlines()
    header: list[tuple[str, str | None, str | None]] = []
    rules: list[tuple[int, str]] = []
    in_header = True

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if in_header:
            if not stripped:
                in_header = False
                continue
            if stripped.startswith("#"):
                match = HEADER_KV_RE.match(stripped)
                if match:
                    header.append((stripped, match.group(1), match.group(2)))
                else:
                    header.append((stripped, None, None))
                continue
            in_header = False

        if not stripped or stripped.startswith("#"):
            continue
        rules.append((line_no, raw_line))

    return header, rules


def validate_rule_line(
    line: str,
    line_no: int | None = None,
    *,
    allow_domain_uppercase: bool = False,
) -> tuple[str | None, list[str]]:
    """Validate a single Shadowrocket rule line without policy suffix.

    Returns (normalized_line_or_none, list_of_errors).
    """
    prefix = f"line {line_no}: " if line_no is not None else ""
    errors: list[str] = []

    if line != line.strip():
        errors.append(f"{prefix}unexpected leading/trailing whitespace: {line!r}")
    raw = line.strip()
    if not raw:
        return None, errors

    if "," not in raw:
        return None, [f"{prefix}invalid rule syntax (missing comma): {raw}"]

    rule_type, rest = raw.split(",", 1)
    if rule_type != rule_type.strip() or rule_type not in TYPE_ORDER:
        return None, [f"{prefix}unsupported rule type {rule_type!r} in {raw}"]

    if rule_type == "URL-REGEX":
        if not rest or rest != rest.strip():
            errors.append(f"{prefix}invalid URL-REGEX value: {raw}")
            return None, errors
        if KNOWN_POLICY_SUFFIX_RE.search(rest):
            errors.append(f"{prefix}policy suffix is not allowed in rule-set files: {raw}")
            return None, errors
        return f"{rule_type},{rest}", errors

    parts = rest.split(",")
    if len(parts) > 2:
        errors.append(f"{prefix}too many fields (policy suffix not allowed): {raw}")
        return None, errors

    value = parts[0]
    option = parts[1] if len(parts) == 2 else None

    if not value or value != value.strip():
        errors.append(f"{prefix}empty or padded rule value: {raw}")
        return None, errors

    if option is not None:
        if rule_type not in IP_RULE_TYPES:
            errors.append(
                f"{prefix}unexpected extra field {option!r} (policy suffix not allowed): {raw}"
            )
            return None, errors
        if option != "no-resolve":
            errors.append(
                f"{prefix}invalid option {option!r} for {rule_type} (only 'no-resolve' allowed): {raw}"
            )
            return None, errors

    normalized_value = value
    if rule_type in DOMAIN_RULE_TYPES:
        if value != value.lower():
            if not allow_domain_uppercase:
                errors.append(f"{prefix}domain must be lowercase: {raw}")
            normalized_value = value.lower()
        if not DOMAIN_RE.fullmatch(normalized_value):
            errors.append(f"{prefix}invalid domain format: {raw}")
            return None, errors
    elif rule_type == "IP-CIDR":
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            errors.append(f"{prefix}invalid IP-CIDR {value!r}: {exc}")
            return None, errors
    elif rule_type == "IP-CIDR6":
        try:
            ipaddress.IPv6Network(value, strict=False)
        except ValueError as exc:
            errors.append(f"{prefix}invalid IP-CIDR6 {value!r}: {exc}")
            return None, errors
    elif rule_type == "IP-ASN":
        if not value.isdigit() or int(value) <= 0:
            errors.append(f"{prefix}invalid IP-ASN {value!r} (expected positive integer)")
            return None, errors

    normalized = f"{rule_type},{normalized_value}"
    if option is not None:
        normalized = f"{normalized},{option}"
    return normalized, errors


def _sort_key(rule_line: str) -> tuple[int, str, str]:
    rule_type, rest = rule_line.split(",", 1)
    return (TYPE_ORDER[rule_type], rest.lower(), rule_line)


def _count_rules(rules: list[str]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for rule in rules:
        rule_type, _ = rule.split(",", 1)
        counts[rule_type] += 1
    return counts


def _build_count_header_lines(counts: Counter[str]) -> list[str]:
    lines = [f"# {rule_type}: {counts[rule_type]}" for rule_type in RULE_TYPES if counts[rule_type] > 0]
    lines.append(f"# TOTAL: {sum(counts.values())}")
    return lines


def format_rule_file(
    text: str,
    *,
    today: str | None = None,
    touch_date: bool = False,
) -> tuple[str, bool, list[str]]:
    """Normalize, deduplicate, sort, and rewrite rule counts in a .list file.

    Returns (formatted_text, rules_changed, errors).
    """
    header, raw_rules = parse_rule_file(text)
    errors: list[str] = []
    normalized_rules: list[str] = []

    for line_no, raw_line in raw_rules:
        norm, line_errors = validate_rule_line(raw_line, line_no, allow_domain_uppercase=True)
        errors.extend(line_errors)
        if norm is not None:
            normalized_rules.append(norm)

    if errors:
        return text, False, errors

    original_lines = [raw for _, raw in raw_rules]
    deduped_sorted = sorted(set(normalized_rules), key=_sort_key)
    rules_changed = deduped_sorted != original_lines

    counts = _count_rules(deduped_sorted)
    count_lines = _build_count_header_lines(counts)
    effective_date = today or date.today().isoformat()
    should_update_date = touch_date or rules_changed

    new_header: list[str] = []
    counts_inserted = False
    date_updated = False
    has_sources = any(key == "SOURCES" for _, key, _ in header)

    for raw_line, key, _value in header:
        if key in COUNT_HEADER_KEYS:
            if not counts_inserted:
                new_header.extend(count_lines)
                counts_inserted = True
            continue
        if key == "SOURCES" and not counts_inserted:
            new_header.extend(count_lines)
            counts_inserted = True
        if key == "UPDATED" and should_update_date:
            new_header.append(f"# UPDATED: {effective_date}")
            date_updated = True
            continue
        new_header.append(raw_line)

    if not counts_inserted:
        if has_sources:
            idx = next(i for i, line in enumerate(new_header) if line.startswith("# SOURCES:"))
            new_header[idx:idx] = count_lines
        else:
            new_header.extend(count_lines)

    if should_update_date and not date_updated:
        new_header.append(f"# UPDATED: {effective_date}")

    if deduped_sorted:
        body = "\n".join(new_header) + "\n\n" + "\n".join(deduped_sorted) + "\n"
    else:
        body = "\n".join(new_header) + "\n"
    return body, rules_changed, []


def check_file(path: Path) -> tuple[list[str], int]:
    """Validate a single rule file. Returns (errors, rule_count)."""
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")

    if "\r\n" in text:
        errors.append("file uses CRLF line endings; expected LF")
    if text and not text.endswith("\n"):
        errors.append("file must end with a trailing newline")

    header, raw_rules = parse_rule_file(text)
    header_map: dict[str, str] = {}
    for _, key, value in header:
        if key is not None and value is not None:
            if key in header_map:
                errors.append(f"duplicate header key: # {key}:")
            header_map[key] = value.strip()

    expected_name = path.stem
    if path.parent.name != expected_name:
        errors.append(
            f"directory name {path.parent.name!r} does not match file name {expected_name!r}"
        )
    if header_map.get("NAME") != expected_name:
        errors.append(
            f"header '# NAME:' ({header_map.get('NAME')!r}) does not match {expected_name!r}"
        )

    valid_rules: list[str] = []
    seen: dict[str, int] = {}
    for line_no, raw_line in raw_rules:
        norm, line_errors = validate_rule_line(raw_line, line_no)
        errors.extend(line_errors)
        if norm is not None:
            if norm in seen:
                errors.append(f"line {line_no}: duplicate rule {norm!r} (first seen at line {seen[norm]})")
            else:
                seen[norm] = line_no
            valid_rules.append(norm)

    expected_order = sorted(valid_rules, key=_sort_key)
    if valid_rules != expected_order:
        errors.append("rules are not sorted in canonical order (run with --fix)")

    counts = _count_rules(valid_rules)
    total = len(valid_rules)

    for rule_type in RULE_TYPES:
        actual = counts.get(rule_type, 0)
        header_val = header_map.get(rule_type)
        if actual > 0:
            if header_val is None:
                errors.append(f"missing header count '# {rule_type}: {actual}'")
            elif header_val != str(actual):
                errors.append(
                    f"header '# {rule_type}: {header_val}' does not match actual count {actual}"
                )
        elif header_val is not None:
            errors.append(f"stale header count '# {rule_type}: {header_val}' (actual count is 0)")

    total_header = header_map.get("TOTAL")
    if total_header is None:
        errors.append(f"missing header count '# TOTAL: {total}'")
    elif total_header != str(total):
        errors.append(f"header '# TOTAL: {total_header}' does not match actual count {total}")

    return errors, total


def find_rule_files(root: Path) -> list[Path]:
    rules_dir = root / "Rules"
    if not rules_dir.is_dir():
        return []
    return sorted(rules_dir.glob("*/*.list"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate and format Shadowrocket .list rule files."
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Deduplicate, sort rules, rewrite header counts, and update # UPDATED if rules changed.",
    )
    parser.add_argument(
        "--touch-date",
        action="store_true",
        help="Force updating # UPDATED to today's date (used with --fix).",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory.",
    )
    args = parser.parse_args(argv)

    if args.touch_date and not args.fix:
        parser.error("--touch-date requires --fix")

    files = find_rule_files(args.root)
    if not files:
        print(f"No rule files found under {args.root / 'Rules'}", file=sys.stderr)
        return 1

    has_error = False
    for path in files:
        rel_path = path.relative_to(args.root)
        if args.fix:
            original = path.read_text(encoding="utf-8")
            formatted, rules_changed, fmt_errors = format_rule_file(
                original, touch_date=args.touch_date
            )
            if fmt_errors:
                has_error = True
                print(f"FAIL {rel_path}")
                for err in fmt_errors:
                    print(f"  - {err}")
                continue
            if formatted != original:
                path.write_text(formatted, encoding="utf-8", newline="\n")
                reason = "rules updated" if rules_changed else ("date touched" if args.touch_date else "header/format updated")
                print(f"FIXED {rel_path} ({reason})")

        errors, count = check_file(path)
        if errors:
            has_error = True
            print(f"FAIL {rel_path} ({count} rules)")
            for err in errors:
                print(f"  - {err}")
        else:
            print(f"OK   {rel_path} ({count} rules)")

    return 1 if has_error else 0


if __name__ == "__main__":
    raise SystemExit(main())
