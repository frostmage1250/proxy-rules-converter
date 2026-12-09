#!/usr/bin/env python3
"""Compile intermediate Mihomo domain and ipcidr text to deterministic MRS files.

This wrapper deliberately delegates the binary format to Mihomo's official
``convert-ruleset`` command. ``convert_rules.py`` writes domain text to
``build/mihomo/*.list`` and ipcidr text to ``build/mihomo/ipcidr/*.list``
(gitignored); only the ``.mrs`` files are published to ``dist/mihomo/``.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE_DIR = ROOT / "build" / "mihomo"
DEFAULT_OUTPUT_DIR = ROOT / "dist" / "mihomo"
EXTERNALLY_COMPILED_MRS = frozenset({"geolocation-cn.mrs"})


class MrsConversionError(RuntimeError):
    """Raised when Mihomo cannot compile a rule provider."""


@dataclass(frozen=True)
class RuleSet:
    source: Path
    destination: Path
    behavior: str


def discover_rule_sets(source_dir: Path, output_dir: Path) -> list[RuleSet]:
    """Map intermediate domain and ipcidr text files to same-named MRS outputs."""

    rule_sets = [
        RuleSet(
            source=source,
            destination=output_dir / (source.stem + ".mrs"),
            behavior="domain",
        )
        for source in sorted(source_dir.glob("*.list"))
    ]
    ipcidr_dir = source_dir / "ipcidr"
    if ipcidr_dir.is_dir():
        rule_sets.extend(
            RuleSet(
                source=source,
                destination=output_dir / (source.stem + ".mrs"),
                behavior="ipcidr",
            )
            for source in sorted(ipcidr_dir.glob("*.list"))
        )
    seen: set[Path] = set()
    for rule_set in rule_sets:
        if rule_set.destination in seen:
            raise MrsConversionError(
                f"Duplicate MRS output name: {rule_set.destination.name}"
            )
        seen.add(rule_set.destination)
    return rule_sets


def resolve_mihomo(explicit: Path | None) -> Path:
    candidate = str(explicit) if explicit else os.environ.get("MIHOMO_BIN")
    resolved = candidate or shutil.which("mihomo")
    if not resolved:
        raise MrsConversionError(
            "Mihomo executable not found; pass --mihomo, set MIHOMO_BIN, or add mihomo to PATH"
        )
    path = Path(resolved).resolve()
    if not path.is_file():
        raise MrsConversionError(f"Mihomo executable does not exist: {path}")
    return path


def compile_rule_set(mihomo: Path, rule_set: RuleSet, destination: Path) -> None:
    result = subprocess.run(
        [
            str(mihomo),
            "convert-ruleset",
            rule_set.behavior,
            "text",
            str(rule_set.source),
            str(destination),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        raise MrsConversionError(
            f"Mihomo failed to compile {rule_set.source.name}: {details or 'unknown error'}"
        )
    if not destination.is_file() or destination.stat().st_size == 0:
        raise MrsConversionError(
            f"Mihomo did not create a valid output for {rule_set.source.name}"
        )


def convert_all(
    mihomo: Path, source_dir: Path, output_dir: Path, check: bool
) -> tuple[list[str], list[str]]:
    domain_rule_sets = discover_rule_sets(source_dir, output_dir)
    if not domain_rule_sets:
        raise MrsConversionError(f"No .list rule providers found in {source_dir}")
    changed: list[str] = []
    output_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="mrs-", dir=output_dir) as temp_name:
        temp_dir = Path(temp_name)
        rule_sets = domain_rule_sets
        expected = {rule_set.destination for rule_set in rule_sets}
        stale = sorted(
            path.name
            for path in output_dir.glob("*.mrs")
            if path not in expected and path.name not in EXTERNALLY_COMPILED_MRS
        )
        for rule_set in rule_sets:
            candidate = temp_dir / rule_set.destination.name
            compile_rule_set(mihomo, rule_set, candidate)
            old = (
                rule_set.destination.read_bytes()
                if rule_set.destination.exists()
                else None
            )
            if old != candidate.read_bytes():
                changed.append(rule_set.destination.name)
                if not check:
                    os.replace(candidate, rule_set.destination)

    if not check:
        for name in stale:
            (output_dir / name).unlink()
    return changed, stale


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mihomo", type=Path, help="Path to the official Mihomo executable")
    parser.add_argument("--source-dir", type=Path, default=DEFAULT_SOURCE_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero when MRS files differ; do not write them.",
    )
    args = parser.parse_args(argv)

    try:
        mihomo = resolve_mihomo(args.mihomo)
        source_dir = args.source_dir.resolve()
        output_dir = args.output_dir.resolve()
        changed, stale = convert_all(mihomo, source_dir, output_dir, args.check)
        if args.check and (changed or stale):
            print("Generated MRS files are out of date:", file=sys.stderr)
            for name in changed:
                print(f"  changed: {name}", file=sys.stderr)
            for name in stale:
                print(f"  stale: {name}", file=sys.stderr)
            return 1
        verb = "checked" if args.check else "generated"
        print(
            f"MRS files {verb}: "
            f"{len(discover_rule_sets(source_dir, output_dir))}; "
            f"changed {len(changed)}, removed {len(stale)} stale files."
        )
        return 0
    except (MrsConversionError, OSError) as exc:
        print(f"MRS conversion failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
