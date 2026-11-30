"""Unified E2E test runner for FocusForge (Tiers 1-4).

Usage:
    python tests/e2e/run_e2e.py --tier all --collect-only
    python tests/e2e/run_e2e.py --tier 1 --json
    python tests/e2e/run_e2e.py --tier all --json-out results.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

E2E_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = E2E_DIR.parents[1]

TIER_MARKERS: dict[str, str] = {
    "1": "tier1",
    "2": "tier2",
    "3": "tier3",
    "4": "tier4",
    "all": "tier1 or tier2 or tier3 or tier4",
}

_COLLECTED_COUNT_RE = re.compile(r"(\d+)\s+tests?\s+collected")
_NODEID_LINE_RE = re.compile(r"^[\w./\\-]+::[\w\[\]-]+$")


def _parse_junit_xml(xml_path: Path) -> dict[str, Any]:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    suites = root.findall(".//testsuite") if root.tag == "testsuites" else [root]

    tests = 0
    failures = 0
    errors = 0
    skipped = 0
    duration = 0.0
    for suite in suites:
        tests += int(suite.attrib.get("tests", 0))
        failures += int(suite.attrib.get("failures", 0))
        errors += int(suite.attrib.get("errors", 0))
        skipped += int(suite.attrib.get("skipped", 0))
        duration += float(suite.attrib.get("time", 0.0))

    passed = max(0, tests - failures - errors - skipped)
    return {
        "collected": tests,
        "passed": passed,
        "failed": failures,
        "errors": errors,
        "skipped": skipped,
        "duration_seconds": round(duration, 4),
    }


def _parse_collect_only_output(stdout: str) -> tuple[int, list[str]]:
    nodeids: list[str] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if "::" in line and not line.startswith("=") and _NODEID_LINE_RE.match(line):
            nodeids.append(line)

    match = _COLLECTED_COUNT_RE.search(stdout)
    if match:
        count = int(match.group(1))
    else:
        count = len(nodeids)
    return count, nodeids


def build_pytest_command(
    tier: str,
    collect_only: bool,
    junit_xml: Path | None,
    extra_args: list[str],
) -> list[str]:
    cmd = [sys.executable, "-m", "pytest", str(E2E_DIR), "-m", TIER_MARKERS[tier]]
    if collect_only:
        cmd.extend(["--collect-only", "-q"])
    elif junit_xml is not None:
        cmd.append(f"--junitxml={junit_xml}")
    cmd.extend(extra_args)
    return cmd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run FocusForge 4-tier E2E test suite.")
    parser.add_argument(
        "--tier",
        choices=["1", "2", "3", "4", "all"],
        default="all",
        help="Which E2E tier to execute or collect (default: all).",
    )
    parser.add_argument(
        "--collect-only",
        action="store_true",
        help="Only collect tests without executing them.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary to stdout.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write machine-readable JSON summary to a file.",
    )
    args, extra_args = parser.parse_known_args(argv)

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{PROJECT_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(PROJECT_ROOT)
    )

    summary: dict[str, Any] = {
        "tier": args.tier,
        "marker_expr": TIER_MARKERS[args.tier],
        "collect_only": bool(args.collect_only),
        "project_root": str(PROJECT_ROOT),
        "collected": 0,
        "passed": 0,
        "failed": 0,
        "errors": 0,
        "skipped": 0,
        "duration_seconds": 0.0,
        "exit_code": 1,
    }

    with tempfile.TemporaryDirectory(prefix="focusforge_e2e_") as tmp_dir:
        junit_xml = None if args.collect_only else Path(tmp_dir) / "junit.xml"
        cmd = build_pytest_command(
            tier=args.tier,
            collect_only=args.collect_only,
            junit_xml=junit_xml,
            extra_args=extra_args,
        )

        capture = bool(args.json or args.json_out or args.collect_only)
        proc = subprocess.run(
            cmd,
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=capture,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

        exit_code = proc.returncode
        if args.collect_only:
            count, nodeids = _parse_collect_only_output(proc.stdout or "")
            summary["collected"] = count
            summary["nodeids"] = nodeids
            if exit_code == 0 and count == 0:
                exit_code = 5
        else:
            if junit_xml is not None and junit_xml.exists():
                parsed = _parse_junit_xml(junit_xml)
                summary.update(parsed)
            elif proc.stdout:
                count, _ = _parse_collect_only_output(proc.stdout)
                summary["collected"] = count
            if exit_code == 0 and summary["collected"] == 0:
                exit_code = 5

        summary["exit_code"] = exit_code

        if not args.json and capture:
            if proc.stdout:
                sys.stdout.write(proc.stdout)
            if proc.stderr:
                sys.stderr.write(proc.stderr)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    if args.json:
        if exit_code != 0 and proc.stderr:
            summary["stderr"] = proc.stderr.strip()
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
