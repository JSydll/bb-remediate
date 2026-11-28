"""Worker-side helpers for waiting on and querying VulnScout's private API."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import urlopen

_API_ROOT = "http://127.0.0.1:7275/api"


def wait_for_api(timeout: float) -> None:
    """Wait until VulnScout's local API responds.

    Args:
        timeout: Maximum number of seconds to wait for the API.

    Raises:
        TimeoutError: If the API does not become available before the deadline.
    """
    deadline = time.monotonic() + timeout
    last_error = "API has not reported completion"
    while time.monotonic() < deadline:
        try:
            with urlopen(f"{_API_ROOT}/version", timeout=2) as response:
                status = json.load(response)
            if isinstance(status, dict) and status.get("version"):
                return
            last_error = "API version response did not contain a version"
        except (OSError, URLError, TimeoutError, json.JSONDecodeError) as error:
            last_error = str(error)
        time.sleep(0.25)
    raise TimeoutError(f"VulnScout API did not become ready: {last_error}")


def assessment_ids(report: dict[str, Any]) -> list[str]:
    """Return unique assessment IDs from VulnScout's AI-assessment report.

    Args:
        report: Parsed JSON report emitted by VulnScout's AI-assessment CLI.

    Returns:
        Assessment IDs in report order, with duplicates removed.

    Raises:
        TypeError: If report result or target data has an invalid type.
        ValueError: If target assessment IDs are invalid.
    """
    results = report.get("results")
    if not isinstance(results, list):
        raise TypeError("VulnScout JSON report has no results list")

    ids: list[str] = []
    seen: set[str] = set()
    for result in results:
        if not isinstance(result, dict):
            raise TypeError("VulnScout report contains an invalid result")
        targets = result.get("targets", [])
        if not isinstance(targets, list):
            raise TypeError("VulnScout result targets must be a list")
        for target in targets:
            if not isinstance(target, dict):
                raise TypeError("VulnScout report contains an invalid target")
            target_ids = target.get("assessment_ids", [])
            if not isinstance(target_ids, list) or not all(
                isinstance(item, str) and item for item in target_ids
            ):
                raise ValueError("VulnScout target assessment_ids must be strings")
            for assessment_id in target_ids:
                if assessment_id not in seen:
                    ids.append(assessment_id)
                    seen.add(assessment_id)
    return ids


def collect_result(
    report: dict[str, Any],
    *,
    project: str,
    variant: str,
    api_root: str = _API_ROOT,
) -> dict[str, Any]:
    """Fetch every assessment referenced by a report from this worker's API.

    Args:
        report: Parsed JSON report emitted by VulnScout's AI-assessment CLI.
        project: Product name associated with the assessment job.
        variant: Product revision associated with the assessment job.
        api_root: Base URL of this worker's private VulnScout API.

    Returns:
        A JSON-compatible object containing scope, generation time, the
        original report, and fetched assessments keyed by ID.

    Raises:
        TypeError: If the report or an API response has an invalid type.
        ValueError: If report target data has invalid values.
        urllib.error.URLError: If an assessment request fails.
        TimeoutError: If an API request exceeds its timeout.
    """
    assessments: dict[str, Any] = {}
    for assessment_id in assessment_ids(report):
        url = f"{api_root}/assessments/{quote(assessment_id, safe='')}"
        with urlopen(url, timeout=30) as response:
            assessment = json.load(response)
        if not isinstance(assessment, dict):
            raise TypeError(
                f"VulnScout assessment {assessment_id} response is not an object"
            )
        assessments[assessment_id] = assessment

    return {
        "project": project,
        "variant": variant,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "report": report,
        "assessments": assessments,
    }


def write_result(result: dict[str, Any], output: Path) -> None:
    """Atomically persist an enriched result in the mounted results directory.

    Args:
        result: JSON-serializable enriched assessment result.
        output: Destination path in the mounted results directory.

    Raises:
        OSError: If the destination cannot be written or replaced.
        TypeError: If ``result`` cannot be serialized as JSON.
    """
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.",
        suffix=".tmp",
        dir=output.parent,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as result_file:
            os.fchmod(result_file.fileno(), 0o600)
            json.dump(result, result_file, indent=2)
            result_file.write("\n")
            result_file.flush()
            os.fsync(result_file.fileno())
        os.replace(temporary_name, output)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def _main() -> None:
    """Run the worker helper's wait or result-collection command."""
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    wait_parser = subparsers.add_parser("wait")
    wait_parser.add_argument("--timeout", type=float, default=60)
    collect_parser = subparsers.add_parser("collect")
    collect_parser.add_argument("--project", required=True)
    collect_parser.add_argument("--variant", required=True)
    collect_parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    if args.command == "wait":
        wait_for_api(args.timeout)
        return

    report = json.load(sys.stdin)
    if not isinstance(report, dict):
        raise TypeError("VulnScout JSON report must be an object")
    result = collect_result(
        report,
        project=args.project,
        variant=args.variant,
    )
    write_result(result, args.output)
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    _main()
