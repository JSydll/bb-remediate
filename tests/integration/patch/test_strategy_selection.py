"""Select enabled no-fix strategies when VulnScout fixed-version evidence is unusable."""

from typing import Any
from unittest.mock import create_autospec

import pytest
import yaml

from bb_remediate import cli
from bb_remediate.adapters.vulnscout import worker_pool
from bb_remediate.adapters.vulnscout.agent import VulnScoutAgent
from bb_remediate.adapters.vulnscout.worker import (
    VulnScoutAssessmentResult,
    VulnScoutWorker,
)
from tests.helpers.environment import RECIPE, VULNERABILITY, WorkflowEnv


@pytest.mark.case(id="STRATEGY-NO-FIX-EVIDENCE")
@pytest.mark.parametrize(
    "evidence",
    [
        {},
        {
            "nvd": {
                "state": "available",
                "constraints_by_product": {"demo": {"fix": ["not a version"]}},
            }
        },
    ],
    ids=["missing", "invalid"],
)
@pytest.mark.parametrize(
    ("enabled", "expected"),
    [
        (["upstream_patch_backport", "custom_patch"], "upstream_patch_backport"),
        (["custom_patch"], "custom_patch"),
    ],
)
def test_missing_or_invalid_fixed_version_uses_enabled_no_fix_strategy(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
    evidence: dict[str, Any],
    enabled: list[str],
    expected: str,
) -> None:
    """Missing or unusable evidence does not invent a fixed version."""
    workflow.configure(patching={"strategies": enabled})
    worker = create_autospec(VulnScoutWorker, instance=True)
    worker.run_assessment.return_value = VulnScoutAssessmentResult(
        report={
            "results": [
                {"id": VULNERABILITY, "targets": [{"assessment_ids": ["assessment"]}]}
            ]
        },
        assessments={
            "assessment": {
                "vuln_id": VULNERABILITY,
                "status": "affected",
                "version_evidence": evidence,
            }
        },
        result_file=workflow.state_dir / "assessment.json",
    )
    monkeypatch.setattr(cli, "VulnScoutAgent", VulnScoutAgent)
    monkeypatch.setattr(worker_pool, "VulnScoutWorker", lambda *args, **kwargs: worker)

    assert workflow.run("assess") == 0

    branch = f"bb-remediate/assessment/{RECIPE}"
    assert workflow.pull_requests.branches() == [branch]
    record_path = f"remediation-records/{RECIPE}-{VULNERABILITY}.yaml"
    record = yaml.safe_load(workflow.git.remote_tree(branch)[record_path])
    assert record["first_fixed_version"] == ""
    assert record["strategy"] == expected
    worker.run_assessment.assert_called_once()
