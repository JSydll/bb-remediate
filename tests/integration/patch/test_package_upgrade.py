"""Propose review for unavailable package upgrades without claiming a verified fix."""

from typing import Any
from unittest.mock import create_autospec

import pytest
import yaml

from bb_remediate import cli
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from tests.helpers.environment import RECIPE, WorkflowEnv


@pytest.mark.case(id="STRATEGY-UNAVAILABLE-PACKAGE-UPGRADE")
@pytest.mark.parametrize(
    ("sbom_path", "reason"),
    [
        (None, "build_sbom_path is required"),
        ("build.spdx.json", "package_upgrade strategy is not implemented"),
    ],
)
def test_unavailable_upgrade_proposes_review_without_claiming_a_fix(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
    sbom_path: str | None,
    reason: str,
) -> None:
    """Unimplemented upgrades cannot publish or claim SBOM verification."""
    path = workflow.seed_record(strategy="package_upgrade")
    record = yaml.safe_load(workflow.git.remote_tree("main")[path])
    record["first_fixed_version"] = "2.0"
    workflow.git.advance_remote("main", {path: yaml.safe_dump(record)})
    config: dict[str, Any] = {
        "patching": {
            "strategies": ["package_upgrade", "upstream_patch_backport", "custom_patch"]
        }
    }
    if sbom_path is not None:
        config["build_sbom_path"] = sbom_path
    workflow.configure(**config)
    manager = create_autospec(LayerSetupManager, instance=True)
    monkeypatch.setattr(cli, "LayerSetupManager", lambda *args: manager)

    assert workflow.run("patch") == 1

    (review,) = workflow.pull_requests.created
    assert review.source_branch == f"bb-remediate/assessment/strategy/{RECIPE}"
    assert reason in review.body
    proposal = yaml.safe_load(workflow.git.remote_tree(review.source_branch)[path])
    assert proposal["strategy"] == "upstream_patch_backport"
    assert proposal["first_fixed_version"] == "2.0"
    assert workflow.code_patcher.patched == []
    assert workflow.devtool.mock_calls == []
    assert workflow.bitbake.builds == []
    assert "bb-remediate/patch/layer/core" not in workflow.git.remote_branches()
