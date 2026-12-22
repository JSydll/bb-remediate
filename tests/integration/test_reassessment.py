"""Interplay of open assessment pull requests and patching."""

from unittest.mock import create_autospec

import pytest
import yaml
from environment import RECIPE, WorkflowEnv

from bb_remediate import cli
from bb_remediate.patching import UpstreamPatcher

CVE_APPROVED = "CVE-2025-0001"
CVE_NEW = "CVE-2025-0002"


def _approve_and_add_new_finding(workflow: WorkflowEnv) -> None:
    workflow.seed_record(vulnerability=CVE_APPROVED)
    workflow.write_sbom({RECIPE: ("1.2", [CVE_APPROVED, CVE_NEW])})


@pytest.mark.case(id="COORD-PENDING-ASSESSMENT-BLOCKS-PATCH")
def test_open_assessment_blocks_patching_of_the_same_recipe(
    workflow: WorkflowEnv,
) -> None:
    """A recipe is not patched while a review of its findings is pending."""
    _approve_and_add_new_finding(workflow)
    assert workflow.run("assess") == 0
    assert len(workflow.pull_requests.created) == 1

    assert workflow.run("patch") == 0

    assert workflow.code_patcher.patched == []
    assert len(workflow.pull_requests.created) == 1


@pytest.mark.case(id="COORD-MERGED-ASSESSMENT-RESUMES-PATCH")
def test_patching_resumes_once_the_assessment_is_merged(
    workflow: WorkflowEnv,
) -> None:
    """After review, the recipe is patched for all approved findings."""
    _approve_and_add_new_finding(workflow)
    assert workflow.run("assess") == 0
    assessment = workflow.pull_requests.created[0]
    workflow.merge_pull_request(assessment.identifier)
    workflow.seed_record(vulnerability=CVE_NEW)

    assert workflow.run("patch") == 0

    assert len(workflow.code_patcher.patched) == 1
    assert len(workflow.pull_requests.created) == 2


@pytest.mark.case(id="STRATEGY-REVIEW-ALTERNATIVE")
def test_failed_upstream_patch_requires_review_of_updated_strategy(
    workflow: WorkflowEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Propose the next strategy without applying it before review."""
    record_path = workflow.seed_record(strategy="upstream_patch_backport")
    upstream = create_autospec(UpstreamPatcher, instance=True)
    upstream.patch.return_value = False
    monkeypatch.setattr(cli, "OpenEmbeddedPatcher", lambda config: upstream)

    assert workflow.run("patch") == 1

    branch = f"bb-remediate/assessment/strategy/{RECIPE}"
    assert workflow.pull_requests.branches() == [branch]
    original = yaml.safe_load(workflow.git.remote_tree("main")[record_path])
    proposed_tree = workflow.git.remote_tree(branch)
    proposed = yaml.safe_load(proposed_tree[record_path])
    assert original["strategy"] == "upstream_patch_backport"
    assert proposed["strategy"] == "custom_patch"
    assert proposed["vulnerability_id"] == original["vulnerability_id"]
    assert proposed["summary"] == original["summary"]
    assert set(proposed_tree) == {record_path}
    assert workflow.code_patcher.patched == []
    assert f"bb-remediate/patch/{RECIPE}" not in workflow.git.pushed(workflow.workspace)

    assert workflow.run("patch") == 0
    assert workflow.code_patcher.patched == []
    assert upstream.patch.call_count == 1

    workflow.merge_pull_request("PR-1")
    assert workflow.run("patch") == 0
    assert [task.name for task, _ in workflow.code_patcher.patched] == [RECIPE]
    assert workflow.pull_requests.branches() == [f"bb-remediate/patch/{RECIPE}"]


@pytest.mark.case(id="STRATEGY-REVIEW-ALTERNATIVE")
def test_unrelated_package_proceeds_while_strategy_review_is_pending(
    workflow: WorkflowEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pending reassessment blocks its own package, not unrelated packages."""
    workflow.write_sbom(
        {
            "alpha": ("1.0", ["CVE-2025-1001"]),
            "beta": ("1.0", ["CVE-2025-1002"]),
        }
    )
    workflow.seed_record(
        recipe="alpha",
        vulnerability="CVE-2025-1001",
        version="1.0",
        severity="HIGH",
        strategy="upstream_patch_backport",
    )
    workflow.seed_record(
        recipe="beta",
        vulnerability="CVE-2025-1002",
        version="1.0",
        severity="MEDIUM",
    )
    upstream = create_autospec(UpstreamPatcher, instance=True)
    upstream.patch.return_value = False
    monkeypatch.setattr(cli, "OpenEmbeddedPatcher", lambda config: upstream)
    assert workflow.run("patch") == 1

    assert workflow.run("patch") == 0

    assert upstream.patch.call_count == 1
    assert [task.name for task, _ in workflow.code_patcher.patched] == ["beta"]
    assert set(workflow.pull_requests.branches()) == {
        "bb-remediate/assessment/strategy/alpha",
        "bb-remediate/patch/beta",
    }
