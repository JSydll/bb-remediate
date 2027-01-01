"""Exercise assessment publication, deduplication, and failure recovery.

Validate input and workspace safeguards before changes reach a remote.
"""

from pathlib import Path

import pytest
import yaml

from bb_remediate import cli
from bb_remediate.adapters.upstream.layer_history import (
    FixCandidate,
    FixCandidateConfidence,
    FixCandidateKind,
    LayerImpact,
)
from bb_remediate.assessment.remediation_records import package_record_from_payload
from bb_remediate.patching.patcher_config import PatcherStrategy
from tests.helpers.environment import RECIPE, VULNERABILITY, WorkflowEnv
from tests.helpers.fake_layer_history import FakeLayerHistory, FakeLayerSetupManager

ASSESSMENT_PREFIX = "bb-remediate/assessment/"
ASSESSMENT_BRANCH_PREFIX = "bb-remediate/assessment/"


def _assert_no_patching_or_build(workflow: WorkflowEnv) -> None:
    assert workflow.code_patcher.patched == []
    assert workflow.bitbake.builds == []
    assert workflow.agent_cli.mock_calls == []
    assert workflow.devtool.mock_calls == []


def _two_recipes(workflow: WorkflowEnv) -> None:
    workflow.write_sbom(
        {
            "alpha": ("1.0", ["CVE-2025-1001"]),
            "beta": ("2.0", ["CVE-2025-1002", "CVE-2025-1003"]),
        }
    )


def _enable_layer_assessment(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
    history: FakeLayerHistory,
) -> FakeLayerSetupManager:
    manager = FakeLayerSetupManager()
    monkeypatch.setattr(cli, "LayerSetupManager", lambda *_args: manager)
    monkeypatch.setattr(cli, "LayerHistory", lambda *_args: history)
    workflow.configure(
        patching={
            "upstream_layers": {
                "core": {
                    "writable": True,
                    "upstream_branch": "main",
                }
            }
        }
    )
    return manager


def _assert_layer_and_package_records(
    workflow: WorkflowEnv,
) -> tuple[dict[str, object], dict[str, object]]:
    layer_branch = next(
        pull_request.source_branch
        for pull_request in workflow.pull_requests.created
        if pull_request.title.startswith("Layer assessment proposal")
    )
    package_branch = next(
        pull_request.source_branch
        for pull_request in workflow.pull_requests.created
        if pull_request.title == f"Assessment proposal for {RECIPE}"
    )
    layer_tree = workflow.git.remote_tree(layer_branch)
    package_tree = workflow.git.remote_tree(package_branch)
    return (
        yaml.safe_load(layer_tree["remediation-records/layer-core.yaml"]),
        yaml.safe_load(
            package_tree[f"remediation-records/{RECIPE}-{VULNERABILITY}.yaml"]
        ),
    )


@pytest.mark.case(id="ASSESS-PUBLISH-FINDING")
def test_assess_publishes_record_and_pull_request(workflow: WorkflowEnv) -> None:
    """``assess`` persists a record and opens one assessment pull request."""
    assert workflow.run("assess") == 0

    assert [task.name for task in workflow.assessor.assessed] == [RECIPE]
    assert list(workflow.assessor.assessed[0].records) == [VULNERABILITY]

    record_path = workflow.records_dir / f"{RECIPE}-{VULNERABILITY}.yaml"
    payload = yaml.safe_load(record_path.read_text(encoding="utf-8"))
    record = package_record_from_payload(payload, record_path)
    assert record.assessment_status == "affected"
    assert record.strategy == "custom_patch"
    assert "source_path" not in payload

    (pull_request,) = workflow.pull_requests.created
    assert pull_request.source_branch == f"{ASSESSMENT_BRANCH_PREFIX}{RECIPE}"
    assert pull_request.target_branch == "main"
    assert pull_request.title == f"Assessment proposal for {RECIPE}"
    assert VULNERABILITY in pull_request.body

    git = workflow.git
    assert git.events.index(
        ("create_branch", pull_request.source_branch, "origin/main")
    ) < (git.events.index(("push_branch", pull_request.source_branch)))
    assert pull_request.source_branch in git.pushed(workflow.workspace)
    _assert_no_patching_or_build(workflow)


@pytest.mark.case(id="ASSESS-RERUN-IDEMPOTENT")
def test_assess_rerun_does_not_open_duplicate_pull_requests(
    workflow: WorkflowEnv,
) -> None:
    """CI reruns on an unchanged SBOM leave the open assessment untouched."""
    assert workflow.run("assess") == 0
    assert workflow.run("assess") == 0

    assert len(workflow.assessor.assessed) == 1
    assert len(workflow.pull_requests.created) == 1


@pytest.mark.case(id="ASSESS-SEPARATE-RECIPE-PR")
def test_assess_opens_independent_pull_requests_per_recipe(
    workflow: WorkflowEnv,
) -> None:
    """Every recipe gets its own assessment branch and pull request."""
    _two_recipes(workflow)

    assert workflow.run("assess") == 0

    assert sorted(workflow.pull_requests.branches()) == [
        f"{ASSESSMENT_PREFIX}alpha",
        f"{ASSESSMENT_PREFIX}beta",
    ]
    assert workflow.git.pushed(workflow.workspace) == set(
        workflow.pull_requests.branches()
    )
    expected = {
        "alpha": {"remediation-records/alpha-CVE-2025-1001.yaml"},
        "beta": {
            "remediation-records/beta-CVE-2025-1002.yaml",
            "remediation-records/beta-CVE-2025-1003.yaml",
        },
    }
    for recipe, paths in expected.items():
        tree = workflow.git.remote_tree(f"{ASSESSMENT_PREFIX}{recipe}")
        assert paths <= tree.keys()
        assert not (set(tree) - paths)


@pytest.mark.case(id="ASSESS-SKIP-RECORDED-FINDING")
def test_assess_skips_findings_already_recorded_on_main(
    workflow: WorkflowEnv,
) -> None:
    """Only findings without a merged or proposed record are assessed."""
    _two_recipes(workflow)
    workflow.seed_record(recipe="alpha", vulnerability="CVE-2025-1001", version="1.0")

    assert workflow.run("assess") == 0

    assert [task.name for task in workflow.assessor.assessed] == ["beta"]
    assert workflow.pull_requests.branches() == [f"{ASSESSMENT_PREFIX}beta"]


@pytest.mark.case(id="ASSESS-NEW-FINDING-EXISTING-RECIPE")
def test_assess_assesses_a_new_finding_of_an_already_assessed_recipe(
    workflow: WorkflowEnv,
) -> None:
    """A finding added to the SBOM later is assessed on its own."""
    workflow.seed_record()
    workflow.write_sbom({RECIPE: ("1.2", [VULNERABILITY, "CVE-2025-0002"])})

    assert workflow.run("assess") == 0

    (task,) = workflow.assessor.assessed
    assert list(task.records) == ["CVE-2025-0002"]


@pytest.mark.case(id="ASSESS-ATOMIC-FAILURE")
def test_assess_publishes_nothing_when_one_assessment_fails(
    workflow: WorkflowEnv,
) -> None:
    """A failing agent run aborts before any branch or pull request exists."""
    _two_recipes(workflow)
    workflow.assessor.failing.add("beta")

    assert workflow.run("assess") == 1

    assert workflow.pull_requests.created == []
    assert workflow.git.pushed(workflow.workspace) == set()


@pytest.mark.case(id="ASSESS-MISSING-SBOM")
def test_assess_fails_on_missing_sbom(workflow: WorkflowEnv) -> None:
    """A missing SBOM is a configuration error without side effects."""
    workflow.config_path.with_name("sbom.spdx.json").unlink()

    assert workflow.run("assess") == 1

    assert workflow.assessor.assessed == []
    assert workflow.pull_requests.created == []


@pytest.mark.case(id="ASSESS-REMOTE-UNAVAILABLE")
def test_assess_fails_when_main_cannot_be_fetched(workflow: WorkflowEnv) -> None:
    """An unreachable remote aborts assessment before the agent runs."""
    workflow.git.fail("fetch_ref", "main", times=10)

    assert workflow.run("assess") == 1

    assert workflow.assessor.assessed == []
    assert workflow.pull_requests.created == []


@pytest.mark.case(id="ASSESS-DIRTY-WORKSPACE")
def test_assess_refuses_a_dirty_workspace(workflow: WorkflowEnv) -> None:
    """Uncommitted changes in a workspace are never touched."""
    (workflow.workspace / "local-change.txt").write_text("wip", encoding="utf-8")

    assert workflow.run("assess") == 1

    assert workflow.assessor.assessed == []
    assert workflow.git.pushed(workflow.workspace) == set()


@pytest.mark.case(id="ASSESS-PR-CREATION-FAILURE")
def test_assess_fails_when_pull_request_cannot_be_opened(
    workflow: WorkflowEnv,
) -> None:
    """A rejected pull-request creation fails the run."""
    workflow.pull_requests.creation_failures = 1

    assert workflow.run("assess") == 1

    assert workflow.pull_requests.created == []


@pytest.mark.case(id="ASSESS-LAYER-CHERRY-PICK")
def test_assess_discovers_cherry_pick_and_publishes_layer_audit(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reviewed version bump populates package and layer assessment records."""
    workflow.assessor.strategy = PatcherStrategy.RECIPE_CHERRY_PICK
    candidate = FixCandidate(
        commit="c" * 40,
        target_version="9.9",
        paths=(Path("recipes/demo/demo_9.9.bb"),),
        kind=FixCandidateKind.VERSION_BUMP,
        signals=("message:CVE-2025-0001",),
        confidence=FixCandidateConfidence.HIGH,
    )
    history = FakeLayerHistory(
        workflow.workspace,
        versions={RECIPE: "9.9"},
        candidates={RECIPE: [candidate]},
        impact=LayerImpact(
            1,
            (Path("recipes/demo/demo_9.9.bb"),),
            1,
            (RECIPE,),
            (),
            (),
            10,
        ),
    )
    manager = _enable_layer_assessment(workflow, monkeypatch, history)

    assert workflow.run("assess") == 0

    layer, package = _assert_layer_and_package_records(workflow)
    assert package["strategy"] == "recipe_version_update_cherrypick"
    assert package["cherry_pick_commit"] == candidate.commit
    assert package["cherry_pick_paths"] == ["recipes/demo/demo_9.9.bb"]
    assert layer["affected_vulnerabilities"] == [VULNERABILITY]
    assert "1 of 1 deployed recipes change" in layer["side_effects"]
    assert manager.synchronized
    assert {pr.title for pr in workflow.pull_requests.created} == {
        f"Assessment proposal for {RECIPE}",
        "Layer assessment proposal for core",
    }


@pytest.mark.case(id="ASSESS-LAYER-REVISION")
def test_assess_recommends_layer_revision_for_tip_coverage(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A fixing tip selects a layer update when no cherry-pick exists."""
    workflow.assessor.strategy = PatcherStrategy.LAYER_REVISION_UPDATE
    history = FakeLayerHistory(
        workflow.workspace,
        versions={RECIPE: "9.9"},
        impact=LayerImpact(
            2,
            (Path("recipes/demo/demo.inc"), Path("classes/common.bbclass")),
            1,
            (RECIPE,),
            (Path("classes/common.bbclass"),),
            (),
            10,
        ),
    )
    _enable_layer_assessment(workflow, monkeypatch, history)

    assert workflow.run("assess") == 0

    layer, package = _assert_layer_and_package_records(workflow)
    assert package["strategy"] == "layer_revision_update"
    assert layer["affected_vulnerabilities"] == [VULNERABILITY]
    assert "classes/common.bbclass" in layer["side_effects"]


@pytest.mark.case(id="ASSESS-LAYER-NO-FIX")
def test_assess_persists_no_fix_layer_audit(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No upstream fix falls through while retaining an empty-coverage audit."""
    workflow.assessor.strategy = PatcherStrategy.RECIPE_CHERRY_PICK
    history = FakeLayerHistory(
        workflow.workspace,
        versions={RECIPE: "8.0"},
        impact=LayerImpact(3, (Path("README"),), 1, (), (), (), 0),
    )
    _enable_layer_assessment(workflow, monkeypatch, history)

    assert workflow.run("assess") == 0

    layer, package = _assert_layer_and_package_records(workflow)
    assert package["strategy"] == "package_upgrade"
    assert layer["affected_vulnerabilities"] == []
    assert "full layer revision update is not recommended" in layer["rationale"]


@pytest.mark.known_gap
@pytest.mark.case(id="ASSESS-RECOVER-PR-CREATION")
def test_assess_rerun_opens_pull_request_after_transient_failure(
    workflow: WorkflowEnv,
) -> None:
    """Retry a PR for a pushed branch, currently treated as already proposed."""
    workflow.pull_requests.creation_failures = 1
    assert workflow.run("assess") == 1

    assert workflow.run("assess") == 0

    assert workflow.pull_requests.branches() == [f"{ASSESSMENT_PREFIX}{RECIPE}"]
