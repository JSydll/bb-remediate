"""Validate downstream cherry-picks and coordinate layer and product reviews.

Exercise recovery, concurrent changes, merge outcomes, and safe branch cleanup.
"""

import logging
from dataclasses import replace

import pytest
import yaml

from bb_remediate.workspace import Workspace
from tests.helpers import fake_git
from tests.helpers.environment import RECIPE, VULNERABILITY
from tests.helpers.layer_revision import RevisionCase, _enable_cherry_pick


@pytest.mark.case(id="DOWNSTREAM-REJECT-INVALID-CHERRY-PICK")
@pytest.mark.parametrize(
    ("invalid", "reason"),
    [
        ("missing", "incomplete approved evidence"),
        ("mismatched", "Commit changes do not match"),
        ("unsafe", "Reviewed paths must be unique files in the recipe directory"),
        ("off_branch", "not on the tracked upstream branch"),
    ],
)
def test_invalid_recipe_cherry_pick_evidence_never_publishes_layer_branch(
    revision_case: RevisionCase,
    caplog: pytest.LogCaptureFixture,
    invalid: str,
    reason: str,
) -> None:
    """Reject absent, mismatched and unavailable reviewed recipe commits."""
    case = revision_case
    root = case.workflow.workspace
    fake_git.prepare(case.source, "branch", "stable", case.base)
    record_path = case.workflow.records_dir / f"{RECIPE}-{VULNERABILITY}.yaml"
    record = yaml.safe_load(record_path.read_text(encoding="utf-8"))
    reviewed_path = {
        "mismatched": "other.bb",
        "unsafe": "../outside.bb",
    }.get(invalid, "demo.bb")
    record.update(
        strategy="recipe_version_update_cherrypick",
        cherry_pick_commit=case.target,
        cherry_pick_paths=[reviewed_path],
        cherry_pick_target_version="2.0",
    )
    if invalid == "missing":
        del record["cherry_pick_commit"]
    record_path.write_text(yaml.safe_dump(record), encoding="utf-8")
    fake_git.prepare(root, "add", "remediation-records")
    fake_git.prepare(root, "commit", "-qm", "Approve recipe cherry-pick")
    fake_git.prepare(root, "push", "-q", "origin", "main")
    upstream_branch = "stable" if invalid == "off_branch" else "main"
    case.workflow.configure(
        patching={
            "layer_setup": {"type": "submodules"},
            "upstream_layers": {
                "core": {
                    "writable": True,
                    "downstream_branch": "stable",
                    "upstream_branch": upstream_branch,
                }
            },
        }
    )
    case.bitbake.get_recipe_source_and_version.return_value = (
        case.layer / "demo.bb",
        "1.2",
    )
    caplog.set_level(logging.INFO)

    assert case.workflow.run("patch") == 1

    assert reason in caplog.text
    assert (
        fake_git.prepare(case.source, "branch", "--list", "bb-remediate/patch/*") == ""
    )
    assert (
        fake_git.prepare(
            case.workflow.workspace,
            f"--git-dir={case.product_remote}",
            "branch",
            "--list",
            "bb-remediate/patch/*",
        )
        == ""
    )
    assert not [
        pr
        for pr in case.workflow.pull_requests.created
        if pr.source_branch.startswith("bb-remediate/patch/")
    ]
    assert (
        fake_git.prepare(
            case.workflow.workspace,
            f"--git-dir={case.product_remote}",
            "rev-parse",
            "main:layers/core",
        )
        == case.base
    )
    case.bitbake.verify_recipe_versions.assert_not_called()
    case.bitbake.build.assert_not_called()


@pytest.mark.case(id="DOWNSTREAM-PUBLISH-APPROVED-CHERRY-PICK")
def test_downstream_cherry_pick_opens_layer_review_and_draft_product_review(
    revision_case: RevisionCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Validated layer changes are reviewed before their product pin."""
    case = revision_case
    backend = _enable_cherry_pick(case, monkeypatch)

    assert case.workflow.run("patch") == 0

    assert list(backend.reviews) == ["PR-1", "PR-2"]
    layer_review = backend.get_pull_request(case.layer, "PR-1")
    product_review = backend.get_pull_request(case.workflow.workspace, "PR-2")
    assert layer_review.state == "OPEN"
    assert layer_review.target_branch == "stable"
    assert not layer_review.draft
    assert product_review.source_branch == "bb-remediate/patch/layer/core"
    assert product_review.draft
    assert (
        fake_git.prepare(
            case.workflow.workspace,
            f"--git-dir={case.product_remote}",
            "rev-parse",
            f"{product_review.source_branch}:layers/core",
        )
        == layer_review.source_revision
    )
    assert case.bitbake.verify_recipe_versions.call_args.kwargs == {
        "expected_versions": {"demo": "2.0"}
    }
    case.bitbake.build.assert_called()
    case.bitbake.build_image.assert_called()


@pytest.mark.case(id="DOWNSTREAM-RESUME-OPEN-PR")
def test_pending_downstream_review_resumes_without_duplicate_publication(
    revision_case: RevisionCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rerunning while the layer review is open leaves the product draft."""
    case = revision_case
    backend = _enable_cherry_pick(case, monkeypatch)
    assert case.workflow.run("patch") == 0
    layer_before = backend.get_pull_request(case.layer, "PR-1")
    product_before = backend.get_pull_request(case.workflow.workspace, "PR-2")

    assert case.workflow.run("patch") == 0

    assert list(backend.reviews) == ["PR-1", "PR-2"]
    assert backend.get_pull_request(case.layer, "PR-1") == layer_before
    assert backend.get_pull_request(case.workflow.workspace, "PR-2") == product_before
    assert product_before.draft


@pytest.mark.case(id="DOWNSTREAM-REPIN-ON-MERGE")
@pytest.mark.parametrize("merge_style", ["merge", "squash", "rebase"])
def test_merged_downstream_review_repins_and_readies_product(
    revision_case: RevisionCase, monkeypatch: pytest.MonkeyPatch, merge_style: str
) -> None:
    """Revalidate the landed layer commit before marking the product ready."""
    case = revision_case
    backend = _enable_cherry_pick(case, monkeypatch)
    assert case.workflow.run("patch") == 0
    layer_review = backend.get_pull_request(case.layer, "PR-1")
    fake_git.prepare(case.source, "checkout", "-q", "stable")
    if merge_style == "merge":
        fake_git.prepare(
            case.source,
            "merge",
            "-q",
            "--no-ff",
            layer_review.source_branch,
            "-m",
            "Merge recipe",
        )
    elif merge_style == "squash":
        fake_git.prepare(
            case.source, "merge", "-q", "--squash", layer_review.source_branch
        )
        fake_git.prepare(case.source, "commit", "-qm", "Squash recipe")
    else:
        fake_git.prepare(
            case.source, "cherry-pick", "--no-commit", layer_review.source_revision
        )
        fake_git.prepare(case.source, "commit", "-qm", "Rebased recipe")
    landed = fake_git.prepare(case.source, "rev-parse", "HEAD")
    entry = backend.reviews["PR-1"]
    entry.review = replace(entry.review, state="MERGED", merged_revision=landed)
    case.bitbake.reset_mock()
    built_pins: list[str] = []

    def build_image(workspace: Workspace, image: str) -> bool:
        built_pins.append(
            fake_git.prepare(workspace.root, "rev-parse", "HEAD:layers/core")
        )
        return True

    case.bitbake.build_image.side_effect = build_image

    assert case.workflow.run("patch") == 0

    product_review = backend.get_pull_request(case.workflow.workspace, "PR-2")
    assert not product_review.draft
    assert (
        fake_git.prepare(
            case.workflow.workspace,
            f"--git-dir={case.product_remote}",
            "rev-parse",
            f"{product_review.source_branch}:layers/core",
        )
        == landed
    )
    case.bitbake.verify_recipe_versions.assert_called()
    case.bitbake.build.assert_called()
    case.bitbake.build_image.assert_called()
    assert landed in built_pins


@pytest.mark.case(id="DOWNSTREAM-KEEP-DRAFT-ON-CLOSE")
def test_closed_downstream_review_keeps_product_draft_unchanged(
    revision_case: RevisionCase,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A closed, unmerged layer review cannot advance its product draft."""
    case = revision_case
    backend = _enable_cherry_pick(case, monkeypatch)
    assert case.workflow.run("patch") == 0
    before = backend.get_pull_request(case.workflow.workspace, "PR-2")
    entry = backend.reviews["PR-1"]
    entry.review = replace(entry.review, state="CLOSED")
    case.bitbake.reset_mock()

    assert case.workflow.run("patch") == 1

    assert backend.get_pull_request(case.workflow.workspace, "PR-2") == before
    assert before.draft
    assert "closed without merging" in caplog.text
    case.bitbake.verify_recipe_versions.assert_not_called()
    case.bitbake.build_image.assert_not_called()


@pytest.mark.case(id="DOWNSTREAM-RECOVER-PUBLISHED-BRANCH")
def test_downstream_pr_creation_failure_recovers_published_layer_branch(
    revision_case: RevisionCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A later run recovers the published proposal instead of cherry-picking again."""
    case = revision_case
    backend = _enable_cherry_pick(case, monkeypatch)
    backend.creation_failures = 1

    assert case.workflow.run("patch") == 1

    branch = fake_git.prepare(case.source, "branch", "--list", "bb-remediate/patch/*")
    assert branch
    initial_head = fake_git.prepare(case.source, "rev-parse", branch)
    assert backend.reviews == {}
    assert (
        fake_git.prepare(
            case.workflow.workspace,
            f"--git-dir={case.product_remote}",
            "branch",
            "--list",
            "bb-remediate/patch/*",
        )
        == ""
    )

    assert case.workflow.run("patch") == 0

    assert fake_git.prepare(case.source, "rev-parse", branch) == initial_head
    layer_review = backend.get_pull_request(case.layer, "PR-1")
    product_review = backend.get_pull_request(case.workflow.workspace, "PR-2")
    assert layer_review.source_branch == branch
    assert layer_review.source_revision == initial_head
    assert product_review.draft


@pytest.mark.case(id="DOWNSTREAM-RECOVER-PUBLISHED-BRANCH")
def test_ambiguous_downstream_review_history_is_not_resumed(
    revision_case: RevisionCase,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Multiple matching downstream reviews require manual reconciliation."""
    case = revision_case
    backend = _enable_cherry_pick(case, monkeypatch)
    assert case.workflow.run("patch") == 0
    layer_review = backend.get_pull_request(case.layer, "PR-1")
    product_before = backend.get_pull_request(case.workflow.workspace, "PR-2")
    backend.create_pull_request(
        case.layer, layer_review.source_branch, "stable", "Duplicate", ""
    )

    assert case.workflow.run("patch") == 1

    assert "Ambiguous downstream pull-request history" in caplog.text
    assert backend.get_pull_request(case.workflow.workspace, "PR-2") == product_before
    assert backend.get_pull_request(case.layer, "PR-1") == layer_review


@pytest.mark.case(id="DOWNSTREAM-PRESERVE-CONCURRENT-CHANGES")
def test_changed_downstream_branch_does_not_update_product(
    revision_case: RevisionCase,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Reject a downstream proposal changed after the product draft opened."""
    case = revision_case
    backend = _enable_cherry_pick(case, monkeypatch)
    assert case.workflow.run("patch") == 0
    layer_review = backend.get_pull_request(case.layer, "PR-1")
    product_before = backend.get_pull_request(case.workflow.workspace, "PR-2")
    fake_git.prepare(case.source, "checkout", "-q", layer_review.source_branch)
    (case.source / "demo.bb").write_text("unreviewed change\n", encoding="utf-8")
    fake_git.prepare(case.source, "commit", "-qam", "Concurrent layer edit")
    changed_head = fake_git.prepare(case.source, "rev-parse", "HEAD")

    assert case.workflow.run("patch") == 1

    assert (
        fake_git.prepare(case.source, "rev-parse", layer_review.source_branch)
        == changed_head
    )
    assert backend.get_pull_request(case.workflow.workspace, "PR-2") == product_before
    assert product_before.draft
    assert "Downstream proposal differs from approved commit" in caplog.text


@pytest.mark.case(id="DOWNSTREAM-PRESERVE-CONCURRENT-CHANGES")
@pytest.mark.case(id="LAYER-REJECT-STALE-OR-UNADVERTISED-REVISION")
def test_changed_layer_setup_is_not_published_or_overwritten(
    revision_case: RevisionCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent setup changes stop publication without losing local edits."""
    case = revision_case
    backend = _enable_cherry_pick(case, monkeypatch)
    gitmodules = case.workflow.workspace / ".gitmodules"
    original = gitmodules.read_text(encoding="utf-8")
    changed = original.replace(
        str(case.source), str(case.source.parent / "other-layer")
    )
    assert changed != original

    def build_recipe(workspace: Workspace, recipe: str) -> bool:
        gitmodules.write_text(changed, encoding="utf-8")
        return True

    case.bitbake.build.side_effect = build_recipe

    assert case.workflow.run("patch") == 1

    assert gitmodules.read_text(encoding="utf-8") == changed
    assert (
        fake_git.prepare(case.source, "branch", "--list", "bb-remediate/patch/*") == ""
    )
    assert (
        fake_git.prepare(
            case.workflow.workspace,
            f"--git-dir={case.product_remote}",
            "branch",
            "--list",
            "bb-remediate/patch/*",
        )
        == ""
    )
    assert backend.reviews == {}
    case.bitbake.verify_recipe_versions.assert_called_once()
    case.bitbake.build.assert_called_once()


@pytest.mark.case(id="DOWNSTREAM-CLEANUP-AFTER-RECOVERY")
@pytest.mark.parametrize("recoverable", [True, False])
def test_downstream_cleanup_requires_recoverable_upstream_evidence(
    revision_case: RevisionCase,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    recoverable: bool,
) -> None:
    """Only delete the layer branch when the approved commit remains available."""
    case = revision_case
    backend = _enable_cherry_pick(case, monkeypatch)
    assert case.workflow.run("patch") == 0
    review = backend.get_pull_request(case.layer, "PR-1")
    fake_git.prepare(case.source, "checkout", "-q", "stable")
    fake_git.prepare(case.source, "merge", "-q", "--squash", review.source_branch)
    fake_git.prepare(case.source, "commit", "-qm", "Squash recipe")
    landed = fake_git.prepare(case.source, "rev-parse", "HEAD")
    if not recoverable:
        fake_git.prepare(case.source, "branch", "-D", "main")
    entry = backend.reviews["PR-1"]
    entry.review = replace(entry.review, state="MERGED", merged_revision=landed)

    assert case.workflow.run("patch") == (0 if recoverable else 1)

    product = backend.get_pull_request(case.workflow.workspace, "PR-2")
    assert not product.draft
    assert (
        fake_git.prepare(
            case.workflow.workspace,
            f"--git-dir={case.product_remote}",
            "rev-parse",
            f"{product.source_branch}:layers/core",
        )
        == landed
    )
    remaining = fake_git.prepare(case.source, "branch", "--list", review.source_branch)
    if recoverable:
        assert remaining == ""
        deleted_branch_review = backend.get_pull_request(case.layer, "PR-1")
        assert deleted_branch_review.source_revision == review.source_revision
        assert deleted_branch_review.merged_revision == landed
    else:
        assert remaining == review.source_branch
        assert (
            fake_git.prepare(case.source, "rev-parse", review.source_branch)
            == review.source_revision
        )
        assert "Approved upstream commit would be unavailable" in caplog.text
