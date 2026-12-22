"""Layer revision workflow with isolated local Git repositories."""

import json
import logging
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from unittest.mock import Mock, create_autospec

import pytest
import yaml
from environment import RECIPE, VULNERABILITY, WorkflowEnv
from local_pull_requests import LocalPullRequests

from bb_remediate import cli
from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.workspace import Workspace


def _git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=path, check=True, capture_output=True, text=True
    ).stdout.strip()


@dataclass
class RevisionCase:
    workflow: WorkflowEnv
    product_remote: Path
    layer: Path
    source: Path
    base: str
    target: str
    bitbake: Mock
    setup_type: str
    setup_path: str


def _remote_git(case: RevisionCase, *args: str) -> str:
    return _git(case.workflow.workspace, f"--git-dir={case.product_remote}", *args)


@pytest.fixture
def revision_case(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> RevisionCase:
    """Create local product and layer remotes with a reviewed revision."""
    root = workflow.workspace
    parent = root.parent
    source = parent / "layer-source"
    source.mkdir()
    _git(source, "init", "-q", "--initial-branch=main")
    _git(source, "config", "user.email", "test@example.com")
    _git(source, "config", "user.name", "Integration Test")
    (source / "demo.bb").write_text("version 1.2\n", encoding="utf-8")
    _git(source, "add", "demo.bb")
    _git(source, "commit", "-qm", "Initial recipe")
    base = _git(source, "rev-parse", "HEAD")
    (source / "demo.bb").write_text("version 2.0\n", encoding="utf-8")
    _git(source, "commit", "-qam", "Update recipe")
    target = _git(source, "rev-parse", "HEAD")

    product_remote = parent / "product.git"
    _git(parent, "init", "-q", "--bare", "--initial-branch=main", str(product_remote))
    _git(root, "init", "-q", "--initial-branch=main")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "Integration Test")
    _git(root, "remote", "add", "origin", str(product_remote))
    setup_type = getattr(request, "param", "submodules")
    layer = root / "layers/core"
    if setup_type == "submodules":
        _git(
            root,
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            str(source),
            "layers/core",
        )
        setup_path = "layers/core"
        setup_config = {"type": "submodules"}
    else:
        layer.parent.mkdir()
        _git(root, "clone", "-q", str(source), str(layer))
        (root / ".gitignore").write_text("layers/\n", encoding="utf-8")
        if setup_type == "kas":
            setup_path = "kas.yml"
            (root / setup_path).write_text(
                "header:\n  version: 14\nrepos:\n  core:\n"
                f"    url: '{source}'\n    commit: '{base}'\n",
                encoding="utf-8",
            )
        else:
            setup_path = "sources.json"
            (root / setup_path).write_text(
                json.dumps(
                    {
                        "sources": {
                            "core": {"git-remote": {"uri": str(source), "rev": base}}
                        }
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        setup_config = {
            "type": setup_type,
            "path": setup_path,
            "work_dir": "layers",
        }
        _git(root, "add", ".gitignore", setup_path)
    _git(layer, "checkout", "-q", "--detach", base)
    if setup_type == "submodules":
        _git(root, "add", ".gitmodules", setup_path)

    package_record = yaml.safe_load(
        (Path(__file__).parent / "test_data/package-record.yaml").read_text(
            encoding="utf-8"
        )
    )
    package_record.update(first_fixed_version="2.0", strategy="layer_revision_update")
    workflow.records_dir.mkdir()
    (workflow.records_dir / f"{RECIPE}-{VULNERABILITY}.yaml").write_text(
        yaml.safe_dump(package_record), encoding="utf-8"
    )
    (workflow.records_dir / "layer-core.yaml").write_text(
        yaml.safe_dump(
            {
                "layer": "core",
                "current_revision": base,
                "recommended_revision": target,
                "rationale": "Reviewed fix",
                "side_effects": "Reviewed layer changes",
                "affected_vulnerabilities": [VULNERABILITY],
            }
        ),
        encoding="utf-8",
    )
    _git(root, "add", "remediation-records")
    _git(root, "commit", "-qm", "Approve layer revision")
    _git(root, "push", "-q", "-u", "origin", "main")

    bitbake = create_autospec(Bitbake, instance=True)
    bitbake.verify_recipe_versions.return_value = ("demo: 2.0",)
    bitbake.build.return_value = True
    bitbake.build_image.return_value = True
    layers = create_autospec(BitbakeLayers, instance=True)
    layers.show_layers.return_value = [LayerInfo("core", layer, 5)]
    monkeypatch.setattr(cli, "GitClient", GitClient)
    monkeypatch.setattr(cli, "Bitbake", lambda: bitbake)
    monkeypatch.setattr(cli, "BitbakeLayers", lambda: layers)
    workflow.configure(patching={"layer_setup": setup_config})
    return RevisionCase(
        workflow,
        product_remote,
        layer,
        source,
        base,
        target,
        bitbake,
        setup_type,
        setup_path,
    )


@pytest.mark.case(id="LAYER-PUBLISH-APPROVED-REVISION")
@pytest.mark.case(id="LAYER-UPDATE-SUPPORTED-SETUP-PIN")
@pytest.mark.parametrize(
    "revision_case", ["submodules", "kas", "bitbake-setup"], indirect=True
)
def test_reviewed_layer_revision_is_built_and_published(
    revision_case: RevisionCase,
) -> None:
    """Validate the target and publish only its product setup pin change."""
    case = revision_case
    assert case.workflow.run("patch") == 0

    (review,) = case.workflow.pull_requests.created
    assert review.source_branch == "bb-remediate/patch/layer/core"
    assert _remote_git(case, "rev-parse", review.source_branch) == _git(
        case.workflow.workspace, "rev-parse", f"origin/{review.source_branch}"
    )
    assert (
        _remote_git(case, "diff", "--name-only", "main", review.source_branch)
        == case.setup_path
    )
    if case.setup_type == "submodules":
        assert (
            _remote_git(case, "rev-parse", f"{review.source_branch}:layers/core")
            == case.target
        )
    else:
        contents = _remote_git(
            case, "show", f"{review.source_branch}:{case.setup_path}"
        )
        if case.setup_type == "kas":
            assert yaml.safe_load(contents)["repos"]["core"]["commit"] == case.target
        else:
            assert json.loads(contents)["sources"]["core"]["git-remote"]["rev"] == (
                case.target
            )
    case.bitbake.verify_recipe_versions.assert_called_once()
    args = case.bitbake.verify_recipe_versions.call_args.args
    assert args[1:] == (case.layer, {"demo": ["2.0"]})
    case.bitbake.build.assert_called_once()
    assert case.bitbake.build.call_args.args[1] == "demo"
    case.bitbake.build_image.assert_called_once()


@pytest.mark.case(id="LAYER-REJECT-INVALID-RECIPE-OR-BUILD")
@pytest.mark.parametrize("failure", ["version", "build"])
def test_invalid_layer_revision_is_not_published(
    revision_case: RevisionCase, failure: str
) -> None:
    """Version or build failures cannot publish an unvalidated layer pin."""
    case = revision_case
    if failure == "version":
        case.bitbake.verify_recipe_versions.side_effect = RuntimeError(
            "version too old"
        )
    else:
        case.bitbake.build.return_value = False

    assert case.workflow.run("patch") == 1

    assert not [
        pr
        for pr in case.workflow.pull_requests.created
        if pr.source_branch.startswith("bb-remediate/patch/")
    ]
    assert _remote_git(case, "branch", "--list", "bb-remediate/patch/*") == ""
    assert _remote_git(case, "rev-parse", "main:layers/core") == case.base
    case.bitbake.build_image.assert_not_called()
    if failure == "version":
        case.bitbake.build.assert_not_called()


@pytest.mark.case(id="LAYER-REJECT-STALE-OR-UNADVERTISED-REVISION")
@pytest.mark.parametrize("condition", ["unadvertised", "changed_base"])
def test_stale_layer_revision_is_not_published(
    revision_case: RevisionCase, condition: str
) -> None:
    """Reject a target or reviewed base no longer matching the layer setup."""
    case = revision_case
    if condition == "unadvertised":
        (case.source / "demo.bb").write_text("version 3.0\n", encoding="utf-8")
        _git(case.source, "commit", "-qam", "Move advertised tip")
    else:
        record_path = case.workflow.records_dir / "layer-core.yaml"
        record = yaml.safe_load(record_path.read_text(encoding="utf-8"))
        record["current_revision"] = case.target
        record_path.write_text(yaml.safe_dump(record), encoding="utf-8")
        _git(case.workflow.workspace, "add", "remediation-records/layer-core.yaml")
        _git(case.workflow.workspace, "commit", "-qm", "Change reviewed base")
        _git(case.workflow.workspace, "push", "-q", "origin", "main")

    assert case.workflow.run("patch") == 1

    assert not [
        pr
        for pr in case.workflow.pull_requests.created
        if pr.source_branch.startswith("bb-remediate/patch/")
    ]
    assert _remote_git(case, "branch", "--list", "bb-remediate/patch/*") == ""
    assert _remote_git(case, "rev-parse", "main:layers/core") == case.base
    case.bitbake.verify_recipe_versions.assert_not_called()
    case.bitbake.build.assert_not_called()


@pytest.mark.case(id="LAYER-UPDATE-KAS-INCLUDE-SAFELY")
@pytest.mark.parametrize("revision_case", ["kas"], indirect=True)
def test_kas_revision_updates_only_effective_included_pin(
    revision_case: RevisionCase,
) -> None:
    """Resolve include order and leave other tracked declarations unchanged."""
    case = revision_case
    root = case.workflow.workspace
    directory = root / "config"
    directory.mkdir()
    base_file = directory / "base.yml"
    pin_file = directory / "pin.yml"
    base_file.write_text(
        "header:\n  version: 14\nrepos:\n  core:\n"
        f"    url: '{case.source}'\n    commit: '{case.base}'\n",
        encoding="utf-8",
    )
    pin_file.write_text(
        "header:\n  version: 14\nrepos:\n  core:\n"
        f"    commit: '{case.base}' # effective pin\n",
        encoding="utf-8",
    )
    (root / "kas.yml").write_text(
        "header:\n  version: 14\n"
        "  includes:\n    - config/base.yml\n    - config/pin.yml\n"
        "repos:\n  core:\n    layers:\n      .:\n",
        encoding="utf-8",
    )
    _git(root, "add", "kas.yml", "config")
    _git(root, "commit", "-qm", "Configure included layer pin")
    _git(root, "push", "-q", "origin", "main")
    old_base = base_file.read_text(encoding="utf-8")
    old_config = (root / "kas.yml").read_text(encoding="utf-8")

    assert case.workflow.run("patch") == 0

    (review,) = case.workflow.pull_requests.created
    branch = review.source_branch
    assert _remote_git(case, "diff", "--name-only", "main", branch) == "config/pin.yml"
    assert _remote_git(case, "show", f"{branch}:config/base.yml") == old_base.strip()
    assert _remote_git(case, "show", f"{branch}:kas.yml") == old_config.strip()
    pin = _remote_git(case, "show", f"{branch}:config/pin.yml")
    assert f"'{case.target}' # effective pin" in pin


@pytest.mark.case(id="LAYER-UPDATE-KAS-INCLUDE-SAFELY")
@pytest.mark.parametrize("revision_case", ["kas"], indirect=True)
def test_kas_unsupported_include_blocks_layer_work(
    revision_case: RevisionCase, caplog: pytest.LogCaptureFixture
) -> None:
    """Reject cross-repository includes before publishing or rewriting setup."""
    case = revision_case
    root = case.workflow.workspace
    config = root / "kas.yml"
    original = config.read_text(encoding="utf-8").replace(
        "  version: 14\n",
        "  version: 14\n  includes:\n    - repo: other\n      file: config.yml\n",
    )
    config.write_text(original, encoding="utf-8")
    _git(root, "add", "kas.yml")
    _git(root, "commit", "-qm", "Add unsupported include")
    _git(root, "push", "-q", "origin", "main")

    assert case.workflow.run("patch") == 1

    assert case.workflow.pull_requests.created == []
    assert _remote_git(case, "branch", "--list", "bb-remediate/patch/*") == ""
    assert _remote_git(case, "show", "main:kas.yml") == original.strip()
    assert "include" in caplog.text.lower()
    case.bitbake.verify_recipe_versions.assert_not_called()


@pytest.mark.case(id="LAYER-COVER-APPROVED-FINDINGS")
@pytest.mark.parametrize("fully_covered", [True, False])
def test_layer_revision_accounts_for_all_approved_findings(
    revision_case: RevisionCase, fully_covered: bool
) -> None:
    """A partial layer revision cannot silently claim uncovered requirements."""
    case = revision_case
    root = case.workflow.workspace
    other_cve = "CVE-2025-0002"
    case.workflow.write_sbom(
        {
            RECIPE: ("1.2", [VULNERABILITY]),
            "other": ("1.0", [other_cve]),
        }
    )
    existing = case.workflow.records_dir / f"{RECIPE}-{VULNERABILITY}.yaml"
    other = yaml.safe_load(existing.read_text(encoding="utf-8"))
    other.update(recipe="other", current_version="1.0", vulnerability_id=other_cve)
    (case.workflow.records_dir / f"other-{other_cve}.yaml").write_text(
        yaml.safe_dump(other), encoding="utf-8"
    )
    layer_record = case.workflow.records_dir / "layer-core.yaml"
    payload = yaml.safe_load(layer_record.read_text(encoding="utf-8"))
    if fully_covered:
        payload["affected_vulnerabilities"].append(other_cve)
    layer_record.write_text(yaml.safe_dump(payload), encoding="utf-8")
    _git(root, "add", "remediation-records")
    _git(root, "commit", "-qm", "Approve additional finding")
    _git(root, "push", "-q", "origin", "main")

    assert case.workflow.run("patch") == (0 if fully_covered else 1)

    patch_reviews = [
        pr
        for pr in case.workflow.pull_requests.created
        if pr.source_branch.startswith("bb-remediate/patch/")
    ]
    if fully_covered:
        assert [pr.source_branch for pr in patch_reviews] == [
            "bb-remediate/patch/layer/core"
        ]
        assert case.bitbake.verify_recipe_versions.call_args.args[2] == {
            "demo": ["2.0"],
            "other": ["2.0"],
        }
        assert {call.args[1] for call in case.bitbake.build.call_args_list} == {
            "demo",
            "other",
        }
    else:
        assert patch_reviews == []
        assert [pr.source_branch for pr in case.workflow.pull_requests.created] == [
            "bb-remediate/assessment/strategy/other"
        ]
        assert _remote_git(case, "branch", "--list", "bb-remediate/patch/*") == ""
        assert _remote_git(case, "rev-parse", "main:layers/core") == case.base
        case.bitbake.verify_recipe_versions.assert_not_called()
        case.bitbake.build.assert_not_called()


@pytest.mark.case(id="LAYER-SYNCHRONIZE-MULTI-WORKSPACE")
@pytest.mark.parametrize("dirty", [False, True])
def test_layer_revision_synchronizes_isolated_workspaces(
    revision_case: RevisionCase, monkeypatch: pytest.MonkeyPatch, dirty: bool
) -> None:
    """Keep the worker and staging layer checkouts aligned without losing edits."""
    case = revision_case
    root = case.workflow.workspace
    worker = root.parent / "layer-worker"
    _git(root.parent, "clone", "-q", str(case.product_remote), str(worker))
    _git(worker, "config", "user.email", "test@example.com")
    _git(worker, "config", "user.name", "Integration Test")
    _git(
        worker,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "update",
        "--init",
        "-q",
    )
    worker_layer = worker / "layers/core"
    if dirty:
        (worker_layer / "demo.bb").write_text("local edits\n", encoding="utf-8")
    layers = create_autospec(BitbakeLayers, instance=True)
    layers.show_layers.side_effect = lambda workspace: [
        LayerInfo("core", workspace.root / "layers/core", 5)
    ]
    monkeypatch.setattr(cli, "BitbakeLayers", lambda: layers)
    case.workflow.configure(workspace_roots=[str(root), str(worker)])

    assert case.workflow.run("patch") == (1 if dirty else 0)

    if dirty:
        assert (worker_layer / "demo.bb").read_text(encoding="utf-8") == "local edits\n"
        assert case.workflow.pull_requests.created == []
        assert _remote_git(case, "branch", "--list", "bb-remediate/patch/*") == ""
    else:
        assert _git(worker_layer, "rev-parse", "HEAD") == case.target
        assert _git(case.layer, "rev-parse", "HEAD") == case.target
        assert _git(root, "rev-parse", "HEAD:layers/core") == case.target
        assert [pr.source_branch for pr in case.workflow.pull_requests.created] == [
            "bb-remediate/patch/layer/core"
        ]
        assert case.bitbake.build_image.call_args.args[0].root == root


@pytest.mark.case(id="LAYER-SYNCHRONIZE-MULTI-WORKSPACE")
@pytest.mark.parametrize("revision_case", ["kas"], indirect=True)
def test_missing_unadvertised_layer_commit_blocks_workspace_synchronization(
    revision_case: RevisionCase,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Do not modify a worker whose pinned layer commit cannot be fetched."""
    case = revision_case
    root = case.workflow.workspace
    worker = root.parent / "shallow-worker"
    _git(root.parent, "clone", "-q", str(case.product_remote), str(worker))
    (worker / "layers").mkdir()
    _git(
        worker,
        "clone",
        "-q",
        "--depth",
        "1",
        case.source.as_uri(),
        str(worker / "layers/core"),
    )
    worker_layer = worker / "layers/core"
    _git(worker_layer, "remote", "set-url", "origin", str(case.source))
    assert _git(worker_layer, "log", "--format=%H") == case.target
    layers = create_autospec(BitbakeLayers, instance=True)
    layers.show_layers.side_effect = lambda workspace: [
        LayerInfo("core", workspace.root / "layers/core", 5)
    ]
    monkeypatch.setattr(cli, "BitbakeLayers", lambda: layers)
    case.workflow.configure(workspace_roots=[str(root), str(worker)])

    assert case.workflow.run("patch") == 1

    assert _git(worker_layer, "rev-parse", "HEAD") == case.target
    assert case.workflow.pull_requests.created == []
    assert _remote_git(case, "branch", "--list", "bb-remediate/patch/*") == ""
    assert "not locally available or advertised" in caplog.text.lower()


@pytest.mark.case(id="DOWNSTREAM-REJECT-INVALID-CHERRY-PICK")
@pytest.mark.parametrize(
    ("invalid", "reason"),
    [
        ("missing", "incomplete approved evidence"),
        ("mismatched", "Commit changes do not match"),
        ("unsafe", "Reviewed paths must be unique files in the recipe directory"),
        ("unadvertised", "not an advertised downstream branch or tag tip"),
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
    _git(case.source, "branch", "stable", case.base)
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
    _git(root, "add", "remediation-records")
    _git(root, "commit", "-qm", "Approve recipe cherry-pick")
    _git(root, "push", "-q", "origin", "main")
    if invalid == "unadvertised":
        (case.source / "demo.bb").write_text("version 3.0\n", encoding="utf-8")
        _git(case.source, "commit", "-qam", "Move advertised tip")
    case.workflow.configure(
        patching={
            "layer_setup": {"type": "submodules"},
            "upstream_layers": {"core": {"writable": True, "target_branch": "stable"}},
        }
    )
    case.bitbake.get_recipe_source_and_version.return_value = (
        case.layer / "demo.bb",
        "1.2",
    )
    caplog.set_level(logging.INFO)

    assert case.workflow.run("patch") == 1

    assert reason in caplog.text
    assert _git(case.source, "branch", "--list", "bb-remediate/patch/*") == ""
    assert _remote_git(case, "branch", "--list", "bb-remediate/patch/*") == ""
    assert not [
        pr
        for pr in case.workflow.pull_requests.created
        if pr.source_branch.startswith("bb-remediate/patch/")
    ]
    assert _remote_git(case, "rev-parse", "main:layers/core") == case.base
    case.bitbake.verify_recipe_versions.assert_not_called()
    case.bitbake.build.assert_not_called()


def _enable_cherry_pick(
    case: RevisionCase, monkeypatch: pytest.MonkeyPatch
) -> LocalPullRequests:
    root = case.workflow.workspace
    _git(case.source, "branch", "stable", case.base)
    _git(case.layer, "config", "user.email", "test@example.com")
    _git(case.layer, "config", "user.name", "Integration Test")
    record_path = case.workflow.records_dir / f"{RECIPE}-{VULNERABILITY}.yaml"
    record = yaml.safe_load(record_path.read_text(encoding="utf-8"))
    record.update(
        strategy="recipe_version_update_cherrypick",
        cherry_pick_commit=case.target,
        cherry_pick_paths=["demo.bb"],
        cherry_pick_target_version="2.0",
    )
    record_path.write_text(yaml.safe_dump(record), encoding="utf-8")
    _git(root, "add", "remediation-records")
    _git(root, "commit", "-qm", "Approve recipe cherry-pick")
    _git(root, "push", "-q", "origin", "main")
    case.workflow.configure(
        patching={
            "layer_setup": {"type": "submodules"},
            "upstream_layers": {"core": {"writable": True, "target_branch": "stable"}},
        }
    )
    case.bitbake.get_recipe_source_and_version.return_value = (
        case.layer / "demo.bb",
        "1.2",
    )
    backend = LocalPullRequests()
    monkeypatch.setattr(cli, "create_pullrequest_backend", lambda config: backend)
    return backend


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
        _remote_git(case, "rev-parse", f"{product_review.source_branch}:layers/core")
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
    _git(case.source, "checkout", "-q", "stable")
    if merge_style == "merge":
        _git(
            case.source,
            "merge",
            "-q",
            "--no-ff",
            layer_review.source_branch,
            "-m",
            "Merge recipe",
        )
    elif merge_style == "squash":
        _git(case.source, "merge", "-q", "--squash", layer_review.source_branch)
        _git(case.source, "commit", "-qm", "Squash recipe")
    else:
        _git(case.source, "cherry-pick", "--no-commit", layer_review.source_revision)
        _git(case.source, "commit", "-qm", "Rebased recipe")
    landed = _git(case.source, "rev-parse", "HEAD")
    entry = backend.reviews["PR-1"]
    entry.review = replace(entry.review, state="MERGED", merged_revision=landed)
    case.bitbake.reset_mock()
    built_pins: list[str] = []

    def build_image(workspace: Workspace, image: str) -> bool:
        built_pins.append(_git(workspace.root, "rev-parse", "HEAD:layers/core"))
        return True

    case.bitbake.build_image.side_effect = build_image

    assert case.workflow.run("patch") == 0

    product_review = backend.get_pull_request(case.workflow.workspace, "PR-2")
    assert not product_review.draft
    assert (
        _remote_git(case, "rev-parse", f"{product_review.source_branch}:layers/core")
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

    branch = _git(case.source, "branch", "--list", "bb-remediate/patch/*")
    assert branch
    initial_head = _git(case.source, "rev-parse", branch)
    assert backend.reviews == {}
    assert _remote_git(case, "branch", "--list", "bb-remediate/patch/*") == ""

    assert case.workflow.run("patch") == 0

    assert _git(case.source, "rev-parse", branch) == initial_head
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
    _git(case.source, "checkout", "-q", layer_review.source_branch)
    (case.source / "demo.bb").write_text("unreviewed change\n", encoding="utf-8")
    _git(case.source, "commit", "-qam", "Concurrent layer edit")
    changed_head = _git(case.source, "rev-parse", "HEAD")

    assert case.workflow.run("patch") == 1

    assert _git(case.source, "rev-parse", layer_review.source_branch) == changed_head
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
    assert _git(case.source, "branch", "--list", "bb-remediate/patch/*") == ""
    assert _remote_git(case, "branch", "--list", "bb-remediate/patch/*") == ""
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
    _git(case.source, "checkout", "-q", "stable")
    _git(case.source, "merge", "-q", "--squash", review.source_branch)
    _git(case.source, "commit", "-qm", "Squash recipe")
    landed = _git(case.source, "rev-parse", "HEAD")
    if not recoverable:
        _git(case.source, "branch", "-D", "main")
    entry = backend.reviews["PR-1"]
    entry.review = replace(entry.review, state="MERGED", merged_revision=landed)

    assert case.workflow.run("patch") == (0 if recoverable else 1)

    product = backend.get_pull_request(case.workflow.workspace, "PR-2")
    assert not product.draft
    assert (
        _remote_git(case, "rev-parse", f"{product.source_branch}:layers/core") == landed
    )
    remaining = _git(case.source, "branch", "--list", review.source_branch)
    if recoverable:
        assert remaining == ""
        deleted_branch_review = backend.get_pull_request(case.layer, "PR-1")
        assert deleted_branch_review.source_revision == review.source_revision
        assert deleted_branch_review.merged_revision == landed
    else:
        assert remaining == review.source_branch
        assert (
            _git(case.source, "rev-parse", review.source_branch)
            == review.source_revision
        )
        assert "Approved upstream commit would be unavailable" in caplog.text
