"""Shared local Git layer revision test setup."""

import json
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import Mock, create_autospec

import pytest
import yaml

from bb_remediate import cli
from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers, LayerInfo
from tests.helpers import fake_git
from tests.helpers.environment import RECIPE, TEST_DATA, VULNERABILITY, WorkflowEnv
from tests.helpers.local_pull_requests import LocalPullRequests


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


def create_revision_case(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> RevisionCase:
    """Create local product and layer remotes with a reviewed revision."""
    root = workflow.workspace
    parent = root.parent
    source = parent / "layer-source"
    source.mkdir()
    fake_git.prepare(source, "init", "-q", "--initial-branch=main")
    fake_git.prepare(source, "config", "user.email", "test@example.com")
    fake_git.prepare(source, "config", "user.name", "Integration Test")
    (source / "demo.bb").write_text("version 1.2\n", encoding="utf-8")
    fake_git.prepare(source, "add", "demo.bb")
    fake_git.prepare(source, "commit", "-qm", "Initial recipe")
    base = fake_git.prepare(source, "rev-parse", "HEAD")
    (source / "demo.bb").write_text("version 2.0\n", encoding="utf-8")
    fake_git.prepare(source, "commit", "-qam", "Update recipe")
    target = fake_git.prepare(source, "rev-parse", "HEAD")

    product_remote = parent / "product.git"
    fake_git.prepare(
        parent, "init", "-q", "--bare", "--initial-branch=main", str(product_remote)
    )
    fake_git.prepare(root, "init", "-q", "--initial-branch=main")
    fake_git.prepare(root, "config", "user.email", "test@example.com")
    fake_git.prepare(root, "config", "user.name", "Integration Test")
    fake_git.prepare(root, "remote", "add", "origin", str(product_remote))
    setup_type = getattr(request, "param", "submodules")
    layer = root / "layers/core"
    if setup_type == "submodules":
        fake_git.prepare(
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
        fake_git.prepare(root, "clone", "-q", str(source), str(layer))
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
        fake_git.prepare(root, "add", ".gitignore", setup_path)
    fake_git.prepare(layer, "checkout", "-q", "--detach", base)
    if setup_type == "submodules":
        fake_git.prepare(root, "add", ".gitmodules", setup_path)

    package_record = yaml.safe_load(
        (TEST_DATA / "package-record.yaml").read_text(encoding="utf-8")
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
    fake_git.prepare(root, "add", "remediation-records")
    fake_git.prepare(root, "commit", "-qm", "Approve layer revision")
    fake_git.prepare(root, "push", "-q", "-u", "origin", "main")

    bitbake = create_autospec(Bitbake, instance=True)
    bitbake.verify_recipe_versions.return_value = ("demo: 2.0",)
    bitbake.build.return_value = True
    bitbake.build_image.return_value = True
    layers = create_autospec(BitbakeLayers, instance=True)
    layers.show_layers.return_value = [LayerInfo("core", layer, 5)]
    monkeypatch.setattr(cli, "GitClient", fake_git.client)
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


def _enable_cherry_pick(
    case: RevisionCase, monkeypatch: pytest.MonkeyPatch
) -> LocalPullRequests:
    root = case.workflow.workspace
    fake_git.prepare(case.source, "branch", "stable", case.base)
    fake_git.prepare(case.layer, "config", "user.email", "test@example.com")
    fake_git.prepare(case.layer, "config", "user.name", "Integration Test")
    record_path = case.workflow.records_dir / f"{RECIPE}-{VULNERABILITY}.yaml"
    record = yaml.safe_load(record_path.read_text(encoding="utf-8"))
    record.update(
        strategy="recipe_version_update_cherrypick",
        cherry_pick_commit=case.target,
        cherry_pick_paths=["demo.bb"],
        cherry_pick_target_version="2.0",
    )
    record_path.write_text(yaml.safe_dump(record), encoding="utf-8")
    fake_git.prepare(root, "add", "remediation-records")
    fake_git.prepare(root, "commit", "-qm", "Approve recipe cherry-pick")
    fake_git.prepare(root, "push", "-q", "origin", "main")
    case.workflow.configure(
        patching={
            "layer_setup": {"type": "submodules"},
            "upstream_layers": {
                "core": {
                    "writable": True,
                    "downstream_branch": "stable",
                    "upstream_branch": "main",
                }
            },
        }
    )
    case.bitbake.get_recipe_source_and_version.return_value = (
        case.layer / "demo.bb",
        "1.2",
    )
    backend = LocalPullRequests()
    monkeypatch.setattr(cli, "create_pullrequest_backend", lambda config: backend)
    return backend
