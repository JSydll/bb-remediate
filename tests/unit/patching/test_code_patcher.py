import os
import subprocess
from pathlib import Path
from unittest.mock import Mock

from bb_remediate.adapters.agents import AgentCLIResult
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.code_patcher import CodePatcher
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace


def make_config(
    tmp_path: Path,
    *,
    templates_dir: Path | None = None,
) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[tmp_path],
        product_layer=tmp_path / "meta-example",
        sbom_path=tmp_path / "sbom.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        templates_dir=templates_dir,
    )


def make_bitbake(events: list[str] | None = None) -> Mock:
    bitbake = Mock()
    bitbake.build_image.side_effect = lambda *_args: (
        (events.append("image") if events is not None else None) or True
    )
    bitbake.run_ptests.side_effect = lambda *_args: (
        (events.append("testimage") if events is not None else None) or True
    )
    return bitbake


def make_task() -> PackageRemediationTask:
    records = {
        vulnerability_id: RemediationRecord(
            vulnerability_id=vulnerability_id,
            recipe="recipe-a",
            layer="meta-example",
            current_version="1.0",
            first_fixed_version="",
            summary=f"Fix for {vulnerability_id}",
            affected_sources=[],
            recommendation_rationale="Apply the minimal fix.",
            threat_model_context="",
            strategy="custom_patch",
            severity="HIGH",
        )
        for vulnerability_id in ("CVE-2025-0001", "CVE-2025-0002")
    }
    return PackageRemediationTask(
        name="recipe-a",
        layer="meta-example",
        current_version="1.0",
        records=records,
    )


def make_source_workspace(tmp_path: Path) -> tuple[Workspace, Path]:
    build_dir = tmp_path / "build"
    source_tree = build_dir / "workspace" / "sources" / "recipe-a"
    source_tree.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(source_tree)], check=True)
    subprocess.run(
        ["git", "-C", str(source_tree), "config", "user.name", "Test User"],
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(source_tree),
            "config",
            "user.email",
            "test@example.com",
        ],
        check=True,
    )
    (source_tree / "source.c").write_text("int source;\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(source_tree), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(source_tree), "commit", "-m", "Initial source"],
        check=True,
        capture_output=True,
    )
    workspace = Workspace(
        root=tmp_path / "checkout",
        build_dir=build_dir,
        state_dir=tmp_path / "state",
        env=dict(os.environ),
    )
    return workspace, source_tree


def make_agent(events: list[str] | None = None) -> Mock:
    agent = Mock()

    def invoke(
        prompt: str,
        workspace: Workspace,
        **_kwargs: object,
    ) -> AgentCLIResult:
        vulnerability_id = prompt.splitlines()[0].split()[3]
        if events is not None:
            events.append(vulnerability_id)
        with (workspace.root / "agent-fixes.txt").open("a", encoding="utf-8") as fixes:
            fixes.write(f"{vulnerability_id}\n")
        return AgentCLIResult(returncode=0, stdout="updated", stderr="")

    agent.invoke.side_effect = invoke
    return agent


def test_patcher_commits_and_builds_each_vulnerability_before_finishing(
    tmp_path: Path,
) -> None:
    workspace, source_tree = make_source_workspace(tmp_path)
    events: list[str] = []
    agent = make_agent(events)
    bitbake = make_bitbake(events)
    devtool = Mock()
    devtool.get_source_tree.return_value = source_tree
    devtool.build_recipe.side_effect = lambda _workspace, _recipe: (
        events.append("build") or True
    )
    devtool.finish.side_effect = lambda _workspace, _recipe: (
        events.append("finish") or True
    )

    assert CodePatcher(devtool, agent, make_config(tmp_path), bitbake=bitbake).patch(
        make_task(),
        workspace,
    )
    assert events == [
        "CVE-2025-0001",
        "build",
        "image",
        "testimage",
        "CVE-2025-0002",
        "build",
        "image",
        "testimage",
        "finish",
    ]
    messages = subprocess.run(
        ["git", "log", "-2", "--format=%s"],
        cwd=source_tree,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
    assert messages == [
        "Fix CVE-2025-0002: Fix for CVE-2025-0002",
        "Fix CVE-2025-0001: Fix for CVE-2025-0001",
    ]
    status = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=source_tree,
        check=True,
        capture_output=True,
        text=True,
    )
    assert not status.stdout
    devtool.finish.assert_called_once_with(workspace, "recipe-a")
    assert bitbake.build_image.call_count == 2
    assert bitbake.run_ptests.call_count == 2
    assert all(
        call.args == (workspace, "product-image")
        for call in bitbake.build_image.call_args_list
    )
    assert all(
        call.args == (workspace, "product-image")
        for call in bitbake.run_ptests.call_args_list
    )
    prompt = agent.invoke.call_args_list[0].args[0]
    assert "Fix only vulnerability CVE-2025-0001 in recipe recipe-a" in prompt
    assert "Apply the minimal fix." in prompt
    assert agent.invoke.call_args_list[0].kwargs["working_directory"] == source_tree


def test_patcher_refuses_a_dirty_devtool_source_tree(tmp_path: Path) -> None:
    workspace, source_tree = make_source_workspace(tmp_path)
    (source_tree / "uncommitted.txt").write_text("keep me\n", encoding="utf-8")
    devtool = Mock()
    devtool.get_source_tree.return_value = source_tree
    agent = make_agent()

    assert not CodePatcher(
        devtool,
        agent,
        make_config(tmp_path),
        bitbake=make_bitbake(),
    ).patch(make_task(), workspace)

    agent.verify_backend.assert_not_called()
    agent.invoke.assert_not_called()
    devtool.finish.assert_not_called()
    assert (source_tree / "uncommitted.txt").read_text(encoding="utf-8") == "keep me\n"


def test_patcher_checks_out_sources_when_recipe_is_not_in_devtool_workspace(
    tmp_path: Path,
) -> None:
    workspace, source_tree = make_source_workspace(tmp_path)
    task = make_task()
    task.records = {"CVE-2025-0001": task.records["CVE-2025-0001"]}
    devtool = Mock()
    devtool.get_source_tree.side_effect = [None, source_tree]
    agent = make_agent()

    assert CodePatcher(
        devtool,
        agent,
        make_config(tmp_path),
        bitbake=make_bitbake(),
    ).patch(task, workspace)

    devtool.modify.assert_called_once_with(workspace, "recipe-a")
    devtool.finish.assert_called_once_with(workspace, "recipe-a")


def test_patcher_stops_after_failed_build_without_finishing(
    tmp_path: Path,
) -> None:
    workspace, source_tree = make_source_workspace(tmp_path)
    task = make_task()
    task.records = {"CVE-2025-0001": task.records["CVE-2025-0001"]}
    devtool = Mock()
    devtool.get_source_tree.return_value = source_tree
    devtool.build_recipe.return_value = False
    agent = make_agent()
    bitbake = make_bitbake()

    assert not CodePatcher(
        devtool,
        agent,
        make_config(tmp_path),
        bitbake=bitbake,
    ).patch(task, workspace)

    agent.invoke.assert_called_once()
    devtool.build_recipe.assert_called_once_with(workspace, "recipe-a")
    bitbake.build_image.assert_not_called()
    bitbake.run_ptests.assert_not_called()
    devtool.finish.assert_not_called()


def test_patcher_requires_the_agent_to_leave_changes_uncommitted(
    tmp_path: Path,
) -> None:
    workspace, source_tree = make_source_workspace(tmp_path)
    task = make_task()
    task.records = {"CVE-2025-0001": task.records["CVE-2025-0001"]}
    devtool = Mock()
    devtool.get_source_tree.return_value = source_tree
    agent = make_agent()
    bitbake = make_bitbake()

    def commit_from_agent(
        prompt: str,
        agent_workspace: Workspace,
        **_kwargs: object,
    ) -> AgentCLIResult:
        (agent_workspace.root / "agent-commit.txt").write_text(
            prompt,
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "--all"], cwd=agent_workspace.root, check=True)
        subprocess.run(
            ["git", "commit", "-m", "Agent commit"],
            cwd=agent_workspace.root,
            check=True,
            capture_output=True,
        )
        return AgentCLIResult(returncode=0, stdout="", stderr="")

    agent.invoke.side_effect = commit_from_agent

    assert not CodePatcher(
        devtool,
        agent,
        make_config(tmp_path),
        bitbake=bitbake,
    ).patch(task, workspace)

    devtool.build_recipe.assert_not_called()
    bitbake.build_image.assert_not_called()
    devtool.finish.assert_not_called()


def test_patcher_runs_configured_package_and_image_gates(
    tmp_path: Path,
) -> None:
    workspace, source_tree = make_source_workspace(tmp_path)
    task = make_task()
    task.records = {"CVE-2025-0001": task.records["CVE-2025-0001"]}
    events: list[str] = []
    devtool = Mock()
    devtool.get_source_tree.return_value = source_tree
    devtool.build_recipe.side_effect = lambda *_args: events.append("build") or True
    devtool.run_package_tests.side_effect = lambda *_args: (
        events.append("package-tests") or True
    )
    devtool.finish.side_effect = lambda *_args: events.append("finish") or True
    bitbake = make_bitbake(events)
    agent = make_agent()
    agent.invoke.side_effect = lambda prompt, _workspace, **_kwargs: (
        (source_tree / "fix.txt").write_text(prompt.splitlines()[0], encoding="utf-8")
        and AgentCLIResult(returncode=0, stdout="", stderr="")
    )

    patcher = CodePatcher(
        devtool,
        agent,
        make_config(tmp_path),
        package_test_task="check",
        bitbake=bitbake,
    )
    assert patcher.patch(task, workspace)
    assert events == ["build", "package-tests", "image", "testimage", "finish"]
    devtool.run_package_tests.assert_called_once_with(workspace, "recipe-a", "check")
    bitbake.build_image.assert_called_once_with(workspace, "product-image")
    bitbake.run_ptests.assert_called_once_with(workspace, "product-image")


def test_patcher_loads_prompt_from_configured_template_directory(
    tmp_path: Path,
) -> None:
    workspace, source_tree = make_source_workspace(tmp_path)
    task = make_task()
    task.records = {"CVE-2025-0001": task.records["CVE-2025-0001"]}
    template_dir = tmp_path / "custom-templates"
    template_dir.mkdir()
    (template_dir / "code_patcher.prompt").write_text(
        "Address {vulnerability_id} in {recipe}: {summary}",
        encoding="utf-8",
    )
    (template_dir / "code_patcher.commit_msg").write_text(
        "Remediate {vulnerability_id}: {summary}",
        encoding="utf-8",
    )
    agent = make_agent()
    devtool = Mock()
    devtool.get_source_tree.return_value = source_tree

    patcher = CodePatcher(
        devtool,
        agent,
        make_config(tmp_path, templates_dir=template_dir),
        bitbake=make_bitbake(),
    )
    assert patcher.patch(task, workspace)
    assert agent.invoke.call_args.args[0] == (
        "Address CVE-2025-0001 in recipe-a: Fix for CVE-2025-0001"
    )
    commit_subject = subprocess.run(
        ["git", "log", "-1", "--format=%s"],
        cwd=source_tree,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert commit_subject == "Remediate CVE-2025-0001: Fix for CVE-2025-0001"
