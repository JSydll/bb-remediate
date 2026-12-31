"""Patch package sources in devtool's per-recipe workspace.

The patcher applies one finding at a time, commits and verifies each change,
then asks devtool to finish the recipe and create its layer patches.
"""

import logging
import re
from importlib.resources.abc import Traversable
from pathlib import Path

from bb_remediate import TEMPLATES_PATH
from bb_remediate.adapters.agents import AgentCLI
from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.bitbake.devtool import Devtool
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.diagnostics import traced
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace

_PROMPT_TEMPLATE = TEMPLATES_PATH.joinpath("code_patcher.prompt")
_COMMIT_MSG_TEMPLATE = TEMPLATES_PATH.joinpath("code_patcher.commit_msg")


@traced
class CodePatcher:
    """Create per-vulnerability commits in devtool's recipe workspace.

    Args:
        devtool: Adapter for recipe source and metadata changes.
        agent: Coding agent used to remediate each vulnerability.
        config: Workflow settings, including the image used for verification.
        git: Adapter for inspecting and updating the devtool source repository.
        package_test_task: Optional recipe-specific BitBake test task.
        bitbake: Adapter for image build and test operations.
    """

    def __init__(
        self,
        devtool: Devtool,
        agent: AgentCLI,
        config: WorkflowConfig,
        *,
        package_test_task: str | None = None,
        bitbake: Bitbake | None = None,
        git: GitClient | None = None,
    ) -> None:
        """Create a patcher with devtool, coding agent, and build gates.

        Args:
            devtool: Adapter for recipe source and metadata changes.
            agent: Coding agent used to remediate each vulnerability.
            config: Workflow settings, including the image used for verification.
            git: Adapter for source repository operations. A default adapter is
                created when omitted.
            package_test_task: Optional recipe-specific BitBake test task.
            bitbake: Adapter for image-level operations. A default adapter is
                created when omitted.
        """
        self.devtool = devtool
        self.agent = agent
        self.config = config
        self.package_test_task = package_test_task
        self.bitbake = bitbake or Bitbake()
        self.git = git or GitClient()
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Patch, commit, and verify every vulnerability in a package task.

        Devtool's existing recipe source tree is reused when present. Its
        uncommitted state must be clean; the patcher never resets or discards
        source changes. The recipe build, optional recipe test, configured
        image build, and image ``testimage`` run after each vulnerability.

        Args:
            task: Package task containing the vulnerabilities to patch.
            workspace: Prepared BitBake workspace for devtool operations.

        Returns:
            ``True`` if every finding was committed and verified and devtool
            finished the recipe; otherwise ``False``.

        Raises:
            OSError: If a devtool, Git, or agent command cannot be started.
            RuntimeError: If devtool status, Git inspection, or agent backend
                verification fails.
            TimeoutError: If the coding agent exceeds its timeout.
        """
        if not task.records:
            self.logger.error("Package task %s has no vulnerabilities", task.name)
            return False

        source_workspace = self._prepare_source_workspace(task, workspace)
        if source_workspace is None:
            return False

        self.agent.verify_backend(source_workspace)
        for record in task.records.values():
            if not self._patch_record(task, record, source_workspace, workspace):
                return False

        if not self.devtool.finish(workspace, task.name):
            self.logger.error("Unable to finish devtool workspace for %s", task.name)
            return False
        return True

    def _prepare_source_workspace(
        self,
        task: PackageRemediationTask,
        build_workspace: Workspace,
    ) -> Workspace | None:
        source_tree = self._get_or_create_source_tree(task.name, build_workspace)
        if source_tree is None:
            return None

        if not source_tree.is_relative_to(build_workspace.build_dir.resolve()):
            self.logger.error(
                "Devtool source tree for %s is outside build workspace: %s",
                task.name,
                source_tree,
            )
            return None

        source_workspace = Workspace(
            root=source_tree,
            build_dir=build_workspace.build_dir,
            state_dir=build_workspace.state_dir,
            env=build_workspace.env,
        )
        if not self.git.is_clean(source_workspace.root, env=source_workspace.env):
            self.logger.error(
                "Devtool source tree for %s has uncommitted changes: %s",
                task.name,
                source_tree,
            )
            return None
        return source_workspace

    def _get_or_create_source_tree(
        self,
        recipe: str,
        workspace: Workspace,
    ) -> Path | None:
        source_tree = self.devtool.get_source_tree(workspace, recipe)
        if source_tree is not None:
            return source_tree.resolve()

        if not self.devtool.modify(workspace, recipe):
            self.logger.error("Unable to check out sources for %s", recipe)
            return None

        source_tree = self.devtool.get_source_tree(workspace, recipe)
        if source_tree is None:
            self.logger.error(
                "Devtool did not create a source workspace for %s",
                recipe,
            )
            return None
        return source_tree.resolve()

    def _patch_record(
        self,
        task: PackageRemediationTask,
        record: RemediationRecord,
        source_workspace: Workspace,
        build_workspace: Workspace,
    ) -> bool:
        if not self._invoke_agent(task, record, source_workspace):
            return False
        if not self._commit_record(record, source_workspace):
            return False
        if not self._run_verification(task, record, build_workspace):
            return False
        return self._require_clean_source(task, record, source_workspace)

    def _invoke_agent(
        self,
        task: PackageRemediationTask,
        record: RemediationRecord,
        workspace: Workspace,
    ) -> bool:
        head_before = self.git.head_commit(workspace.root, env=workspace.env)

        result = self.agent.invoke(
            self._prompt(task, record),
            workspace,
            working_directory=workspace.root,
        )
        head_after = self.git.head_commit(workspace.root, env=workspace.env)
        if head_after != head_before:
            self.logger.error(
                "Coding agent created a Git commit for %s; the patcher "
                "requires uncommitted source changes",
                record.vulnerability_id,
            )
            return False
        if not result.succeeded:
            self.logger.error(
                "Coding agent failed for %s: %s",
                record.vulnerability_id,
                result.stderr.strip() or f"exit status {result.returncode}",
            )
            return False
        return True

    def _run_verification(
        self,
        task: PackageRemediationTask,
        record: RemediationRecord,
        workspace: Workspace,
    ) -> bool:
        if not self._build_recipe(task, record, workspace):
            return False
        if self.package_test_task and not self._run_package_tests(
            task,
            record,
            workspace,
        ):
            return False
        return self._build_and_test_image(record, workspace)

    def _build_recipe(
        self,
        task: PackageRemediationTask,
        record: RemediationRecord,
        workspace: Workspace,
    ) -> bool:
        if self.devtool.build_recipe(workspace, task.name):
            return True
        self.logger.error(
            "Recipe build failed for %s after fixing %s",
            task.name,
            record.vulnerability_id,
        )
        return False

    def _run_package_tests(
        self,
        task: PackageRemediationTask,
        record: RemediationRecord,
        workspace: Workspace,
    ) -> bool:
        test_task = self.package_test_task
        if test_task and self.devtool.run_package_tests(
            workspace,
            task.name,
            test_task,
        ):
            return True
        self.logger.error(
            "Package test task %s failed for %s after fixing %s",
            test_task,
            task.name,
            record.vulnerability_id,
        )
        return False

    def _build_and_test_image(
        self,
        record: RemediationRecord,
        workspace: Workspace,
    ) -> bool:
        image_name = self.config.image_name
        if not self.bitbake.build_image(workspace, image_name):
            self.logger.error(
                "Image build failed for %s after fixing %s",
                image_name,
                record.vulnerability_id,
            )
            return False
        if not self.bitbake.run_ptests(workspace, image_name):
            self.logger.error(
                "Image test failed for %s after fixing %s",
                image_name,
                record.vulnerability_id,
            )
            return False
        return True

    def _commit_record(
        self,
        record: RemediationRecord,
        workspace: Workspace,
    ) -> bool:
        if self.git.is_clean(workspace.root, env=workspace.env):
            self.logger.error(
                "Coding agent produced no source changes for %s",
                record.vulnerability_id,
            )
            return False
        if not self.git.commit(
            workspace.root,
            self._commit_message(record),
            all_changes=True,
            env=workspace.env,
        ):
            self.logger.error(
                "Unable to commit changes for %s",
                record.vulnerability_id,
            )
            return False
        if not self.git.is_clean(workspace.root, env=workspace.env):
            self.logger.error(
                "Source tree is not clean after committing %s",
                record.vulnerability_id,
            )
            return False
        return True

    def _require_clean_source(
        self,
        task: PackageRemediationTask,
        record: RemediationRecord,
        workspace: Workspace,
    ) -> bool:
        if self.git.is_clean(workspace.root, env=workspace.env):
            return True
        self.logger.error(
            "Build left uncommitted changes in %s after fixing %s",
            task.name,
            record.vulnerability_id,
        )
        return False

    def _commit_message(self, record: RemediationRecord) -> str:
        summary = " ".join(record.summary.split())
        summary = re.sub(r"[\x00-\x1f\x7f]", "", summary)
        return self._render_template(
            _COMMIT_MSG_TEMPLATE,
            {
                "vulnerability_id": record.vulnerability_id,
                "summary": summary or "address vulnerability",
            },
        ).strip()

    def _prompt(self, task: PackageRemediationTask, record: RemediationRecord) -> str:
        affected_sources = (
            "\n".join(f"- {source}" for source in record.affected_sources)
            or "- None specified"
        )
        return self._render_template(
            _PROMPT_TEMPLATE,
            {
                "vulnerability_id": record.vulnerability_id,
                "recipe": task.name,
                "current_version": task.current_version,
                "summary": record.summary,
                "recommendation_rationale": record.recommendation_rationale,
                "threat_model_context": record.threat_model_context,
                "affected_sources": affected_sources,
            },
        )

    def _render_template(
        self,
        template_path: Traversable,
        values: dict[str, str],
    ) -> str:
        template_name = template_path.name
        if self.config.templates_dir is not None:
            custom_template = self.config.templates_dir / template_name
            if custom_template.is_file():
                template = custom_template.read_text(encoding="utf-8")
            else:
                template = template_path.read_text(encoding="utf-8")
        else:
            template = template_path.read_text(encoding="utf-8")
        return template.format_map(values)
