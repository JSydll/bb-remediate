"""Command-line entry points for the remediation workflow."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from bb_remediate._version import __version__
from bb_remediate.adapters.agents import create_agent_cli
from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers
from bb_remediate.adapters.bitbake.devtool import Devtool
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.adapters.pullrequest_backend import create_pullrequest_backend
from bb_remediate.adapters.upstream.layer_history import LayerHistory
from bb_remediate.adapters.vulnscout.agent import VulnScoutAgent
from bb_remediate.adapters.yocto_security_tools.oe_patcher import (
    OpenEmbeddedPatcher,
)
from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.assessment.layer_advisor_agent import LayerAdvisorAgent
from bb_remediate.assessment.layer_assessor import LayerAssessor
from bb_remediate.patching.code_patcher import CodePatcher
from bb_remediate.patching.layer_revision_update_strategy import (
    LayerRevisionUpdateStrategy,
)
from bb_remediate.patching.package_upgrade_strategy import PackageUpgradeStrategy
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.patching.patch_scheduler import PatchSchedulerFactory
from bb_remediate.patching.recipe_cherrypick_strategy import RecipeCherryPickStrategy
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.remediator import Remediator
from bb_remediate.tasks import RemediationTaskFactory
from bb_remediate.workflow_config import WorkflowConfig, load_workflow_config
from bb_remediate.workspace_manager import WorkspaceManager

logger = logging.getLogger(__name__)


def _create_remediator(config: WorkflowConfig) -> Remediator:
    bitbake = Bitbake()
    devtool = Devtool()
    git = GitClient(config)
    layer_manager = LayerSetupManager(
        git, BitbakeLayers(), config.patcher_config.layer_setup
    )
    workspace_manager = WorkspaceManager(git, config, layer_manager)

    agent_cli = create_agent_cli(config)
    layer_history = LayerHistory(git, layer_manager, bitbake)
    layer_advisor = (
        LayerAdvisorAgent(agent_cli, config)
        if config.agent_config.model is not None
        else None
    )
    layer_assessor = LayerAssessor(
        layer_history,
        config.patcher_config,
        advisor=layer_advisor,
    )
    assessment_engine = AssessmentEngine(
        VulnScoutAgent(config),
        config,
        layer_assessor=layer_assessor,
    )
    pullrequest_backend = create_pullrequest_backend(config)
    recipe_version_update_cherrypick = RecipeCherryPickStrategy(
        git, layer_manager, bitbake, config.patcher_config, pullrequest_backend
    )
    layer_revision_update = LayerRevisionUpdateStrategy(git, layer_manager, bitbake)
    package_upgrade = PackageUpgradeStrategy(
        build_sbom_path=config.build_sbom_path,
    )
    revision_patcher = RevisionPatcher(
        strategies=(
            recipe_version_update_cherrypick,
            layer_revision_update,
            package_upgrade,
        ),
        config=config.patcher_config,
        workflow_config=config,
    )
    upstream_patcher = OpenEmbeddedPatcher(config, trust=config.upstream_backport_trust)
    code_patcher = CodePatcher(devtool, agent_cli, config, bitbake=bitbake, git=git)
    patch_engine = PatchEngine(
        revision_patcher,
        upstream_patcher,
        code_patcher,
        config,
    )

    patch_scheduler_factory = PatchSchedulerFactory()
    task_factory = RemediationTaskFactory(
        config,
        workspace_manager,
        pullrequest_backend,
    )

    return Remediator(
        config,
        workspace_manager,
        assessment_engine,
        patch_engine,
        bitbake,
        pullrequest_backend,
        task_factory,
        patch_scheduler_factory,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bb-remediate",
        description="Assess and remediate vulnerabilities in a BitBake product.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        default="WARNING",
        help="central logging verbosity (default: WARNING)",
    )
    parser.add_argument(
        "--dryrun",
        action="store_true",
        help="skip all writing operations (commits, pushes, pull requests, "
        "files) and log them on debug level instead; implies --log-level DEBUG",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("assess", "patch", "run"):
        command = commands.add_parser(name, help=f"run the {name} workflow")
        command.add_argument(
            "-c",
            "--config",
            type=Path,
            required=True,
            help="path to a YAML workflow configuration",
        )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI command and return its process exit status.

    Args:
        argv: Optional command-line arguments; defaults to ``sys.argv``.

    Returns:
        Process exit status, where zero indicates success.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.dryrun else getattr(logging, args.log_level),
        format="%(levelname)s: %(message)s",
    )
    try:
        config = replace(load_workflow_config(args.config), dry_run=args.dryrun)
        remediator = _create_remediator(config)
        operation: Callable[[], bool] = {
            "assess": remediator.assess,
            "patch": remediator.patch,
            "run": remediator.run,
        }[args.command]
        if operation():
            return 0
        logger.error(f"{args.command.capitalize()} workflow failed")
        return 1
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        logger.error(f"{error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
