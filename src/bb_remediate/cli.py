"""Command-line entry points for the remediation workflow."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Callable
from pathlib import Path

from bb_remediate._version import __version__
from bb_remediate.adapters.agents import create_agent_cli
from bb_remediate.adapters.bitbake import Bitbake
from bb_remediate.adapters.bitbake_devtool import BitbakeDevtool
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.pullrequest_backend import create_pullrequest_backend
from bb_remediate.adapters.vulnscout.agent import VulnScoutAgent
from bb_remediate.adapters.yocto_security_tools.oe_patcher import (
    OpenEmbeddedPatcher,
)
from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.patching.code_patcher import CodePatcher
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.patching.patch_scheduler import PatchSchedulerFactory
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.patching.revision_strategy import (
    LayerRevisionUpdateStrategy,
    PackageUpgradeStrategy,
    RecipeCherryPickStrategy,
)
from bb_remediate.remediator import Remediator
from bb_remediate.tasks import RemediationTaskFactory
from bb_remediate.workflow_config import WorkflowConfig, load_workflow_config
from bb_remediate.workspace_manager import WorkspaceManager

logger = logging.getLogger(__name__)

_UNSUPPORTED_REVISION_STRATEGIES = frozenset(
    {
        "recipe_version_update_cherrypick",
        "layer_revision_update",
        "package_upgrade",
    }
)


def _validate_cli_strategies(config: WorkflowConfig) -> None:
    patching = config.patcher_config
    unsupported = {
        name
        for name in _UNSUPPORTED_REVISION_STRATEGIES
        if patching.is_enabled(name)
        or any(patching.is_enabled(name, layer) for layer in patching.upstream_layers)
    }
    if unsupported:
        raise ValueError(
            "CLI revision strategies have no operations configured: "
            f"{', '.join(sorted(unsupported))}. "
            "Disable them globally and in layer overrides."
        )


def _create_remediator(config: WorkflowConfig) -> Remediator:
    bitbake = Bitbake()
    devtool = BitbakeDevtool()
    git = GitClient()
    workspace_manager = WorkspaceManager(git, config)

    agent_cli = create_agent_cli(config)
    assessment_engine = AssessmentEngine(
        VulnScoutAgent(config),
        config,
    )
    recipe_version_update_cherrypick = RecipeCherryPickStrategy()
    layer_revision_update = LayerRevisionUpdateStrategy()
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
    )
    upstream_patcher = OpenEmbeddedPatcher(config)
    code_patcher = CodePatcher(devtool, agent_cli, config, bitbake=bitbake, git=git)
    patch_engine = PatchEngine(
        revision_patcher,
        upstream_patcher,
        code_patcher,
        config,
    )

    patch_scheduler_factory = PatchSchedulerFactory()
    pullrequest_backend = create_pullrequest_backend(config)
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
        default="INFO",
        help="logging verbosity (default: INFO)",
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
        level=getattr(logging, args.log_level),
        format="%(levelname)s: %(message)s",
    )
    try:
        config = load_workflow_config(args.config)
        _validate_cli_strategies(config)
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
