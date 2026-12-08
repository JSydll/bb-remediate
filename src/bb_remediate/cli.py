"""Command-line entry points for the remediation workflow."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Callable
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

import yamale
import yaml
from yamale.schema import Schema
from yamale.yamale_error import YamaleError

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
from bb_remediate.workflow_config import AgentConfig, WorkflowConfig
from bb_remediate.workspace_manager import WorkspaceManager

logger = logging.getLogger(__name__)


def _config_path(value: str, config_dir: Path) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = config_dir / path
    return path.resolve()


@cache
def _config_schema() -> Schema:
    schema_source = (
        files("bb_remediate")
        .joinpath("schema/workflow.schema.yaml")
        .read_text(encoding="utf-8")
    )
    return yamale.make_schema(content=schema_source)


def load_config(path: Path) -> WorkflowConfig:
    """Load a schema-validated YAML workflow configuration.

    Relative paths are resolved relative to the configuration file.

    Args:
        path: YAML configuration file.

    Returns:
        The workflow configuration.

    Raises:
        OSError: If the configuration file cannot be read.
        ValueError: If the file contains invalid YAML or does not match the schema.
    """
    path = path.expanduser().resolve()
    try:
        config_values: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise ValueError(
            f"Invalid YAML workflow configuration at {path}: {error}"
        ) from error
    try:
        yamale.validate(_config_schema(), [(config_values, str(path))], strict=True)
    except YamaleError as error:
        raise ValueError(
            f"Invalid workflow configuration at {path}: {error}"
        ) from error

    config_dir = path.parent
    path_fields = (
        "product_layer",
        "sbom_path",
        "product_context",
        "remediation_records_dir",
        "state_dir",
        "templates_dir",
        "bitbake_init_script",
        "bitbake_build_dir",
    )
    for name in path_fields:
        if name in config_values and config_values[name] is not None:
            config_values[name] = _config_path(config_values[name], config_dir)
    if "workspace_roots" in config_values:
        config_values["workspace_roots"] = [
            _config_path(root, config_dir) for root in config_values["workspace_roots"]
        ]
    if "agent_config" in config_values:
        config_values["agent_config"] = AgentConfig(**config_values["agent_config"])

    config_values.setdefault(
        "remediation_records_dir", _config_path("remediation-records", config_dir)
    )
    config_values.setdefault("state_dir", _config_path(".bb-remediate", config_dir))
    return WorkflowConfig(**config_values)


def _create_remediator(config: WorkflowConfig) -> Remediator:
    bitbake = Bitbake()
    devtool = BitbakeDevtool()
    workspace_manager = WorkspaceManager(GitClient(), config)

    assessment_engine = AssessmentEngine(VulnScoutAgent(config), config)

    agent_cli = create_agent_cli(config)
    recipe_cherry_pick = RecipeCherryPickStrategy()
    layer_revision_update = LayerRevisionUpdateStrategy()
    package_upgrade = PackageUpgradeStrategy()
    revision_patcher = RevisionPatcher(
        strategies=(
            recipe_cherry_pick,
            layer_revision_update,
            package_upgrade,
        ),
    )
    upstream_patcher = OpenEmbeddedPatcher(config)
    code_patcher = CodePatcher(devtool, agent_cli, config, bitbake=bitbake)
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
    """Run the CLI command and return its process exit status."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(levelname)s: %(message)s",
    )
    try:
        remediator = _create_remediator(load_config(args.config))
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
