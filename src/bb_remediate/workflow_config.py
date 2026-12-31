"""Load and represent workflow configuration."""

from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yamale
import yaml
from yamale.schema import Schema
from yamale.yamale_error import YamaleError

from bb_remediate import SCHEMAS_PATH
from bb_remediate.adapters.agents import AgentCLIType
from bb_remediate.adapters.pullrequest_backend import PullRequestBackendType
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    PatcherStrategy,
    parse_patcher_config,
)

OPENAI_DEFAULT_BASE_URL = "https://api.openai.com/v1"


@dataclass(frozen=True)
class AgentConfig:
    """AI settings shared by assessment and patching integrations.

    Credentials are read from the named environment variable and are never
    stored directly in workflow configuration.

    Attributes:
        provider: AI provider identifier.
        model: Model name understood by the configured provider.
        base_url: Optional provider endpoint URL.
        credential_env: Environment variable containing provider credentials.
    """

    provider: str = "openai"
    model: str | None = None
    base_url: str | None = None
    credential_env: str = "OPENAI_API_KEY"


def direct_openai_url(config: AgentConfig) -> str:
    """Resolve the canonical direct OpenAI API root.

    Args:
        config: Shared AI provider configuration.

    Returns:
        The configured URL, or the canonical OpenAI API root when omitted.

    Raises:
        ValueError: If the provider is not direct OpenAI or the configured URL
            is not a safely normalized form of the canonical endpoint.
    """
    if config.provider != "openai":
        raise ValueError("The direct OpenAI URL applies only to provider 'openai'")
    configured = (config.base_url or OPENAI_DEFAULT_BASE_URL).strip()
    parsed = urlsplit(configured)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("OpenAI base URL has an invalid port") from error
    if (
        parsed.scheme.lower() != "https"
        or parsed.hostname != "api.openai.com"
        or port not in {None, 443}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path.rstrip("/") != "/v1"
    ):
        raise ValueError(
            f"Direct OpenAI base URL must normalize to {OPENAI_DEFAULT_BASE_URL}"
        )
    return OPENAI_DEFAULT_BASE_URL


@dataclass
class WorkflowConfig:
    """Product paths and workflow settings.

    Attributes:
        sbom_path: Product SBOM path.
        workspace_roots: Repository clones with build caches; first is
            integration, remaining paths are used for task work, and the first
            is shared when it is the only configured path.
        product_name: Product identity used by external assessment tools.
        product_variant: Product revision identity used by external assessment tools.
        product_layer: Product layer path.
        product_context: VulnScout project-context including the threat model.
        remediation_records_dir: Record directory relative to each workspace.
        image_name: Integration image target.
        main_branch: Source branch.
        staging_branch: Integration branch.
        bitbake_init_script: Optional Yocto environment setup script. When set,
            it is sourced separately for each workspace with that workspace's
            configured build directory.
        bitbake_build_dir: Build directory relative to each workspace root.
            Defaults to the workspace root. Absolute paths must not be shared
            by multiple workspaces.
        build_sbom_path: Optional SBOM path emitted by a per-task image build.
        state_dir: Persistent workflow state directory.
        templates_dir: Optional directory containing workflow prompts,
            commit-message, and pull-request-body templates. When omitted,
            templates bundled with the package are used.
        max_workers: Subprocess concurrency limit.
        agent_config: Shared provider settings for assessment and patching tools.
        agent_cli: Coding-agent CLI implementation selected for AI patchers.
        upstream_backport_trust: Auto-confirm agentic patching trust mode.
            Generated patches still require the workflow's downstream review gates.
        patcher_config: Strategy availability and per-layer writability
            configuration.
        dry_run: Runtime-only switch (not read from YAML) that replaces
            writing operations by debug output.

    Paths are stored without loading or validation. ``build_sbom_path`` is
    absolute or relative to each task workspace's BitBake build directory.
    """

    sbom_path: Path
    workspace_roots: list[Path]
    product_name: str
    product_variant: str
    product_layer: Path
    product_context: Path
    remediation_records_dir: Path = Path("remediation-records")
    image_name: str = field(kw_only=True)
    main_branch: str = "main"
    staging_branch: str = "bb-remediate/staging"
    bitbake_init_script: Path | None = None
    bitbake_build_dir: Path | None = None
    build_sbom_path: Path | None = field(default=None, kw_only=True)
    state_dir: Path = Path(".bb-remediate")
    templates_dir: Path | None = None
    max_workers: int = 1
    agent_config: AgentConfig = field(default_factory=AgentConfig)
    agent_cli: AgentCLIType = AgentCLIType.COPILOT
    upstream_backport_trust: bool = True
    pullrequest_backend: PullRequestBackendType = PullRequestBackendType.GITHUB
    patcher_config: PatcherConfig = field(default_factory=PatcherConfig)
    dry_run: bool = False
    patching: PatcherConfig = field(default_factory=PatcherConfig, init=False)

    def __post_init__(self) -> None:
        """Keep the YAML-named field aligned with the patcher config."""
        self.patching = self.patcher_config
        self.agent_cli = AgentCLIType(self.agent_cli)
        self.pullrequest_backend = PullRequestBackendType(self.pullrequest_backend)


def _config_path(value: str, config_dir: Path) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = config_dir / path
    return path.resolve()


@cache
def _config_schema() -> Schema:
    schema_source = SCHEMAS_PATH.joinpath("workflow_config.yaml").read_text(
        encoding="utf-8"
    )
    return yamale.make_schema(content=schema_source)


@cache
def patch_strategy_names() -> tuple[PatcherStrategy, ...]:
    """Return the supported remediation strategy identifiers."""
    return tuple(PatcherStrategy)


def load_workflow_config(path: Path) -> WorkflowConfig:
    """Load a schema-validated YAML workflow configuration.

    Relative paths are resolved relative to the configuration file, except
    ``remediation_records_dir`` and ``bitbake_build_dir``, which are relative
    to each workspace root, and ``build_sbom_path``, which is relative to each
    workspace's build directory.

    Args:
        path: YAML configuration file.

    Returns:
        The parsed workflow configuration.

    Raises:
        OSError: If the configuration file cannot be read.
        ValueError: If the YAML is invalid or the configuration does not match
            the schema.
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
        "state_dir",
        "templates_dir",
        "bitbake_init_script",
    )
    for name in path_fields:
        if name in config_values and config_values[name] is not None:
            config_values[name] = _config_path(config_values[name], config_dir)
    for name in ("remediation_records_dir", "bitbake_build_dir", "build_sbom_path"):
        if config_values.get(name) is not None:
            config_values[name] = Path(config_values[name]).expanduser()
    if "workspace_roots" in config_values:
        config_values["workspace_roots"] = [
            _config_path(root, config_dir) for root in config_values["workspace_roots"]
        ]
    if "agent_config" in config_values:
        config_values["agent_config"] = AgentConfig(**config_values["agent_config"])
    if "agent_cli" in config_values:
        config_values["agent_cli"] = AgentCLIType(config_values["agent_cli"])
    if "patching" in config_values:
        config_values["patcher_config"] = parse_patcher_config(
            config_values.pop("patching")
        )

    config_values.setdefault("state_dir", _config_path(".bb-remediate", config_dir))
    return WorkflowConfig(**config_values)
