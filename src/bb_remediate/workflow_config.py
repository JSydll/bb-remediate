from dataclasses import dataclass, field
from pathlib import Path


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


@dataclass
class WorkflowConfig:
    """Product paths and workflow settings.

    Attributes:
        product_context: VulnScout project-context including the threat model.
        image_name: Integration image target.
        workspace_roots: Available workspace paths.
        product_layer: Product layer path.
        sbom_path: Product SBOM path.
        remediation_records_dir: Record directory.
        main_branch: Source branch.
        staging_branch: Integration branch.
        max_subprocesses: Subprocess concurrency limit.
        product_name: Product identity used by external assessment tools.
        product_variant: Product revision identity used by external assessment tools.
        state_dir: Persistent workflow state directory.
        ai: Shared provider settings for assessment and patching tools.

    Paths are stored without loading or validation.
    """

    image_name: str
    workspace_roots: list[Path]
    product_layer: Path
    sbom_path: Path
    product_context: Path
    remediation_records_dir: Path = Path("remediation-records")
    main_branch: str = "main"
    staging_branch: str = "bb-remediate/staging"
    max_subprocesses: int = 1
    product_name: str = ""
    product_variant: str = ""
    state_dir: Path = Path(".bb-remediate")
    agent_config: AgentConfig = field(default_factory=AgentConfig)
