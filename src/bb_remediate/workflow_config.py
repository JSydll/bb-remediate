from dataclasses import dataclass
from pathlib import Path


@dataclass
class WorkflowConfig:
    """Product paths, workflow settings, and concurrency limit.

    Attributes:
        product_context: Product context file.
        threat_model: Threat model file.
        image_name: Integration image target.
        workspace_roots: Available workspace paths.
        product_layer: Product layer path.
        sbom_path: Product SBOM path.
        remediation_records_dir: Record directory.
        main_branch: Source branch.
        staging_branch: Integration branch.
        max_subprocesses: Subprocess concurrency limit.

    Note:
        Paths are stored without loading or validation.
    """

    product_context: Path
    threat_model: Path
    image_name: str
    workspace_roots: list[Path]
    product_layer: Path
    sbom_path: Path
    remediation_records_dir: Path = Path("remediation-records")
    main_branch: str = "main"
    staging_branch: str = "bb-remediate/staging"
    max_subprocesses: int
    
