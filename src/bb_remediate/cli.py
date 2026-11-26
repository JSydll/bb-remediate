"""Command-line entry points for the remediation workflow."""

from bb_remediate.workflow_config import WorkflowConfig


def do_assess(config: WorkflowConfig) -> None:
    """Run assessment for one product.

    Args:
        config: Product workflow configuration.
    """


def do_patch(config: WorkflowConfig) -> None:
    """Run patching for one product.

    Args:
        config: Product workflow configuration.
    """


def do_run(config: WorkflowConfig) -> None:
    """Run assessment and patching for one product.

    Args:
        config: Product workflow configuration.
    """


def main() -> int:
    """Run the CLI command.

    Returns:
        Process exit status.
    """
