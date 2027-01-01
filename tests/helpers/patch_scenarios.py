"""Shared patch workflow setup."""

from tests.helpers.environment import WorkflowEnv

PATCH_PREFIX = "bb-remediate/patch/"
ALPHA, BETA = "alpha", "beta"


def _approve_two(workflow: WorkflowEnv) -> None:
    workflow.write_sbom({ALPHA: ("1.0", ["CVE-1"]), BETA: ("1.0", ["CVE-2"])})
    workflow.seed_record(recipe=ALPHA, vulnerability="CVE-1", version="1.0")
    workflow.seed_record(
        recipe=BETA, vulnerability="CVE-2", version="1.0", severity="MEDIUM"
    )


def _branch(recipe: str) -> str:
    return f"{PATCH_PREFIX}{recipe}"
