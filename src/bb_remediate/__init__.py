"""Shared package exports and resource paths."""

from importlib.resources import files

ASSESSMENT_BRANCH_PREFIX = "bb-remediate/assessment/"
ASSESSMENT_LAYER_BRANCH_PREFIX = f"{ASSESSMENT_BRANCH_PREFIX}layer/"
ASSESSMENT_STRATEGY_BRANCH_PREFIX = f"{ASSESSMENT_BRANCH_PREFIX}strategy/"
PATCH_BRANCH_PREFIX = "bb-remediate/patch/"
PATCH_LAYER_BRANCH_PREFIX = f"{PATCH_BRANCH_PREFIX}layer/"

TEMPLATES_PATH = files(__name__).joinpath("templates")
SCHEMAS_PATH = files(__name__).joinpath("schema")
