"""Shared package exports and resource paths."""

from importlib.resources import files

ASSESSMENT_BRANCH_PREFIX = "bb-remediate/assessment/"
PATCH_BRANCH_PREFIX = "bb-remediate/patch/"

TEMPLATES_PATH = files(__name__).joinpath("templates")
SCHEMAS_PATH = files(__name__).joinpath("schema")
