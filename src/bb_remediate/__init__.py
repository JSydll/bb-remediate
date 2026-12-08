"""Shared package exports and resource paths."""

from importlib.resources import files

TEMPLATES_PATH = files(__name__).joinpath("templates")
SCHEMAS_PATH = files(__name__).joinpath("schema")
