from pathlib import Path

import pytest


@pytest.fixture
def repository_root(pytestconfig: pytest.Config) -> Path:
    return pytestconfig.rootpath
