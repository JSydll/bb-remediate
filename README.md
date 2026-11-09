# bb_remediate

A workflow-as-code implementation for automated vulnerability remediation in bitbake-based embedded Linux projects.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test,docs]"
```

## Tests

```bash
pytest
```