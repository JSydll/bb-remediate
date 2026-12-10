#!/usr/bin/env bash

# Run the repository checks (format, lint, unit and integration tests).
# Stops on the first failure. Used by the "check" GitHub workflow and locally.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "==> Checking formatting (ruff format --check)"

python -m ruff format --check --diff .

echo "==> Checking linting (ruff check)"

python -m ruff check --output-format=full .

echo "==> Running unit tests"

python -m pytest -vv tests/unit

if [[ -d tests/integration ]]; then
    echo "==> Running integration tests"

    python -m pytest -vv tests/integration
else
    echo "==> No integration tests found, skipping"
fi
