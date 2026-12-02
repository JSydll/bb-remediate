# Implementation concept

Wrap `yocto-security-tools` behind an abstract patcher interface, configured once and invoked once per CVE.

## Repository adapter behavior

The repository implements this flow with `OpenEmbeddedPatcher`,
`CveMetadataExtractor`, and `CveAgent` in `oe_patcher.py`. Construct
`OpenEmbeddedPatcher` with a `WorkflowConfig`; `patch(task, workspace)` uses
the assigned `TaskWorkspace` for its working directory and subprocess
environment. Metadata is isolated under that workspace's state directory.
The configured BitBake init script is sourced by the workspace manager before
operations start; alternatively, the process must already have a suitable
BitBake environment. The adapter uses the configured `agent_config` and
`product_layer`, verifies the AI backend at setup, and processes CVEs
sequentially within a package task. Credentials remain in the environment and
trust mode stays disabled unless explicitly enabled.

## 1. Installation

```toml
# pyproject.toml
[project]
requires-python = ">=3.11"
dependencies = ["yocto-security-tools"]
```

```bash
python -m pip install .
```

Run the Python wrapper from a shell where the Yocto environment has been sourced:

```bash
source oe-init-build-env
python patch_cves.py
```

The process requires `BBPATH` and the relevant Yocto commands on `PATH`.

## 2. Abstract interface

```python
from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class PatchResult:
    cve_id: str
    returncode: int
    succeeded: bool


class Patcher(ABC):
    @abstractmethod
    def setup(self) -> None:
        """Perform one-time dependency and provider validation."""

    @abstractmethod
    def patch(self, cve_id: str) -> PatchResult:
        """Autonomously process exactly one CVE."""
```

## 3. Central controller

```python
import os
import re
import shutil
import subprocess
from pathlib import Path


class YoctoSecurityPatcher(Patcher):
    def __init__(
        self,
        metadata_file: Path,
        *,
        provider: str = "openai",
        model: str | None = None,
        base_url: str | None = None,
        api_key_env: str = "OPENAI_API_KEY",
        meta_layer: Path | None = None,
        trust: bool = False,
    ):
        self.metadata_file = metadata_file
        self.provider = provider
        self.model = model
        self.base_url = base_url
        self.api_key_env = api_key_env
        self.meta_layer = meta_layer
        self.trust = trust
        self.env = os.environ.copy()

    def setup(self) -> None:
        if not self.env.get("BBPATH"):
            raise RuntimeError(
                "Yocto build environment is not sourced: BBPATH is unset"
            )

        required = ["cve-metadata-extractor", "cve-agent"]
        missing = [name for name in required if shutil.which(name) is None]
        if missing:
            raise RuntimeError(f"Missing executables: {', '.join(missing)}")

        self.metadata_file.parent.mkdir(parents=True, exist_ok=True)

        if self.provider == "openai":
            if not self.model:
                raise RuntimeError("An OpenAI-compatible model is required")
            self.env["CVE_AGENT_OPENAI_MODEL"] = self.model

            if self.base_url:
                self.env["CVE_AGENT_OPENAI_BASE_URL"] = self.base_url

            if self.api_key_env != "OPENAI_API_KEY":
                self.env["CVE_AGENT_OPENAI_API_KEY_ENV"] = self.api_key_env

            if not self.base_url or "127.0.0.1" in self.base_url:
                # Loopback Ollama or another keyless endpoint.
                pass
            elif not os.environ.get(self.api_key_env):
                raise RuntimeError(
                    f"Provider key environment variable {self.api_key_env} is unset"
                )

        verify = subprocess.run(
            ["cve-agent", "--backend", self.provider, "--verify-backend"],
            env=self.env,
            check=False,
        )
        if verify.returncode != 0:
            raise RuntimeError(
                f"AI backend verification failed: exit {verify.returncode}"
            )

    def patch(self, cve_id: str) -> PatchResult:
        if not re.fullmatch(r"CVE-\d{4}-\d+", cve_id):
            raise ValueError(f"Invalid CVE identifier: {cve_id}")

        subprocess.run(
            [
                "cve-metadata-extractor",
                "--cve-id",
                cve_id,
                "--output",
                str(self.metadata_file),
            ],
            env=self.env,
            check=True,
        )

        command = [
            "cve-agent",
            "--backend",
            self.provider,
            "--cve-id",
            cve_id,
            "--cve-info",
            str(self.metadata_file),
        ]

        if self.model:
            command += ["--model", self.model]
        if self.base_url:
            command += ["--openai-base-url", self.base_url]

        if self.meta_layer:
            command += ["--meta-layer", str(self.meta_layer)]
        if self.trust:
            command.append("--trust")

        result = subprocess.run(command, env=self.env, check=False)
        return PatchResult(
            cve_id=cve_id,
            returncode=result.returncode,
            succeeded=result.returncode == 0,
        )
```

## 4. Local Ollama setup

```bash
ollama serve
ollama pull your-tool-capable-model
```

```python
patcher = YoctoSecurityPatcher(
    metadata_file=Path("work/cve-metadata.json"),
    provider="openai",
    model="your-tool-capable-model",
    base_url="http://127.0.0.1:11434/v1",
)
patcher.setup()
```

Loopback Ollama normally needs no API key.

## 5. Remote OpenAI-compatible setup

```bash
export REMOTE_MODEL_API_KEY="from-secret-store"
```

```python
patcher = YoctoSecurityPatcher(
    metadata_file=Path("work/cve-metadata.json"),
    provider="openai",
    model="provider-model-name",
    base_url="https://models.example/v1",
    api_key_env="REMOTE_MODEL_API_KEY",
)
```

Remote endpoints require HTTPS and explicit consent through `CVE_AGENT_OPENAI_ALLOW_REMOTE=true` or `--openai-allow-remote`. Plain HTTP requires the separate insecure-HTTP opt-in. API-key values must remain in environment variables or a secret store, not command-line arguments or configuration files.

## 6. Named provider profiles

```ini
# etc/openai-production.cfg
[openai]
base_url = https://models.example/v1
model = approved-model-name
api_key_env = REMOTE_MODEL_API_KEY
allow_remote_endpoint = true
allow_insecure_remote_http = false
max_steps = 20
max_tool_calls = 100
```

```bash
export CVE_AGENT_OPENAI_CONFIG_DIR="$PWD/etc"
export REMOTE_MODEL_API_KEY="from-secret-store"
cve-agent --backend openai-production --verify-backend
```

Profiles are useful for validated, repeatable endpoint policies. Profile CLI settings take precedence, followed by profiles, environment variables, and defaults.

## 7. Multiple-CVE usage

```python
patcher = YoctoSecurityPatcher(
    metadata_file=Path("work/cve-metadata.json"),
    provider="openai",
    model="your-tool-capable-model",
    base_url="http://127.0.0.1:11434/v1",
    meta_layer=Path("../meta-myproduct"),
)

patcher.setup()

for cve_id in (
    "CVE-2024-1234",
    "CVE-2024-5678",
):
    result = patcher.patch(cve_id)
    if not result.succeeded:
        print(f"{cve_id}: needs review, exit={result.returncode}")
```

## 8. Exit-code handling

Exit codes `1`, `3`, and `4` represent recoverable conflict, ptest, or build failures and can be handled by `cve-agent`. Terminal metadata or checkout failures should be recorded and not retried automatically. The agent adds exit codes `13–15` for trust denial, internal error, and session timeout.

Do not enable `trust=True` unless human review can occur elsewhere. Remote providers may receive source, diffs, Git messages, and build output. GitHub Copilot is not one of the native providers; it requires a separately reviewed custom `AIBackend` plugin.