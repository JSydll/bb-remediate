"""CVE patching adapters for Yocto Security Tools.

Provides adapters to extract package CVE metadata and delegate AI-assisted upstream
patch discovery and backporting to the Yocto Security Tools command-line tools.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit

from bb_remediate.adapters.yocto_security_tools import SANDBOXED_GIT_TOOL
from bb_remediate.diagnostics import traced
from bb_remediate.patching import UpstreamPatcher
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import AgentConfig, WorkflowConfig, direct_openai_url
from bb_remediate.workspace import Workspace

_CVE_ID = re.compile(r"CVE-\d{4}-\d+")

_METADATA_EXTRACTOR = "cve-metadata-extractor"
_CVE_AGENT = "cve-agent"
_CVE_CORRECTOR = "cve-corrector"
_CVE_AGENT_ENTRYPOINT = (
    "bb_remediate.adapters.yocto_security_tools.cve_agent_entrypoint"
)

_PATCHER_STATE_DIR = Path("oe-patcher")
_CVE_METADATA_FILE = "cve-metadata.json"


@traced
class OpenEmbeddedPatcher(UpstreamPatcher):
    """Uses Yocto Security Tools to find and backport upstream fixes."""

    def __init__(
        self,
        config: WorkflowConfig,
        trust: bool = True,
    ) -> None:
        """Initialize the OpenEmbedded patching adapter.

        Args:
            config: Workflow settings, including state and agent configuration.
            trust: Whether to auto-confirm cve-agent's trust-mode warning.
        """
        self.config = config
        self.metadata_file = config.state_dir / _PATCHER_STATE_DIR / _CVE_METADATA_FILE
        self.extractor = CveMetadataExtractor(self.metadata_file)
        self.agent = CveAgent(
            config.agent_config,
            self.metadata_file,
            config.product_layer,
            trust=trust,
        )
        self._setup = False
        self._setup_lock = Lock()

    def setup(self, workspace: Workspace) -> None:
        """Validate the Yocto environment and selected AI backend once.

        Args:
            workspace: Prepared task workspace with the sourced Yocto environment.

        Raises:
            RuntimeError: If the Yocto environment is not sourced, required
                tools are missing, or backend verification fails.
        """
        self._validate_workspace(workspace)
        with self._setup_lock:
            if self._setup:
                return
            workspace.state_dir.mkdir(parents=True, exist_ok=True)
            self.agent.verify_backend(workspace)
            self._setup = True

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Extract metadata and invoke the agent for each CVE in a package task.

        Args:
            task: Package task containing CVE findings.

        Returns:
            ``True`` if every CVE was processed successfully, otherwise ``False``.
        """
        if not task.records:
            return False
        metadata_file = workspace.state_dir / _PATCHER_STATE_DIR / _CVE_METADATA_FILE
        metadata_file.parent.mkdir(parents=True, exist_ok=True)
        self.setup(workspace)

        for cve_id in task.records:
            if not self.extractor.extract(
                task,
                cve_id,
                workspace,
                output_file=metadata_file,
            ):
                return False
            if not self.agent.patch(
                cve_id,
                workspace,
                metadata_file=metadata_file,
            ):
                return False
        return True

    def _validate_workspace(self, workspace: Workspace) -> None:
        if not workspace.env.get("BBPATH"):
            raise RuntimeError(
                "Yocto build environment is not sourced: BBPATH is unset"
            )
        executables = [_METADATA_EXTRACTOR, _CVE_CORRECTOR]
        executables.append("copilot" if self.agent.backend == "github" else _CVE_AGENT)
        if self.agent.backend == "github":
            executables.append(sys.executable)
            executables.append(SANDBOXED_GIT_TOOL)
        missing = [
            executable
            for executable in executables
            if shutil.which(executable, path=workspace.env.get("PATH")) is None
        ]
        if missing:
            raise RuntimeError(
                f"Missing Yocto Security Tools executables: {', '.join(missing)}"
            )


class CveMetadataExtractor:
    """Adapts the cve-metadata-extractor for one package CVE at a time."""

    def __init__(self, metadata_file: Path) -> None:
        """Initialize the metadata extractor.

        Args:
            metadata_file: Path where extracted CVE metadata is written.
        """
        self.metadata_file = metadata_file

    def extract(
        self,
        task: PackageRemediationTask,
        cve_id: str,
        workspace: Workspace,
        *,
        output_file: Path | None = None,
    ) -> bool:
        """Write upstream fix metadata for one CVE.

        Args:
            task: Package context for the CVE.
            cve_id: Vulnerability identifier to extract.

        Returns:
            ``True`` on success, otherwise ``False``.

        Raises:
            ValueError: If ``cve_id`` is not a valid CVE identifier.
        """
        _validate_cve_id(cve_id)
        metadata_file = output_file or self.metadata_file
        result = workspace.run(
            [
                _METADATA_EXTRACTOR,
                "--cve-id",
                cve_id,
                "--cve-component-name",
                task.name,
                "--cve-component-version",
                task.current_version,
                "--output",
                str(metadata_file),
            ],
        )
        return result.returncode == 0


class CveAgent:
    """Adapts the AI-assisted cve-agent backporting workflow."""

    def __init__(
        self,
        config: AgentConfig,
        metadata_file: Path,
        meta_layer: Path,
        *,
        trust: bool = True,
    ) -> None:
        """Initialize the CVE agent adapter.

        Args:
            config: AI agent provider, model, credentials, and URL settings.
            metadata_file: Path containing metadata extracted for a CVE.
            meta_layer: Product metadata layer to use for patching.
            trust: Whether to pass and auto-confirm cve-agent's trust mode.

        Raises:
            RuntimeError: If OpenAI-compatible model settings are incomplete or
                required provider credentials are unavailable.
        """
        self.config = config
        self.metadata_file = metadata_file
        self.meta_layer = meta_layer
        self.trust = trust
        if config.provider in {"openai", "azure", "local"}:
            self.backend = "openai"
        elif config.provider == "github":
            self.backend = "github"
        else:
            raise ValueError(
                f"Unsupported cve-agent provider {config.provider!r}; "
                "choose openai, azure, local, or github"
            )
        if not config.model or not config.model.strip():
            raise RuntimeError("An AI model is required for cve-agent")
        if not config.credential_env or not config.credential_env.isidentifier():
            raise RuntimeError(
                "AI credential setting must be an environment variable name"
            )
        if config.provider == "openai":
            direct_openai_url(config)
        elif config.provider == "local":
            if not config.base_url or not _is_loopback_url(config.base_url):
                raise RuntimeError("The local provider requires a loopback base URL")
        elif config.provider == "azure" and (
            not config.base_url or urlsplit(config.base_url).scheme != "https"
        ):
            raise RuntimeError("The azure provider requires an HTTPS base URL")

    def verify_backend(self, workspace: Workspace | None = None) -> None:
        """Verify that the configured AI backend responds before patching.

        Args:
            workspace: Optional prepared workspace used to run verification.

        Raises:
            RuntimeError: If the backend verification process exits unsuccessfully.
        """
        command = self._command("--verify-backend")
        result = (
            workspace.run(
                command,
                env=self._environment_overrides(workspace.env),
                unset_env=self._environment_to_unset(workspace.env),
            )
            if workspace
            else subprocess.run(
                command,
                env=self._complete_environment(os.environ),
                check=False,
            )
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"AI backend verification failed: exit {result.returncode}"
            )

    def patch(
        self,
        cve_id: str,
        workspace: Workspace | None = None,
        *,
        metadata_file: Path | None = None,
    ) -> bool:
        """Invoke cve-agent for one CVE using the extracted metadata.

        Args:
            cve_id: Vulnerability identifier to patch.

        Returns:
            ``True`` on success, otherwise ``False``.

        Raises:
            ValueError: If ``cve_id`` is not a valid CVE identifier.
        """
        _validate_cve_id(cve_id)
        command = self._command(
            "--cve-id",
            cve_id,
            "--cve-info",
            str(metadata_file or self.metadata_file),
        )
        meta_layer = self.meta_layer
        if workspace and meta_layer and not meta_layer.is_absolute():
            meta_layer = workspace.root / meta_layer
        if meta_layer:
            command.extend(["--meta-layer", str(meta_layer)])
        if self.trust:
            command.append("--trust")
        elif not sys.stdin.isatty():
            raise RuntimeError(
                "Interactive cve-agent review requires an available terminal; "
                "set upstream_backport_trust=true for headless execution"
            )

        result = (
            workspace.run(
                command,
                env=self._environment_overrides(workspace.env),
                unset_env=self._environment_to_unset(workspace.env),
                input="y\n" if self.trust else None,
            )
            if workspace
            else subprocess.run(
                command,
                env=self._complete_environment(os.environ),
                input="y\n" if self.trust else None,
                text=True,
                check=False,
            )
        )
        return result.returncode == 0

    def _command(self, *arguments: str) -> list[str]:
        prefix = (
            [sys.executable, "-m", _CVE_AGENT_ENTRYPOINT]
            if self.backend == "github"
            else [_CVE_AGENT]
        )
        command = [
            *prefix,
            "--backend",
            self.backend,
            "--model",
            self.config.model or "",
            *arguments,
        ]
        if self.backend == "openai":
            base_url = (
                direct_openai_url(self.config)
                if self.config.provider == "openai"
                else self.config.base_url or ""
            )
            command.extend(["--openai-base-url", base_url])
            if self.config.provider != "local":
                command.extend(["--openai-api-key-env", self.config.credential_env])
        return command

    def _environment_overrides(self, environ: Mapping[str, str]) -> dict[str, str]:
        overrides: dict[str, str] = {}
        model = self.config.model or ""
        if self.backend == "github":
            credential = environ.get(self.config.credential_env)
            if not credential:
                raise RuntimeError(
                    "Provider key environment variable "
                    f"{self.config.credential_env} is unset"
                )
            overrides["COPILOT_GITHUB_TOKEN"] = credential
            return overrides

        base_url = (
            direct_openai_url(self.config)
            if self.config.provider == "openai"
            else self.config.base_url or ""
        )
        overrides.update(
            {
                "CVE_AGENT_OPENAI_MODEL": model,
                "CVE_AGENT_OPENAI_BASE_URL": base_url,
                "CVE_AGENT_OPENAI_ALLOW_INSECURE_REMOTE_HTTP": "false",
            }
        )
        if self.config.provider == "local":
            overrides["CVE_AGENT_OPENAI_ALLOW_REMOTE"] = "false"
            return overrides
        credential = environ.get(self.config.credential_env)
        if not credential:
            raise RuntimeError(
                "Provider key environment variable "
                f"{self.config.credential_env} is unset"
            )
        overrides.update(
            {
                "CVE_AGENT_OPENAI_API_KEY_ENV": self.config.credential_env,
                self.config.credential_env: credential,
                "CVE_AGENT_OPENAI_ALLOW_REMOTE": "true",
            }
        )
        if self.config.provider == "azure":
            parsed = urlsplit(base_url)
            if not parsed.hostname:
                raise RuntimeError("Azure OpenAI base URL has no hostname")
        return overrides

    def _environment_to_unset(self, environ: Mapping[str, str]) -> tuple[str, ...]:
        if self.backend == "github":
            inherited = tuple(name for name in environ if name.startswith("COPILOT_"))
            return inherited + (
                "GH_TOKEN",
                "GITHUB_TOKEN",
                "GH_ENTERPRISE_TOKEN",
                "GITHUB_ENTERPRISE_TOKEN",
            )
        inherited = tuple(
            name for name in environ if name.startswith("CVE_AGENT_OPENAI_")
        )
        return inherited + (
            "OPENAI_BASE_URL",
            "OPENAI_API_KEY",
        )

    def _complete_environment(self, environ: Mapping[str, str]) -> dict[str, str]:
        environment = dict(environ)
        for name in self._environment_to_unset(environ):
            environment.pop(name, None)
        environment.update(self._environment_overrides(environ))
        return environment


def _validate_cve_id(cve_id: str) -> None:
    if not _CVE_ID.fullmatch(cve_id):
        raise ValueError(f"Invalid CVE identifier: {cve_id}")


def _is_loopback_url(url: str | None) -> bool:
    if not url:
        return False
    hostname = urlsplit(url).hostname
    if hostname is None:
        return False
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False
