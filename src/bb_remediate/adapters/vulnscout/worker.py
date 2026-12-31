"""Run VulnScout in isolated workers with private caches and result files.

Each worker has its own persistent cache, so workers can assess different
packages concurrently without sharing VulnScout's SQLite database. A job starts
the worker's local API privately, processes that package's CVEs through the CLI,
fetches the resulting assessment records over localhost, and atomically writes
the enriched JSON to the worker's mounted results directory. No API port is
published to the host.
"""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from bb_remediate._version import __version__
from bb_remediate.workflow_config import WorkflowConfig, direct_openai_url

_IMAGE = f"bb-remediate-vulnscout:{__version__}"
_CONTAINER_CACHE = "/cache/vulnscout"
_CONTAINER_OUTPUTS = "/scan/outputs"
_CONTAINER_CONFIG = "/etc/vulnscout/config.env"
_CONTAINER_RESULTS = "/scan/results"
_CONTAINER_SBOM_IMPORT = "/imports/bb-remediate-project.spdx.json"
_CONTAINER_CONTEXT_IMPORT = "/imports/bb-remediate-context.json"
_CONTAINER_ENV_ARGS = (
    "--env",
    "FLASK_RUN_HOST=127.0.0.1",
    "--env",
    "FLASK_RUN_PORT=7275",
)
_CONTAINER_WORKER_SCRIPT = "/opt/bb-remediate/vulnscout-worker.py"
_WORKER_HELPER_COMMAND = ("python3", _CONTAINER_WORKER_SCRIPT)
_VULNSCOUT_ENTRYPOINT = "/scan/src/entrypoint.sh"
_PROJECT_STATE_MARKER = ".vulnscout-project-state"
_SUPPORTED_PROVIDERS = {"github", "openai", "azure", "anthropic", "local"}
_VULNSCOUT_API_STARTUP_TIMEOUT = 60


@dataclass(frozen=True)
class VulnScoutAssessmentResult:
    """Enriched worker result and the durable JSON file written by the worker.

    Attributes:
        report: Original JSON report emitted by VulnScout's AI-assessment CLI.
        assessments: Assessment records fetched from the worker-local REST API,
            keyed by assessment ID.
        result_file: Host path to the atomically persisted enriched JSON report.
    """

    report: dict[str, Any]
    assessments: dict[str, dict[str, Any]]
    result_file: Path


class VulnScoutWorker:
    """Orchestrates jobs for one isolated VulnScout worker.

    ``worker_id`` selects a private cache, config, and results directory below
    ``WorkflowConfig.state_dir``. Different IDs can run concurrently because
    they never mount the same SQLite database. A lock rejects concurrent use
    of the same ID across threads or processes.

    For an assessment job, a temporary daemon container reuses this worker's
    cache. Its REST API is started on container-local loopback only. The package
    CLI operation runs to completion before the worker fetches each generated
    assessment record over that private API and writes one atomic JSON result
    file to the mounted results directory.

    Attributes:
        worker_id: Identifier for this worker's isolated state.
        worker_dir: Host directory containing all worker state.
        cache_dir: Persistent VulnScout database and cache directory.
        output_dir: VulnScout-generated output directory.
        result_dir: Directory containing enriched assessment reports.
        config_file: Private provider configuration mounted into the worker.
    """

    def __init__(
        self,
        config: WorkflowConfig,
        runtime: str = "docker",
        timeout: int = 900,
        worker_id: str = "worker-0",
    ) -> None:
        """Create an isolated worker controller.

        Args:
            config: Unified workflow and AI-provider configuration.
            runtime: Host container-runtime executable name.
            timeout: Maximum duration in seconds for each container command.
            worker_id: Filesystem-safe identifier selecting a private worker
                cache, config, and results directory.

        Raises:
            ValueError: If ``worker_id`` is not a Docker-safe identifier.
        """
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}", worker_id):
            raise ValueError("worker_id must be a short Docker-safe identifier")
        self.config = config
        self.runtime = runtime
        self.timeout = timeout
        self.worker_id = worker_id
        self.worker_dir = (config.state_dir / "vulnscout" / worker_id).resolve()
        self.cache_dir = self.worker_dir / "cache"
        self.output_dir = self.worker_dir / "outputs"
        self.result_dir = self.worker_dir / "results"
        self.config_file = self.worker_dir / "config" / "config.env"
        self._runtime_path: str | None = None
        self._prepared = False

    def prepare(self) -> None:
        """Validate settings, provision worker state, and verify the image exists.

        Raises:
            ValueError: If product or provider settings are invalid.
            RuntimeError: If the runtime is unavailable or the matching custom
                image has not been built.
            subprocess.TimeoutExpired: If an image operation exceeds timeout.
        """
        self._validate_configuration()
        runtime_path = self._find_runtime()
        self._provision_worker_state()
        self._write_config()
        self._runtime_path = runtime_path
        self._verify_image()
        self._prepared = True

    def _find_runtime(self) -> str:
        runtime_path = shutil.which(self.runtime)
        if runtime_path is None:
            raise RuntimeError(f"Container runtime not found on PATH: {self.runtime}")
        return runtime_path

    def _provision_worker_state(self) -> None:
        for directory in (
            self.worker_dir,
            self.cache_dir,
            self.output_dir,
            self.result_dir,
            self.config_file.parent,
        ):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            directory.chmod(0o700)

    def _verify_image(self) -> None:
        if self._runtime_path is None:
            raise RuntimeError("VulnScout container runtime was not prepared")
        inspect = self._run(
            [self._runtime_path, "image", "inspect", _IMAGE],
            timeout=self.timeout,
        )
        if inspect.returncode != 0:
            raise RuntimeError(
                f"Required worker image {_IMAGE} is unavailable. "
                "Build it from the bb_remediate source checkout with "
                "`make vulnscout-image`."
            )

    def _ensure_prepared(self) -> None:
        if not self._prepared:
            self.prepare()
        if self._runtime_path is None:
            raise RuntimeError("VulnScout container runtime was not prepared")

    @classmethod
    def _normalize_mounts(
        cls, input_files: Mapping[Path, str] | None
    ) -> list[tuple[Path, str]]:
        return [
            (source.resolve(), cls._validate_import_target(target))
            for source, target in (input_files or {}).items()
        ]

    def execute(
        self,
        arguments: Sequence[str],
        *,
        input_files: Mapping[Path, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run one explicitly scoped VulnScout CLI operation.

        The result is returned without interpreting VulnScout's output.

        Args:
            arguments: VulnScout CLI arguments excluding project and variant
                scope, which are supplied from workflow configuration.
            input_files: Optional host files mapped to read-only container paths
                below ``/imports``.

        Returns:
            The completed container process, including stdout, stderr, and exit
            status.

        Raises:
            ValueError: If arguments are empty, scope is overridden, an
                assessment bypasses ``run_assessment``, or an import target is
                invalid.
            RuntimeError: If worker preparation fails.
            subprocess.TimeoutExpired: If the CLI operation exceeds timeout.
        """
        if not arguments:
            raise ValueError("At least one VulnScout CLI argument is required")
        if "--ai-assess" in arguments:
            raise ValueError("AI assessments must use run_assessment")
        self._validate_scoped_arguments(arguments)
        mounts = self._normalize_mounts(input_files)
        self._ensure_prepared()
        command = self._build_cli_command(mounts, arguments)
        with self._cache_lock():
            return self._run(command, timeout=self.timeout)

    def _build_cli_command(
        self,
        mounts: Sequence[tuple[Path, str]],
        arguments: Sequence[str],
    ) -> list[str]:
        if self._runtime_path is None:
            raise RuntimeError("VulnScout container runtime was not prepared")
        command = [
            self._runtime_path,
            "run",
            "--rm",
            "--volume",
            f"{self.cache_dir}:{_CONTAINER_CACHE}",
            "--volume",
            f"{self.output_dir}:{_CONTAINER_OUTPUTS}",
            "--volume",
            f"{self.config_file}:{_CONTAINER_CONFIG}:ro",
            *_CONTAINER_ENV_ARGS,
        ]
        if self.config.agent_config.provider == "local":
            command.extend(["--add-host", "host.docker.internal:host-gateway"])
        for source, target in mounts:
            command.extend(
                [
                    "--volume",
                    f"{source}:{target}:ro",
                ]
            )

        command.extend(
            [
                _IMAGE,
                "--project",
                self.config.product_name,
                "--variant",
                self.config.product_variant,
                *arguments,
            ]
        )
        return command

    def run_assessment(
        self,
        arguments: Sequence[str],
        *,
        result_name: str | None = None,
        input_files: Mapping[Path, str] | None = None,
    ) -> VulnScoutAssessmentResult:
        """Run one package's sequential CVE assessment and enrich its report.

        ``arguments`` must request VulnScout AI assessment and JSON output; the
        package's CVEs should be supplied together so VulnScout processes them
        sequentially in this worker. Different worker IDs have independent
        caches and can be orchestrated concurrently by the caller.

        The worker starts an unexposed API server, executes the CLI, reads each
        assessment ID from its JSON report, and GETs the matching API object.
        It then atomically writes and returns a combined report under
        ``result_dir``. Before starting the API, it imports the configured SBOM
        and project context into the worker database when that state is missing
        or stale. ``input_files`` mounts read-only host files below ``/imports``
        for the duration of this job.

        Args:
            arguments: CLI arguments containing `--ai-assess`, JSON output,
                and one or more package CVEs.
            result_name: Optional plain JSON filename for the persisted result.
                A unique name is generated when omitted.
            input_files: Optional host files mapped to read-only container paths
                below ``/imports``.

        Returns:
            The original report, fetched assessment records, and result-file
            path.

        Raises:
            ValueError: If required CLI options, scope, result name, or import
                targets are invalid.
            RuntimeError: If the worker, API, assessment, or result collection
                fails.
            subprocess.TimeoutExpired: If a container operation exceeds its
                timeout.
        """
        if "--ai-assess" not in arguments:
            raise ValueError("run_assessment requires the --ai-assess option")
        if "--json" not in arguments:
            raise ValueError("run_assessment requires JSON output via --json")
        self._validate_scoped_arguments(arguments)
        mounts = self._normalize_mounts(input_files)
        output_name = self._normalize_result_name(result_name)
        self._ensure_prepared()
        with self._cache_lock():
            return self._run_assessment_job(mounts, arguments, output_name)

    @staticmethod
    def _normalize_result_name(result_name: str | None) -> str:
        output_name = result_name or f"assessment-{uuid.uuid4().hex}.json"
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.json", output_name):
            raise ValueError("result_name must be a plain .json filename")
        return output_name

    def _run_assessment_job(
        self,
        mounts: Sequence[tuple[Path, str]],
        arguments: Sequence[str],
        output_name: str,
    ) -> VulnScoutAssessmentResult:
        if self._runtime_path is None:
            raise RuntimeError("VulnScout container runtime was not prepared")

        started = False
        container_name = self._new_container_name()
        try:
            fingerprint = self._project_state_fingerprint()
            state_mounts = self._project_state_mounts(mounts, fingerprint)
            container_mounts = mounts if state_mounts is None else state_mounts
            self._start_assessment_container(container_name, container_mounts)
            started = True
            if state_mounts is not None:
                self._initialize_project_state(container_name, fingerprint)
            self._start_assessment_api(container_name)
            report, report_json = self._execute_assessment(container_name, arguments)
            return self._collect_assessment_result(
                container_name, output_name, report, report_json
            )
        finally:
            if started:
                self._stop_assessment_container(container_name)

    def _project_state_fingerprint(self) -> str:
        digest = hashlib.sha256()
        for value in (
            _IMAGE,
            self.config.product_name,
            self.config.product_variant,
        ):
            digest.update(value.encode("utf-8"))
            digest.update(b"\0")
        for path in (
            self.config.sbom_path,
            self.config.product_context,
        ):
            digest.update(self._file_digest(path))
            digest.update(b"\0")
        return digest.hexdigest()

    @staticmethod
    def _file_digest(path: Path) -> bytes:
        digest = hashlib.sha256()
        try:
            with path.open("rb") as source:
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(block)
        except OSError as error:
            raise RuntimeError(
                f"Unable to read configured VulnScout input file {path}: {error}"
            ) from error
        return digest.digest()

    def _project_state_mounts(
        self,
        mounts: Sequence[tuple[Path, str]],
        fingerprint: str,
    ) -> list[tuple[Path, str]] | None:
        marker = self.worker_dir / _PROJECT_STATE_MARKER
        try:
            if (
                marker.read_text(encoding="ascii").strip() == fingerprint
                and (self.cache_dir / "vulnscout.db").is_file()
            ):
                return None
        except FileNotFoundError:
            pass

        reserved_targets = {_CONTAINER_SBOM_IMPORT, _CONTAINER_CONTEXT_IMPORT}
        if any(target in reserved_targets for _, target in mounts):
            raise ValueError(
                "Input mount targets overlap VulnScout project-state imports"
            )
        return [
            *mounts,
            (self.config.sbom_path.resolve(), _CONTAINER_SBOM_IMPORT),
            (self.config.product_context.resolve(), _CONTAINER_CONTEXT_IMPORT),
        ]

    def _initialize_project_state(
        self,
        container_name: str,
        fingerprint: str,
    ) -> None:
        self._run_project_setup_command(
            container_name,
            [
                "--add-spdx",
                _CONTAINER_SBOM_IMPORT,
            ],
            "Unable to import VulnScout project SBOM",
        )
        self._run_project_setup_command(
            container_name,
            [
                "--retarget-context",
                "--import-context",
                _CONTAINER_CONTEXT_IMPORT,
            ],
            "Unable to import VulnScout project context",
        )
        marker = self.worker_dir / _PROJECT_STATE_MARKER
        marker.write_text(fingerprint + "\n", encoding="ascii")
        marker.chmod(0o600)

    def _run_project_setup_command(
        self,
        container_name: str,
        arguments: Sequence[str],
        error_message: str,
    ) -> None:
        result = self._run(
            [
                self._require_runtime(),
                "exec",
                container_name,
                _VULNSCOUT_ENTRYPOINT,
                "--project",
                self.config.product_name,
                "--variant",
                self.config.product_variant,
                *arguments,
            ],
            timeout=self.timeout,
        )
        if result.returncode != 0:
            raise self._command_error(error_message, result)

    def _new_container_name(self) -> str:
        return f"bb-remediate-vulnscout-{self.worker_id}-{uuid.uuid4().hex[:12]}"

    def _build_assessment_container_command(
        self,
        container_name: str,
        mounts: Sequence[tuple[Path, str]],
    ) -> list[str]:
        if self._runtime_path is None:
            raise RuntimeError("VulnScout container runtime was not prepared")
        command = [
            self._runtime_path,
            "run",
            "--detach",
            "--rm",
            "--name",
            container_name,
            "--volume",
            f"{self.cache_dir}:{_CONTAINER_CACHE}",
            "--volume",
            f"{self.output_dir}:{_CONTAINER_OUTPUTS}",
            "--volume",
            f"{self.result_dir}:{_CONTAINER_RESULTS}",
            "--volume",
            f"{self.config_file}:{_CONTAINER_CONFIG}:ro",
            *_CONTAINER_ENV_ARGS,
        ]
        if self.config.agent_config.provider == "local":
            command.extend(["--add-host", "host.docker.internal:host-gateway"])
        for source, target in mounts:
            command.extend(["--volume", f"{source}:{target}:ro"])
        command.extend([_IMAGE, "daemon"])
        return command

    def _start_assessment_container(
        self, container_name: str, mounts: Sequence[tuple[Path, str]]
    ) -> None:
        result = self._run(
            self._build_assessment_container_command(container_name, mounts),
            timeout=self.timeout,
        )
        if result.returncode != 0:
            raise self._command_error("Unable to start VulnScout worker", result)

    def _start_assessment_api(self, container_name: str) -> None:
        runtime_path = self._require_runtime()
        serve = self._run(
            [
                runtime_path,
                "exec",
                "-d",
                container_name,
                _VULNSCOUT_ENTRYPOINT,
                "--serve",
            ],
            timeout=self.timeout,
        )
        if serve.returncode != 0:
            raise self._command_error("Unable to start VulnScout API", serve)

        ready = self._run(
            [
                runtime_path,
                "exec",
                container_name,
                *_WORKER_HELPER_COMMAND,
                "wait",
                "--timeout",
                f"{_VULNSCOUT_API_STARTUP_TIMEOUT}",
            ],
            timeout=_VULNSCOUT_API_STARTUP_TIMEOUT + 10,
        )
        if ready.returncode != 0:
            raise self._command_error("VulnScout API did not become ready", ready)

    def _execute_assessment(
        self, container_name: str, arguments: Sequence[str]
    ) -> tuple[dict[str, Any], str]:
        runtime_path = self._require_runtime()
        assessment = self._run(
            [
                runtime_path,
                "exec",
                container_name,
                _VULNSCOUT_ENTRYPOINT,
                "--project",
                self.config.product_name,
                "--variant",
                self.config.product_variant,
                *arguments,
            ],
            timeout=self.timeout,
        )
        if assessment.returncode != 0:
            raise self._command_error("VulnScout assessment failed", assessment)
        report = self._parse_object_json(
            assessment.stdout,
            invalid_json_message="VulnScout assessment did not return valid JSON",
            invalid_type_message="VulnScout assessment JSON must be an object",
        )
        return report, assessment.stdout

    def _collect_assessment_result(
        self,
        container_name: str,
        output_name: str,
        report: dict[str, Any],
        report_json: str,
    ) -> VulnScoutAssessmentResult:
        runtime_path = self._require_runtime()
        collection = self._run(
            [
                runtime_path,
                "exec",
                "-i",
                container_name,
                *_WORKER_HELPER_COMMAND,
                "collect",
                "--project",
                self.config.product_name,
                "--variant",
                self.config.product_variant,
                "--output",
                str(PurePosixPath(_CONTAINER_RESULTS) / output_name),
            ],
            timeout=self.timeout,
            input_text=report_json,
        )
        if collection.returncode != 0:
            raise self._command_error(
                "Unable to fetch VulnScout assessment records", collection
            )
        enriched = self._parse_object_json(
            collection.stdout,
            invalid_json_message="VulnScout result collector did not return valid JSON",
            invalid_type_message="VulnScout enriched result must be an object",
        )
        result_file = self.result_dir / output_name
        if not result_file.is_file():
            raise RuntimeError(
                f"VulnScout worker did not persist result file: {result_file}"
            )
        raw_assessments = enriched.get("assessments")
        if not isinstance(raw_assessments, dict):
            raise TypeError("VulnScout enriched result has no assessments map")
        return VulnScoutAssessmentResult(
            report=report,
            assessments=raw_assessments,
            result_file=result_file,
        )

    @staticmethod
    def _parse_object_json(
        value: str, *, invalid_json_message: str, invalid_type_message: str
    ) -> dict[str, Any]:
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as error:
            raise RuntimeError(invalid_json_message) from error
        if not isinstance(parsed, dict):
            raise TypeError(invalid_type_message)
        return parsed

    def _stop_assessment_container(self, container_name: str) -> None:
        result = self._run(
            [self._require_runtime(), "stop", container_name],
            timeout=30,
        )
        if result.returncode != 0:
            raise self._command_error("Unable to stop VulnScout worker", result)

    def _require_runtime(self) -> str:
        if self._runtime_path is None:
            raise RuntimeError("VulnScout container runtime was not prepared")
        return self._runtime_path

    @staticmethod
    def _command_error(
        message: str, result: subprocess.CompletedProcess[str]
    ) -> RuntimeError:
        details = result.stderr.strip() or f"exit status {result.returncode}"
        return RuntimeError(f"{message}: {details}")

    @staticmethod
    def _validate_scoped_arguments(arguments: Sequence[str]) -> None:
        if any(
            arg in {"--project", "--variant"}
            or arg.startswith(("--project=", "--variant="))
            for arg in arguments
        ):
            raise ValueError("Project and variant scope come from WorkflowConfig")

    def _validate_configuration(self) -> None:
        if not self.config.product_name.strip():
            raise ValueError("WorkflowConfig.product_name must be set")
        if not self.config.product_variant.strip():
            raise ValueError("WorkflowConfig.product_variant must be set")
        agent_config = self.config.agent_config
        if agent_config.provider not in _SUPPORTED_PROVIDERS:
            raise ValueError(f"Unsupported AI provider: {agent_config.provider}")
        if not agent_config.model or not agent_config.model.strip():
            raise ValueError("WorkflowConfig.ai.model must be set")
        if (
            not agent_config.credential_env
            or not agent_config.credential_env.isidentifier()
        ):
            raise ValueError(
                "WorkflowConfig.ai.credential_env must be an environment variable name"
            )

        if agent_config.provider in {"azure", "local"} and not agent_config.base_url:
            raise ValueError(f"AI provider {agent_config.provider} requires a base URL")
        if agent_config.base_url:
            self._validate_base_url(agent_config.provider, agent_config.base_url)
        if agent_config.provider != "local" and not os.environ.get(
            agent_config.credential_env
        ):
            raise RuntimeError(
                f"AI credential environment variable {agent_config.credential_env} is unset"
            )

    @staticmethod
    def _validate_base_url(provider: str, base_url: str) -> None:
        parsed = urlsplit(base_url)
        if not parsed.scheme or not parsed.hostname:
            raise ValueError("AI base URL must include a scheme and hostname")
        if provider == "local":
            if parsed.scheme not in {"http", "https"}:
                raise ValueError("Local AI base URL must use HTTP or HTTPS")
            host = parsed.hostname.lower()
            is_gateway = host == "host.docker.internal"
            try:
                is_gateway = is_gateway or ipaddress.ip_address(host).is_private
            except ValueError:
                is_gateway = is_gateway or host == "localhost"
            if not is_gateway:
                raise ValueError(
                    "Local AI base URL must use a loopback or container-gateway host"
                )
        elif parsed.scheme != "https":
            raise ValueError("Hosted AI base URLs must use HTTPS")

    @staticmethod
    def _validate_import_target(target: str) -> str:
        path = PurePosixPath(target)
        if (
            not path.is_absolute()
            or not str(path).startswith("/imports/")
            or ".." in path.parts
        ):
            raise ValueError("Input mount targets must be paths below /imports")
        return str(path)

    def _write_config(self) -> None:
        base_url = self.config.agent_config.base_url or ""
        if self.config.agent_config.provider == "openai":
            base_url = direct_openai_url(self.config.agent_config)
        values = {
            "FLASK_RUN_HOST": "127.0.0.1",
            "FLASK_RUN_PORT": "7275",
            "USER_UID": str(os.getuid()) if hasattr(os, "getuid") else "1000",
            "USER_GID": str(os.getgid()) if hasattr(os, "getgid") else "1000",
            "AI_PROVIDER": self.config.agent_config.provider,
            "AI_MODEL": self.config.agent_config.model or "",
            "AI_BASE_URL": base_url,
        }
        credential = os.environ.get(self.config.agent_config.credential_env)
        if credential:
            values["AI_AUTH_CREDENTIALS"] = credential
        contents = "".join(
            f"{name}='{self._quote_env_value(value)}'\n"
            for name, value in values.items()
        )

        descriptor = os.open(
            self.config_file,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as config_file:
            os.fchmod(config_file.fileno(), 0o600)
            config_file.write(contents)
            config_file.flush()
            os.fsync(config_file.fileno())

    @staticmethod
    def _quote_env_value(value: str) -> str:
        if "\n" in value or "\r" in value:
            raise ValueError("AI settings cannot contain newline characters")
        return value.replace("'", "'\\''")

    @contextmanager
    def _cache_lock(self) -> Iterator[None]:
        lock_path = self.worker_dir / ".bb-remediate.lock"
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RuntimeError(
                    "VulnScout cache is already in use by another process"
                ) from error
            yield
        finally:
            os.close(descriptor)

    @staticmethod
    def _run(
        command: Sequence[str],
        *,
        timeout: int,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            input=input_text,
        )
