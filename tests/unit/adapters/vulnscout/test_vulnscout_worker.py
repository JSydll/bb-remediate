import json
import stat
import subprocess
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import ModuleType

import pytest

from bb_remediate._version import __version__
from bb_remediate.adapters.vulnscout.worker import VulnScoutWorker
from bb_remediate.workflow_config import AgentConfig, WorkflowConfig


def load_worker_module(repository_root: Path) -> ModuleType:
    worker_path = repository_root / "docker" / "vulnscout" / "worker.py"
    spec = spec_from_file_location("bb_remediate_vulnscout_worker", worker_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load worker helper from {worker_path}")
    worker = module_from_spec(spec)
    spec.loader.exec_module(worker)
    return worker


def make_config(tmp_path: Path, *, ai: AgentConfig | None = None) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[tmp_path / "workspaces"],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.spdx.json",
        product_context=tmp_path / "context.json",
        product_name="product-a",
        product_variant="release-2026-11",
        state_dir=tmp_path / "state",
        agent_config=ai
        or AgentConfig(
            provider="openai",
            model="gpt-5",
            credential_env="TEST_AI_KEY",
        ),
    )


def test_prepare_provisions_private_config_and_run_scoped_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Given valid credentials and an available image, prepare/run uses private scoped mounts."""
    secret = "secret'\\value"
    monkeypatch.setenv("TEST_AI_KEY", secret)
    monkeypatch.setattr(
        "bb_remediate.adapters.vulnscout.worker.shutil.which",
        lambda _: "/usr/bin/docker",
    )
    sbom = tmp_path / "sbom.spdx.json"
    sbom.write_text("{}", encoding="utf-8")
    calls: list[list[str]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("bb_remediate.adapters.vulnscout.worker.subprocess.run", run)
    runner = VulnScoutWorker(make_config(tmp_path))
    runner.prepare()
    result = runner.execute(
        ["--version"],
        input_files={sbom: "/imports/product.spdx.json"},
    )

    assert result.returncode == 0
    assert stat.S_IMODE(runner.cache_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(runner.config_file.stat().st_mode) == 0o600
    assert "AI_AUTH_CREDENTIALS='secret'\\''\\value'" in runner.config_file.read_text()
    assert all(secret not in argument for call in calls for argument in call)

    command = calls[-1]
    assert command[command.index("--project") + 1] == "product-a"
    assert command[command.index("--variant") + 1] == "release-2026-11"
    assert f"{sbom.resolve()}:/imports/product.spdx.json:ro" in command
    assert f"{runner.cache_dir}:/cache/vulnscout" in command
    assert f"{runner.output_dir}:/scan/outputs" in command
    assert f"{runner.config_file}:/etc/vulnscout/config.env:ro" in command
    assert command[command.index("--rm") - 1] == "run"


def test_prepare_fails_when_shared_provider_credential_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Given an unset credential, prepare fails before looking up the container runtime."""
    monkeypatch.delenv("TEST_AI_KEY", raising=False)
    monkeypatch.setattr(
        "bb_remediate.adapters.vulnscout.worker.shutil.which",
        lambda _: pytest.fail("runtime lookup should not happen"),
    )
    runner = VulnScoutWorker(make_config(tmp_path))

    with pytest.raises(RuntimeError, match="TEST_AI_KEY is unset"):
        runner.prepare()


def test_prepare_requires_the_matching_custom_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Given a missing version-matched image, prepare reports how to build it."""
    monkeypatch.setenv("TEST_AI_KEY", "not-a-real-secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.vulnscout.worker.shutil.which",
        lambda _: "/usr/bin/docker",
    )
    calls: list[list[str]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(
            command, 1, stdout="", stderr="image not found"
        )

    monkeypatch.setattr("bb_remediate.adapters.vulnscout.worker.subprocess.run", run)
    with pytest.raises(RuntimeError, match="make vulnscout-image"):
        VulnScoutWorker(make_config(tmp_path)).prepare()

    assert calls == [
        [
            "/usr/bin/docker",
            "image",
            "inspect",
            f"bb-remediate-vulnscout:{__version__}",
        ]
    ]


def test_runner_rejects_concurrent_access_to_persistent_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Given two runners sharing a cache, nested concurrent access is rejected."""
    monkeypatch.setenv("TEST_AI_KEY", "not-a-real-secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.vulnscout.worker.shutil.which",
        lambda _: "/usr/bin/docker",
    )
    monkeypatch.setattr(
        "bb_remediate.adapters.vulnscout.worker.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""
        ),
    )
    first = VulnScoutWorker(make_config(tmp_path))
    second = VulnScoutWorker(make_config(tmp_path))
    first.prepare()
    second.prepare()

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if command[1] == "run":
            second.execute(["--version"])
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("bb_remediate.adapters.vulnscout.worker.subprocess.run", run)
    with pytest.raises(RuntimeError, match="already in use"):
        first.execute(["--version"])


def test_run_rejects_assessments_that_bypass_project_setup(tmp_path: Path) -> None:
    """Given raw assessment arguments, run directs callers to the setup-aware method."""
    with pytest.raises(ValueError, match="must use run_assessment"):
        VulnScoutWorker(make_config(tmp_path)).execute(
            ["--ai-assess", "--cve", "CVE-2024-1234"]
        )


@pytest.mark.parametrize(
    "arguments",
    [
        ["--project", "other-product", "--version"],
        ["--variant=other-release", "--version"],
    ],
)
def test_run_does_not_allow_overriding_configured_scope(
    tmp_path: Path, arguments: list[str]
) -> None:
    """Given CLI arguments overriding project or variant, run rejects the configured-scope override."""
    runner = VulnScoutWorker(make_config(tmp_path))

    with pytest.raises(ValueError, match="scope come from WorkflowConfig"):
        runner.execute(arguments)


def test_local_provider_requires_a_container_reachable_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Given a local provider endpoint unreachable from the container, prepare rejects it."""
    monkeypatch.setattr(
        "bb_remediate.adapters.vulnscout.worker.shutil.which",
        lambda _: pytest.fail("runtime lookup should not happen"),
    )
    config = make_config(
        tmp_path,
        ai=AgentConfig(
            provider="local",
            model="local-model",
            base_url="http://example.com/v1",
        ),
    )

    with pytest.raises(ValueError, match="container-gateway"):
        VulnScoutWorker(config).prepare()


def test_assessment_runs_with_private_api_and_persists_enriched_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Given a valid assessment, run_assessment collects private-API details and persists the result."""
    monkeypatch.setenv("TEST_AI_KEY", "not-a-real-secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.vulnscout.worker.shutil.which",
        lambda _: "/usr/bin/docker",
    )
    config = make_config(tmp_path)
    config.sbom_path.write_text("{}", encoding="utf-8")
    context_document = {
        "version": "3.0",
        "projects": [
            {
                "project_name": "context-project",
                "project_description": "Project context from the user.",
                "variants": [
                    {
                        "variant_name": "context-variant",
                        "variant_description": "Context variant",
                        "environment": "Managed embedded environment",
                        "other_info": "Threat model details stay in this JSON.",
                        "system": {
                            "scope": "Connected device",
                            "actors": "Operators",
                            "entry_points": "Network interface",
                            "trust_boundaries": "Device boundary",
                        },
                        "stride_model": {
                            "components": [],
                            "interactions": [],
                            "threats": [],
                            "risks": [],
                        },
                        "files": [],
                    }
                ],
            }
        ],
    }
    config.product_context.write_text(
        json.dumps(context_document, indent=2), encoding="utf-8"
    )
    runner = VulnScoutWorker(config, worker_id="package-a")
    report = {
        "results": [
            {
                "id": "CVE-2024-1234",
                "targets": [
                    {
                        "package": "package-a",
                        "assessment_ids": ["assessment-1"],
                    }
                ],
            }
        ]
    }
    enriched = {
        "project": "product-a",
        "variant": "release-2026-11",
        "report": report,
        "assessments": {"assessment-1": {"status": "affected"}},
    }
    calls: list[list[str]] = []
    setup_calls: list[list[str]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        if command[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        if command[1:3] == ["exec", "-d"]:
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        if command[1:2] == ["run"]:
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        if "--add-spdx" in command or "--import-context" in command:
            setup_calls.append(command)
            if "--add-spdx" in command:
                (runner.cache_dir / "vulnscout.db").touch()
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        if any("vulnscout-worker.py" in part for part in command) and "wait" in command:
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        if "/scan/src/entrypoint.sh" in command and "--ai-assess" in command:
            return subprocess.CompletedProcess(
                command, 0, stdout=json.dumps(report), stderr=""
            )
        if (
            any("vulnscout-worker.py" in part for part in command)
            and "collect" in command
        ):
            result_path = Path(command[command.index("--output") + 1])
            result_path = runner.result_dir / result_path.name
            result_path.parent.mkdir(parents=True, exist_ok=True)
            result_path.write_text(json.dumps(enriched), encoding="utf-8")
            return subprocess.CompletedProcess(
                command, 0, stdout=json.dumps(enriched), stderr=""
            )
        if command[1:2] == ["stop"]:
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        pytest.fail(f"Unexpected container command: {command}")

    monkeypatch.setattr(
        "bb_remediate.adapters.vulnscout.worker.subprocess.run",
        run,
    )
    result = runner.run_assessment(
        ["--ai-assess", "--cve", "CVE-2024-1234", "--json"],
        result_name="package-a.json",
    )

    assert result.report == report
    assert result.assessments == {"assessment-1": {"status": "affected"}}
    assert result.result_file == runner.result_dir / "package-a.json"
    assert result.result_file.is_file()
    assert len(setup_calls) == 2
    sbom_setup, context_setup = setup_calls
    assert sbom_setup[sbom_setup.index("--project") + 1] == "product-a"
    assert sbom_setup[sbom_setup.index("--variant") + 1] == "release-2026-11"
    assert sbom_setup[sbom_setup.index("--add-spdx") + 1] == (
        "/imports/bb-remediate-project.spdx.json"
    )
    assert context_setup[context_setup.index("--retarget-context") + 1] == (
        "--import-context"
    )
    assert context_setup[-1] == "/imports/bb-remediate-context.json"
    assert not (runner.config_file.parent / "vulnscout-context.json").exists()
    start = next(command for command in calls if command[1:2] == ["run"])
    assert (
        f"{config.sbom_path.resolve()}:/imports/bb-remediate-project.spdx.json:ro"
        in start
    )
    assert (
        f"{config.product_context.resolve()}:/imports/bb-remediate-context.json:ro"
    ) in start
    assert json.loads(config.product_context.read_text(encoding="utf-8")) == (
        context_document
    )
    assert start[-1] == "daemon"
    assert "--name" in start
    assert not any(argument == "-p" or argument == "--publish" for argument in start)
    assert f"{runner.result_dir}:/scan/results" in start
    serve_index = next(
        index for index, command in enumerate(calls) if command[1:3] == ["exec", "-d"]
    )
    cli_index = next(
        index
        for index, command in enumerate(calls)
        if "/scan/src/entrypoint.sh" in command and "--ai-assess" in command
    )
    collect_index = next(
        index
        for index, command in enumerate(calls)
        if any("vulnscout-worker.py" in part for part in command)
        and "collect" in command
    )
    sbom_index = next(
        index for index, command in enumerate(calls) if "--add-spdx" in command
    )
    context_index = next(
        index for index, command in enumerate(calls) if "--import-context" in command
    )
    assert sbom_index < context_index < serve_index < cli_index < collect_index
    assert calls[-1][1] == "stop"

    runner.run_assessment(
        ["--ai-assess", "--cve", "CVE-2024-1234", "--json"],
        result_name="package-a-again.json",
    )
    assert len(setup_calls) == 2

    context_document["projects"][0]["project_description"] = (
        "Updated project context from the user."
    )
    config.product_context.write_text(
        json.dumps(context_document, indent=2), encoding="utf-8"
    )
    runner.run_assessment(
        ["--ai-assess", "--cve", "CVE-2024-1234", "--json"],
        result_name="package-a-updated.json",
    )
    assert len(setup_calls) == 4


@pytest.mark.parametrize(
    "arguments",
    [
        ["--cve", "CVE-2024-1234", "--json"],
        ["--ai-assess", "--cve", "CVE-2024-1234"],
    ],
)
def test_run_assessment_requires_assessment_and_json_flags(
    tmp_path: Path, arguments: list[str]
) -> None:
    """Given assessment arguments missing either required flag, run_assessment rejects them."""
    runner = VulnScoutWorker(make_config(tmp_path))

    with pytest.raises(ValueError):
        runner.run_assessment(arguments)


def test_result_name_normalization_rejects_paths_and_non_json_names() -> None:
    """Given a result name, normalization accepts only plain JSON filenames."""
    assert VulnScoutWorker._normalize_result_name("package-a.json") == "package-a.json"
    with pytest.raises(ValueError, match="plain .json filename"):
        VulnScoutWorker._normalize_result_name("../package-a.json")
    with pytest.raises(ValueError, match="plain .json filename"):
        VulnScoutWorker._normalize_result_name("package-a.txt")


def test_object_json_parser_returns_objects() -> None:
    """Given a JSON object, the parser returns its decoded value."""
    assert VulnScoutWorker._parse_object_json(
        '{"report": {}}',
        invalid_json_message="did not return valid JSON",
        invalid_type_message="must be an object",
    ) == {"report": {}}


@pytest.mark.parametrize(
    ("value", "message", "error"),
    [
        ("not JSON", "did not return valid JSON", RuntimeError),
        ("[]", "must be an object", TypeError),
    ],
)
def test_object_json_parser_rejects_invalid_output(
    value: str, message: str, error: type[Exception]
) -> None:
    """Given invalid JSON or a non-object value, the parser raises an error."""
    with pytest.raises(error, match=message):
        VulnScoutWorker._parse_object_json(
            value,
            invalid_json_message="did not return valid JSON",
            invalid_type_message="must be an object",
        )


def test_worker_result_collection_fetches_unique_assessment_records(
    repository_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Given repeated and escaped assessment IDs, collection fetches each unique record safely."""
    from io import BytesIO

    worker = load_worker_module(repository_root)

    requested_urls: list[str] = []

    def open_url(url: str, *, timeout: int) -> BytesIO:
        requested_urls.append(url)
        return BytesIO(
            json.dumps({"id": "assessment-1", "status": "affected"}).encode()
        )

    monkeypatch.setattr(worker, "urlopen", open_url)
    report = {
        "results": [
            {
                "targets": [
                    {"assessment_ids": ["assessment/1", "assessment/1"]},
                    {"assessment_ids": ["assessment-2"]},
                ]
            }
        ]
    }

    result = worker.collect_result(
        report,
        project="product-a",
        variant="release-2026-11",
    )

    assert requested_urls == [
        "http://127.0.0.1:7275/api/assessments/assessment%2F1",
        "http://127.0.0.1:7275/api/assessments/assessment-2",
    ]
    assert result["assessments"] == {
        "assessment/1": {"id": "assessment-1", "status": "affected"},
        "assessment-2": {"id": "assessment-1", "status": "affected"},
    }
    assert result["report"] is report


def test_workers_have_independent_persistent_caches(tmp_path: Path) -> None:
    """Given distinct worker IDs, each worker receives separate persistent cache and output paths."""
    config = make_config(tmp_path)

    first = VulnScoutWorker(config, worker_id="worker-1")
    second = VulnScoutWorker(config, worker_id="worker-2")

    assert first.cache_dir != second.cache_dir
    assert first.config_file != second.config_file
    assert first.result_dir != second.result_dir


def test_worker_writes_result_atomically_with_private_permissions(
    repository_root: Path, tmp_path: Path
) -> None:
    """Given a result payload, the helper writes valid JSON with private permissions and no temp files."""
    worker = load_worker_module(repository_root)

    output = tmp_path / "results" / "report.json"
    result = {"project": "product-a", "assessments": {"id": {"status": "affected"}}}

    worker.write_result(result, output)

    assert json.loads(output.read_text(encoding="utf-8")) == result
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert list(output.parent.iterdir()) == [output]


def test_custom_image_context_copies_worker_to_runner_path(
    repository_root: Path,
) -> None:
    """Given the custom image Dockerfile, it uses the pinned upstream and expected helper path."""
    dockerfile = (repository_root / "docker" / "vulnscout" / "Dockerfile").read_text(
        encoding="utf-8"
    )

    assert "FROM docker.io/sflinux/vulnscout:v0.25.1" in dockerfile
    assert "COPY worker.py /opt/bb-remediate/vulnscout-worker.py" in dockerfile
    assert 'org.opencontainers.image.version="${BB_REMEDIATE_VERSION}"' in dockerfile
