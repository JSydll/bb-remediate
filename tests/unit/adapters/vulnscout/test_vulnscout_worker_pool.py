from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest

from bb_remediate.adapters.vulnscout import worker_pool as worker_pool_module
from bb_remediate.adapters.vulnscout.worker_pool import VulnScoutWorkerPool
from bb_remediate.workflow_config import WorkflowConfig


def make_config(tmp_path: Path, *, max_workers: int) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[tmp_path / "workspaces"],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.spdx.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        state_dir=tmp_path / "state",
        max_workers=max_workers,
    )


def test_factory_reuses_configured_number_of_workers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    worker_ids: list[str] = []

    class FakeWorker:
        def __init__(self, _config: WorkflowConfig, *, worker_id: str) -> None:
            self.worker_id = worker_id
            worker_ids.append(worker_id)

    monkeypatch.setattr(worker_pool_module, "VulnScoutWorker", FakeWorker)
    factory = VulnScoutWorkerPool(make_config(tmp_path, max_workers=2))

    assert worker_ids == ["worker-0", "worker-1"]
    with factory.acquire() as first, factory.acquire() as second:
        first_id = first.worker_id
        second_id = second.worker_id
        assert first_id != second_id
    with factory.acquire() as reused:
        assert reused.worker_id in {first_id, second_id}

    assert len(worker_ids) == 2


def test_factory_waits_for_a_leased_worker_and_returns_it_after_use(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeWorker:
        def __init__(self, _config: WorkflowConfig, *, worker_id: str) -> None:
            self.worker_id = worker_id

    monkeypatch.setattr(worker_pool_module, "VulnScoutWorker", FakeWorker)
    factory = VulnScoutWorkerPool(make_config(tmp_path, max_workers=1))
    waiting = Event()

    def acquire_worker() -> str:
        waiting.set()
        with factory.acquire() as worker:
            return worker.worker_id

    with ThreadPoolExecutor(max_workers=1) as executor:
        with factory.acquire() as first:
            future = executor.submit(acquire_worker)
            assert waiting.wait(timeout=1)
            assert not future.done()
        assert future.result(timeout=1) == first.worker_id


def test_factory_releases_worker_when_leased_operation_raises(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeWorker:
        def __init__(self, _config: WorkflowConfig, *, worker_id: str) -> None:
            self.worker_id = worker_id

    monkeypatch.setattr(worker_pool_module, "VulnScoutWorker", FakeWorker)
    factory = VulnScoutWorkerPool(make_config(tmp_path, max_workers=1))

    with pytest.raises(RuntimeError, match="assessment failed"), factory.acquire():
        raise RuntimeError("assessment failed")

    with factory.acquire() as worker:
        assert worker.worker_id == "worker-0"


def test_factory_requires_positive_worker_count(tmp_path: Path) -> None:
    config = make_config(tmp_path, max_workers=0)

    with pytest.raises(ValueError, match="positive integer"):
        VulnScoutWorkerPool(config)
