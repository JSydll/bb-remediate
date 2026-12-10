from pathlib import Path
from threading import Lock
from time import sleep
from threading import Barrier, Event, Thread

from bb_remediate.patching.patch_scheduler import PatchScheduler
from bb_remediate.tasks import PackageRemediationTask


def make_task(recipe: str) -> PackageRemediationTask:
    return PackageRemediationTask(
        name=recipe,
        layer="meta-product",
        current_version="1.0",
        records={},
    )


def test_scheduler_integrates_by_input_order_after_parallel_patching() -> None:
    high_priority = make_task("high-priority")
    low_priority = make_task("low-priority")
    started = {
        high_priority.name: Event(),
        low_priority.name: Event(),
    }
    patch_barrier = Barrier(2)
    release_high = Event()
    release_low = Event()
    low_finished = Event()
    integration_started = Event()
    integrations: list[str] = []

    def prepare(task: PackageRemediationTask, _workspace: Path) -> bool:
        task.feature_branch = f"patch/{task.name}"
        return True

    def patch(task: PackageRemediationTask, _workspace: Path) -> bool:
        started[task.name].set()
        patch_barrier.wait(timeout=2)
        if task is high_priority:
            return release_high.wait(timeout=2)
        succeeded = release_low.wait(timeout=2)
        low_finished.set()
        return succeeded

    def integrate(
        task: PackageRemediationTask,
        _workspace: Path,
    ) -> bool:
        integration_started.set()
        integrations.append(task.name)
        assert task.feature_branch == f"patch/{task.name}"
        return True

    scheduler = PatchScheduler(
        request_workspace=lambda task: Path(f"/work/{task.name}"),
        prepare_task=prepare,
        request_patch=patch,
        complete_task=integrate,
    )
    result: dict[str, bool] = {}
    scheduler_thread = Thread(
        target=lambda: result.setdefault(
            "succeeded",
            scheduler.run([high_priority, low_priority]),
        )
    )
    scheduler_thread.start()

    assert all(event.wait(timeout=2) for event in started.values())
    release_low.set()
    assert low_finished.wait(timeout=2)
    assert not integration_started.wait(timeout=0.1)

    release_high.set()
    scheduler_thread.join(timeout=3)

    assert not scheduler_thread.is_alive()
    assert result["succeeded"]
    assert integrations == ["high-priority", "low-priority"]


def test_scheduler_stops_when_patch_fails() -> None:
    task = make_task("package-a")
    integrations: list[str] = []
    scheduler = PatchScheduler(
        request_workspace=lambda _task: Path("/work/main"),
        prepare_task=lambda _task, _workspace: True,
        request_patch=lambda _task, _workspace: False,
        complete_task=lambda *_args: integrations.append("integrated") or True,
    )

    assert not scheduler.run([task])
    assert integrations == []


def test_scheduler_honors_worker_limit_across_workspaces() -> None:
    tasks = [make_task("first"), make_task("second")]
    lock = Lock()
    active = 0
    maximum_active = 0

    def patch(_task: PackageRemediationTask, _workspace: Path) -> bool:
        nonlocal active, maximum_active
        with lock:
            active += 1
            maximum_active = max(maximum_active, active)
        sleep(0.02)
        with lock:
            active -= 1
        return True

    scheduler = PatchScheduler(
        request_workspace=lambda task: Path(f"/work/{task.name}"),
        prepare_task=lambda *_args: True,
        request_patch=patch,
        complete_task=lambda *_args: True,
        max_workers=1,
    )

    assert scheduler.run(tasks)
    assert maximum_active == 1
