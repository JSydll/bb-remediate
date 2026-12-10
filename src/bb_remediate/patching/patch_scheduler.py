"""Schedule remediation patch work across isolated workspaces.

Tasks in separate workspaces may be patched concurrently, while tasks sharing a
workspace run one at a time. Completed tasks are integrated in their input order,
which is expected to be priority order.
"""

import logging
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from queue import Queue

from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workspace import Workspace

PatchTask = PackageRemediationTask | LayerRemediationTask

# Callbacks
OnWorkspaceRequested = Callable[[PatchTask], Workspace]
OnTaskStarted = Callable[[PatchTask, Workspace], bool]
OnPatchRequested = Callable[[PatchTask, Workspace], bool]
OnPatchCompleted = Callable[[PatchTask, Workspace], bool]


@dataclass
class PatchTaskState:
    """Track patch progress for each workspace and integration position."""

    task_count: int
    tasks_by_workspace: dict[Workspace, list[PatchTask]]
    next_task_by_workspace: dict[Workspace, int]
    active: dict[Future[bool], tuple[PatchTask, Workspace]]
    completed: Queue[Future[bool]]
    ready_to_integrate: dict[int, tuple[PatchTask, Workspace]]
    task_positions: dict[int, int]
    next_to_integrate: int = 0


class PatchScheduler:
    """Runs patch tasks concurrently and integrates them in priority order."""

    def __init__(
        self,
        request_workspace: OnWorkspaceRequested,
        prepare_task: OnTaskStarted,
        request_patch: OnPatchRequested,
        complete_task: OnPatchCompleted,
        max_workers: int | None = None,
    ) -> None:
        """Create a scheduler using the supplied workflow operations.

        Args:
            request_workspace: Resolve the workspace used to patch each task.
            prepare_task: Prepare a task in its workspace before patching,
                including creating its feature branch.
            request_patch: Request patching of a prepared task.
            complete_task: Complete a patched task.
            max_workers: Optional limit on concurrent patch operations.
        """
        if max_workers is not None and max_workers < 1:
            raise ValueError("max_workers must be positive")
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")
        self._workspace_for_task = request_workspace
        self._prepare_task = prepare_task
        self._patch_task = request_patch
        self._integrate_task = complete_task
        self._max_workers = max_workers

    def _create_state(self, tasks: list[PatchTask]) -> PatchTaskState:
        tasks_by_workspace: dict[Workspace, list[PatchTask]] = {}
        for task in tasks:
            workspace = self._workspace_for_task(task)
            tasks_by_workspace.setdefault(workspace, []).append(task)

        return PatchTaskState(
            task_count=len(tasks),
            tasks_by_workspace=tasks_by_workspace,
            next_task_by_workspace={workspace: 0 for workspace in tasks_by_workspace},
            active={},
            completed=Queue(),
            ready_to_integrate={},
            task_positions={id(task): index for index, task in enumerate(tasks)},
        )

    def _run(self, executor: ThreadPoolExecutor, state: PatchTaskState) -> bool:
        if not self._activate_all_workspaces(executor, state):
            return False
        while state.next_to_integrate < state.task_count:
            if state.next_to_integrate in state.ready_to_integrate:
                if not self._integrate_next_task(executor, state):
                    return False
            elif not self._process_next_completion(state):
                return False
        return True

    def _activate_all_workspaces(
        self,
        executor: ThreadPoolExecutor,
        state: PatchTaskState,
    ) -> bool:
        for workspace in state.tasks_by_workspace:
            task = state.tasks_by_workspace[workspace][0]
            state.next_task_by_workspace[workspace] = 1
            if not self._submit(executor, task, workspace, state):
                return False
        return True

    def _submit(
        self,
        executor: ThreadPoolExecutor,
        task: PatchTask,
        workspace: Workspace,
        state: PatchTaskState,
    ) -> bool:
        if not self._prepare_task(task, workspace):
            self.logger.error("Unable to prepare patch task %s", task.name)
            return False
        future = executor.submit(self._patch_task, task, workspace)
        state.active[future] = (task, workspace)
        future.add_done_callback(state.completed.put)
        return True

    def _process_next_completion(
        self,
        state: PatchTaskState,
    ) -> bool:
        future = state.completed.get()
        task, workspace = state.active.pop(future)
        succeeded = future.result()
        if not succeeded:
            self.logger.error("Patching failed for %s", task.name)
            return False

        state.ready_to_integrate[state.task_positions[id(task)]] = (task, workspace)
        return True

    def _start_next_task_in_workspace(
        self,
        executor: ThreadPoolExecutor,
        workspace: Workspace,
        state: PatchTaskState,
    ) -> bool:
        tasks = state.tasks_by_workspace[workspace]
        next_index = state.next_task_by_workspace[workspace]
        if next_index == len(tasks):
            return True

        state.next_task_by_workspace[workspace] += 1
        return self._submit(executor, tasks[next_index], workspace, state)

    def _integrate_next_task(
        self, executor: ThreadPoolExecutor, state: PatchTaskState
    ) -> bool:
        task, workspace = state.ready_to_integrate.pop(state.next_to_integrate)
        if not self._integrate_task(task, workspace):
            return False
        state.next_to_integrate += 1
        return self._start_next_task_in_workspace(executor, workspace, state)

    def run(self, tasks: list[PatchTask]) -> bool:
        """Patch and integrate tasks, preserving the order given.

        Tasks assigned to different workspaces can be patched concurrently.
        Integration is performed serially in input order, regardless of patch
        completion order.

        Args:
            tasks: Tasks in the order they must be integrated.

        Returns:
            ``True`` if every task is patched and integrated successfully;
            otherwise ``False``. An empty task list succeeds.
        """
        if not tasks:
            return True

        state = self._create_state(tasks)
        worker_count = len(state.tasks_by_workspace)
        if self._max_workers is not None:
            worker_count = min(worker_count, self._max_workers)
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            return self._run(executor, state)


class PatchSchedulerFactory:
    """Create a scheduler configured with workflow-specific callbacks."""

    def get_scheduler(
        self,
        request_workspace: OnWorkspaceRequested,
        prepare_task: OnTaskStarted,
        request_patch: OnPatchRequested,
        complete_task: OnPatchCompleted,
        max_workers: int | None = None,
    ) -> PatchScheduler:
        """Create a scheduler with the configured workflow callbacks.

        Args:
            request_workspace: Callback that selects a workspace for a task.
            prepare_task: Callback that prepares each task before patching.
            request_patch: Callback that applies a patch to a task.
            complete_task: Callback that integrates a completed task.
            max_workers: Optional limit on concurrent patch operations.

        Returns:
            Scheduler configured with the supplied callbacks.
        """
        return PatchScheduler(
            request_workspace=request_workspace,
            prepare_task=prepare_task,
            request_patch=request_patch,
            complete_task=complete_task,
            max_workers=max_workers,
        )
