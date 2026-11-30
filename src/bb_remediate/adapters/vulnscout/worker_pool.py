"""Bounded pool of isolated VulnScout workers."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from queue import Queue

from bb_remediate.adapters.vulnscout.worker import VulnScoutWorker
from bb_remediate.workflow_config import WorkflowConfig


class VulnScoutWorkerPool:
    """Provide exclusive leases from a bounded pool of VulnScout workers.

    The pool contains ``WorkflowConfig.max_workers`` workers. Each has a
    stable worker ID and private persistent cache; tasks borrow an available
    worker and wait when all workers are busy.
    """

    def __init__(self, config: WorkflowConfig) -> None:
        """Create one reusable worker per configured subprocess slot.

        Args:
            config: Workflow settings, including the pool size.

        Raises:
            ValueError: If ``max_workers`` is not positive.
        """
        if config.max_workers < 1:
            raise ValueError("max_workers must be a positive integer")
        self._available: Queue[VulnScoutWorker] = Queue(maxsize=config.max_workers)
        for index in range(config.max_workers):
            self._available.put(VulnScoutWorker(config, worker_id=f"worker-{index}"))

    @contextmanager
    def acquire(self) -> Iterator[VulnScoutWorker]:
        """Lease an available worker until the context exits.

        Calls block until a worker is returned to the pool. The worker is
        returned even if the assessment raises an exception.

        Yields:
            An exclusively leased worker.
        """
        worker = self._available.get()
        try:
            yield worker
        finally:
            self._available.put(worker)
