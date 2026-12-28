"""Plan and coordinate layer revision strategies."""

import json
import logging
import unicodedata
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bb_remediate.diagnostics import traced, write_file
from bb_remediate.patching import (
    PatchPrecondition,
    PatchResult,
    RemediationRecordChange,
)
from bb_remediate.patching.layer_revision_update_strategy import (
    LayerRevisionUpdateAction,
)
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    PatcherStrategy,
    get_next_strategy,
)
from bb_remediate.patching.recipe_cherrypick_strategy import RecipeCherryPickStrategy
from bb_remediate.patching.revision_strategy import (
    RevisionCandidate,
    RevisionStrategy,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import (
    LayerRemediationTask,
    is_revision_record,
)
from bb_remediate.workspace import Workspace

if TYPE_CHECKING:
    from bb_remediate.workflow_config import WorkflowConfig


@dataclass(frozen=True)
class RevisionPlan:
    """Represent selected actions and any requirements left uncovered.

    Attributes:
        actions: Selected candidates, without redundant requirement coverage.
        candidates: All candidates evaluated before selection.
        uncovered_requirements: Recipe and finding IDs not covered by the plan.
    """

    actions: tuple[RevisionCandidate, ...]
    candidates: tuple[RevisionCandidate, ...]
    uncovered_requirements: frozenset[tuple[str, str]]


@dataclass(frozen=True)
class RevisionPatchResult(PatchResult):
    """Include the plan and execution details for one revision patch.

    Attributes:
        plan: Selected actions and uncovered requirements, if planning ran.
        outcomes: Results of executed actions.
        unavailable_reasons: Reasons strategies were unavailable.
    """

    plan: RevisionPlan | None = None
    outcomes: tuple[dict[str, Any], ...] = ()
    unavailable_reasons: dict[PatcherStrategy, tuple[str, ...]] = field(
        default_factory=dict
    )


@dataclass
class _RevisionRunState:
    """Hold mutable state for one patch invocation."""

    plan: RevisionPlan | None = None
    outcomes: list[dict[str, Any]] = field(default_factory=list)
    unavailable_reasons: dict[PatcherStrategy, tuple[str, ...]] = field(
        default_factory=dict
    )
    changes: list[RemediationRecordChange] = field(default_factory=list)
    revision_stop: bool = False


@traced
@dataclass
class RevisionPatcher:
    """Orchestrate revision strategies for one upstream-layer task.

    The patcher evaluates strategies, selects a whole-task plan, and executes
    its actions. Strategy-specific candidate discovery and mutations belong to
    the injected strategies.

    Attributes:
        strategies: Enabled strategies used for candidate evaluation and
            execution.
        config: Strategy availability settings.
        workflow_config: Workflow settings; their ``dry_run`` flag logs the
            plan file instead of writing it.
    """

    strategies: tuple[RevisionStrategy, ...]
    config: PatcherConfig = field(default_factory=PatcherConfig)
    workflow_config: "WorkflowConfig | None" = None
    logger: logging.Logger = field(init=False, repr=False)

    def __post_init__(self) -> None:
        names = [strategy.name for strategy in self.strategies]
        if len(names) != len(set(names)):
            raise ValueError("Revision strategy names must be unique")
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def _get_recipe_cherry_pick_strategy(self) -> RecipeCherryPickStrategy:
        strategy = next(
            (s for s in self.strategies if isinstance(s, RecipeCherryPickStrategy)),
            None,
        )
        if strategy is None:
            raise RuntimeError("Recipe cherry-pick strategy is not configured")
        return strategy

    def can_continue(self, task: LayerRemediationTask) -> bool:
        """Return whether a layer task may require continuation.

        Args:
            task: Layer task to inspect.

        Returns:
            Whether the approved strategy has a continuation lifecycle.
        """
        return PatcherStrategy.RECIPE_CHERRY_PICK in self._approved_revision_strategies(
            task
        )

    def has_pending_work(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> bool:
        """Discover whether unpublished product work can be safely recovered.

        Args:
            task: Layer task with its intended feature branch.
            workspace: Workspace containing the layer.

        Returns:
            Whether a remotely published proposal exists.

        Raises:
            RuntimeError: If the proposal cannot be reconciled safely.
        """
        return self.can_continue(task) and (
            self._get_recipe_cherry_pick_strategy().load_downstream_pull_request(
                task, workspace
            )
            is not None
        )

    def on_published(self, task: LayerRemediationTask, workspace: Workspace) -> None:
        """Complete a validated task after its product PR is published.

        Args:
            task: Layer task whose product PR was published.
            workspace: Workspace containing the layer.

        Raises:
            RuntimeError: If completion cannot be verified safely.
        """
        if self.can_continue(task):
            self._get_recipe_cherry_pick_strategy().cleanup_downstream_pull_request(
                task, workspace
            )

    def patch(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> RevisionPatchResult:
        """Plan and apply the least-impact remediation for a layer task.

        Args:
            task: Requirements for exactly one upstream layer.
            workspace: Prepared workspace used to inspect and modify the task.

        Returns:
            Patch success, proposed record changes, and per-call plan details.
        """
        if task.feature_branch and self.can_continue(task):
            return self._patch_with_continuation(task, workspace)
        return self._plan_and_patch(task, workspace)

    def _plan_and_patch(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> RevisionPatchResult:
        state = _RevisionRunState()
        succeeded = self._patch(task, workspace, state)
        return RevisionPatchResult(
            succeeded,
            tuple(state.changes),
            state.plan,
            tuple(state.outcomes),
            state.unavailable_reasons.copy(),
        )

    def _patch_with_continuation(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> RevisionPatchResult:
        settings = self.config.upstream_layers.get(task.name)
        if not settings or not settings.writable or not settings.downstream_branch:
            reason = (
                "Writable downstream repository and review target branch are required"
            )
            self.logger.error("%s for %s", reason, task.name)
            return RevisionPatchResult(
                False,
                unavailable_reasons={PatcherStrategy.RECIPE_CHERRY_PICK: (reason,)},
            )
        try:
            if not self._valid_task_records(task):
                raise RuntimeError("Layer task has mismatched records")
            strategy = self._get_recipe_cherry_pick_strategy()
            review = strategy.load_downstream_pull_request(task, workspace)
            if review is not None:
                review, ready = strategy.resume_downstream_pull_request(task, workspace)
                return RevisionPatchResult(
                    True,
                    precondition=PatchPrecondition(review.layer_pull_request, ready),
                    continued=True,
                )
            if task.is_resumable:
                raise RuntimeError(
                    "Published product branch lacks a downstream proposal"
                )
            result = self._plan_and_patch(task, workspace)
            if not result:
                return result
            review = strategy.load_downstream_pull_request(task, workspace)
            if review is None or not review.layer_pull_request:
                raise RuntimeError("Layer pull request was not recorded")
            if not strategy.git.is_clean(workspace.root):
                raise RuntimeError("Product worktree changed during validation")
            return replace(
                result,
                precondition=PatchPrecondition(review.layer_pull_request, False),
            )
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            self.logger.error(
                "Cannot continue revision patch for %s: %s", task.name, error
            )
            return RevisionPatchResult(False)

    def _patch(
        self, task: LayerRemediationTask, workspace: Workspace, state: _RevisionRunState
    ) -> bool:
        if not self._valid_task_records(task):
            self.logger.error("Layer task %s has mismatched records", task.name)
            return False
        if not _requirements(task):
            return self._fail_empty_task(task, workspace, state)

        candidates = self._evaluate_strategies(task, workspace, state)
        if state.revision_stop:
            self._persist(task, workspace, state, succeeded=False)
            return False
        plan = self._plan(task, candidates)
        state.plan = plan
        if not self._plan_matches_approved_record(plan, task):
            self.logger.error("Revision plan for %s does not match approval", task.name)
            self._persist(task, workspace, state, succeeded=False)
            return False
        if plan.uncovered_requirements:
            return self._fail_incomplete_plan(task, workspace, plan, state)

        return self._execute_and_persist(plan, task, workspace, state)

    @staticmethod
    def _valid_task_records(task: LayerRemediationTask) -> bool:
        seen: set[tuple[str, str]] = set()
        versions: dict[str, str] = {}
        for package in task.package_tasks:
            if package.layer != task.name:
                return False
            if (
                package.name in versions
                and versions[package.name] != package.current_version
            ):
                return False
            versions[package.name] = package.current_version
            for key, record in package.records.items():
                identity = (package.name, key)
                if identity in seen:
                    return False
                if record.recipe != package.name or record.layer != package.layer:
                    return False
                if record.vulnerability_id != key:
                    return False
                seen.add(identity)
        return True

    @staticmethod
    def _plan_matches_approved_record(
        plan: RevisionPlan, task: LayerRemediationTask
    ) -> bool:
        layer_actions = [
            candidate
            for candidate in plan.actions
            if isinstance(candidate.action, LayerRevisionUpdateAction)
        ]
        if not layer_actions:
            return True
        record = task.remediation_record
        if record is None:
            return False
        approved_ids = set(record.affected_vulnerabilities)
        approved_requirements = RevisionPatcher._approved_record_requirements(
            task,
            approved_ids,
        )
        if {finding for _, finding in approved_requirements} != approved_ids:
            return False
        return all(
            RevisionPatcher._layer_action_matches_record(
                candidate,
                record,
                approved_requirements,
            )
            for candidate in layer_actions
        )

    @staticmethod
    def _approved_record_requirements(
        task: LayerRemediationTask,
        approved_ids: set[str],
    ) -> set[tuple[str, str]]:
        return {
            (package.name, finding)
            for package in task.package_tasks
            for finding in package.get_revision_records()
            if finding in approved_ids
        }

    @staticmethod
    def _layer_action_matches_record(
        candidate: RevisionCandidate,
        record: Any,
        approved_requirements: set[tuple[str, str]],
    ) -> bool:
        return (
            isinstance(candidate.action, LayerRevisionUpdateAction)
            and candidate.action.base_revision == record.current_revision
            and candidate.action.target_revision == record.recommended_revision
            and candidate.covered_requirements == approved_requirements
        )

    def _fail_empty_task(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        state: _RevisionRunState,
    ) -> bool:
        self.logger.error(
            "Layer task %s has no fixed-version requirements",
            task.name,
        )
        state.plan = RevisionPlan((), (), frozenset())
        self._persist(task, workspace, state, succeeded=False)
        return False

    def _evaluate_strategies(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        state: _RevisionRunState,
    ) -> tuple[RevisionCandidate, ...]:
        candidates: list[RevisionCandidate] = []
        changes: list[RemediationRecordChange] = []
        approved_strategies = self._approved_revision_strategies(task)
        available_strategies: set[PatcherStrategy] = set()
        for strategy in approved_strategies:
            reason = self.config.get_unavailability_reason(strategy, task.name)
            if reason:
                state.unavailable_reasons[strategy] = (reason,)
            else:
                available_strategies.add(strategy)
        for strategy in self.strategies:
            if strategy.name not in available_strategies:
                continue
            candidates.extend(
                self._evaluate_strategy(strategy, task, workspace, changes, state)
            )

        if not state.revision_stop:
            self._validate_record_changes(task, changes, state)
        self._log_unavailable_strategies(task.name, state)
        return tuple(candidates)

    @staticmethod
    def _approved_revision_strategies(
        task: LayerRemediationTask,
    ) -> set[PatcherStrategy]:
        return {
            record.strategy
            for package in task.package_tasks
            for record in package.get_revision_records().values()
            if record.strategy is not None
        }

    def _evaluate_strategy(
        self,
        strategy: RevisionStrategy,
        task: LayerRemediationTask,
        workspace: Workspace,
        changes: list[RemediationRecordChange],
        state: _RevisionRunState,
    ) -> tuple[RevisionCandidate, ...]:
        evaluation = strategy.evaluate(task, workspace)
        if not isinstance(evaluation, StrategyEvaluation):
            return tuple(evaluation)
        state.unavailable_reasons[PatcherStrategy(strategy.name)] = (
            evaluation.unavailable_reasons
        )
        if evaluation.requires_manual_resolution:
            state.revision_stop = True
        if isinstance(evaluation.record_changes, (tuple, list)):
            changes.extend(evaluation.record_changes)
        else:
            self.logger.error("Invalid record change collection")
            state.revision_stop = True
        return evaluation.candidates

    def _validate_record_changes(
        self,
        task: LayerRemediationTask,
        changes: list[RemediationRecordChange] | tuple[RemediationRecordChange, ...],
        state: _RevisionRunState,
    ) -> None:
        if not isinstance(changes, (tuple, list)):
            self.logger.error("Invalid record change collection")
            state.revision_stop = True
            return
        proposals: dict[tuple[str, str], RemediationRecordChange] = {}
        records = self._revision_records_by_requirement(task)
        try:
            for change in changes:
                key, change = self._merge_record_change(
                    change,
                    task,
                    records,
                    proposals,
                )
                proposals[key] = change
            proposals = self._changed_record_proposals(proposals, records)
        except (TypeError, ValueError) as error:
            self.logger.error("Cannot reassess records: %s", error)
            state.revision_stop = True
            return
        if proposals:
            state.changes.extend(proposals.values())
            state.revision_stop = True

    @staticmethod
    def _revision_records_by_requirement(
        task: LayerRemediationTask,
    ) -> dict[tuple[str, str], Any]:
        return {
            (package.name, finding): record
            for package in task.package_tasks
            for finding, record in package.records.items()
        }

    def _merge_record_change(
        self,
        change: RemediationRecordChange,
        task: LayerRemediationTask,
        records: dict[tuple[str, str], Any],
        proposals: dict[tuple[str, str], RemediationRecordChange],
    ) -> tuple[tuple[str, str], RemediationRecordChange]:
        if not isinstance(change, RemediationRecordChange):
            raise TypeError("Invalid record change")
        self._validate_record_change(change)
        key = (change.recipe, change.vulnerability_id)
        record = records.get(key)
        if (
            record is None
            or not is_revision_record(record)
            or change.layer != task.name
            or change.path != record.source_path
        ):
            raise ValueError(f"Unknown, ambiguous, or mismatched record: {key}")
        previous = proposals.get(key)
        if previous is not None:
            change = self._combine_record_changes(previous, change)
        return key, change

    @staticmethod
    def _validate_record_change(change: RemediationRecordChange) -> None:
        recipe = change.recipe
        finding = change.vulnerability_id
        version = change.first_fixed_version
        valid_version = version is None or (
            isinstance(version, str)
            and version == version.strip()
            and not any(unicodedata.category(char).startswith("C") for char in version)
        )
        if (
            not isinstance(recipe, str)
            or not isinstance(finding, str)
            or not isinstance(change.reason, str)
            or not change.reason.strip()
            or (version is None and change.strategy is None)
            or not valid_version
        ):
            raise ValueError("Invalid record change")

    @staticmethod
    def _combine_record_changes(
        previous: RemediationRecordChange,
        change: RemediationRecordChange,
    ) -> RemediationRecordChange:
        previous_version = previous.first_fixed_version
        version = change.first_fixed_version
        if (
            previous_version is not None
            and version is not None
            and previous_version != version
        ):
            raise ValueError("Conflicting record changes")
        if (
            previous.strategy is not None
            and change.strategy is not None
            and previous.strategy != change.strategy
        ):
            raise ValueError("Conflicting record changes")
        return replace(
            previous,
            first_fixed_version=(previous_version if version is None else version),
            strategy=previous.strategy if change.strategy is None else change.strategy,
            reason="\n".join(dict.fromkeys((previous.reason, change.reason))),
        )

    @staticmethod
    def _changed_record_proposals(
        proposals: dict[tuple[str, str], RemediationRecordChange],
        records: dict[tuple[str, str], Any],
    ) -> dict[tuple[str, str], RemediationRecordChange]:
        return {
            key: change
            for key, change in proposals.items()
            if (
                change.first_fixed_version is not None
                and change.first_fixed_version != records[key].first_fixed_version
            )
            or (
                change.strategy is not None and change.strategy != records[key].strategy
            )
        }

    def _log_unavailable_strategies(self, layer: str, state: _RevisionRunState) -> None:
        for strategy, reasons in sorted(state.unavailable_reasons.items()):
            for reason in reasons:
                self.logger.info(
                    "Revision strategy %s unavailable for %s: %s",
                    strategy,
                    layer,
                    reason,
                )

    def _fail_incomplete_plan(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        plan: RevisionPlan,
        state: _RevisionRunState,
    ) -> bool:
        self.logger.error(
            "No complete revision plan for layer %s; uncovered requirements: %s",
            task.name,
            _format_requirements(plan.uncovered_requirements),
        )
        self._propose_replacement_strategies(
            task,
            plan.uncovered_requirements,
            "No viable candidate was found for the approved strategy",
            state,
        )
        self._persist(task, workspace, state, succeeded=False)
        return False

    def _propose_replacement_strategies(
        self,
        task: LayerRemediationTask,
        uncovered_requirements: frozenset[tuple[str, str]],
        failure_reason: str,
        state: _RevisionRunState,
    ) -> None:
        records_by_requirement = {
            (record.recipe, record.vulnerability_id): record
            for package_task in task.package_tasks
            for record in package_task.records.values()
        }
        for requirement in sorted(uncovered_requirements):
            record = records_by_requirement.get(requirement)
            if record is None:
                self.logger.error("No record matches requirement %s", requirement)
                continue
            approved_strategy = record.strategy
            if approved_strategy is None:
                self.logger.error("No approved strategy for %s", requirement)
                continue
            strategy = get_next_strategy(approved_strategy, task.name, self.config)
            if strategy is None:
                self.logger.error("No replacement strategy for %s", requirement)
                continue
            reason = self._unavailability_reason(
                approved_strategy, failure_reason, state
            )
            state.changes.append(
                RemediationRecordChange(
                    record.source_path,
                    record.recipe,
                    record.layer,
                    record.vulnerability_id,
                    f"{reason}; {strategy} requires human approval",
                    strategy=strategy,
                )
            )

    def _unavailability_reason(
        self, strategy: PatcherStrategy, fallback: str, state: _RevisionRunState
    ) -> str:
        reasons = state.unavailable_reasons.get(strategy)
        if reasons:
            return "; ".join(reasons)
        return f"{fallback} for approved strategy {strategy}"

    def _execute_and_persist(
        self,
        plan: RevisionPlan,
        task: LayerRemediationTask,
        workspace: Workspace,
        state: _RevisionRunState,
    ) -> bool:
        succeeded = self._execute(plan, task, workspace, state)
        if not succeeded and not state.revision_stop:
            failed = next(
                (
                    candidate
                    for candidate, outcome in zip(plan.actions, state.outcomes)
                    if not outcome["success"]
                ),
                None,
            )
            if failed is not None:
                self._propose_replacement_strategies(
                    task,
                    failed.covered_requirements,
                    "Strategy execution failed",
                    state,
                )
        persisted = self._persist(task, workspace, state, succeeded=succeeded)
        return succeeded and persisted

    def _plan(
        self,
        task: LayerRemediationTask,
        candidates: tuple[RevisionCandidate, ...],
    ) -> RevisionPlan:
        """Select a complete, non-redundant plan for the whole layer task.

        Planning compares candidate coverage and impact before any strategy
        mutates the workspace. A layer update may cover several recipe
        requirements and should prevent redundant recipe-level actions.

        Args:
            task: Requirements for exactly one upstream layer.
            candidates: Non-mutating results from approved strategies.

        Returns:
            Selected actions, all considered candidates, and any uncovered
            requirements.
        """
        configured_strategies = {strategy.name for strategy in self.strategies}
        valid_candidates = self._valid_candidates(
            task,
            candidates,
            configured_strategies,
        )
        requirement_set = _requirements(task)
        selected = self._select_candidates(requirement_set, valid_candidates)
        if selected is None:
            return self._incomplete_plan(
                requirement_set,
                tuple(valid_candidates),
                candidates,
            )
        return RevisionPlan(
            actions=selected,
            candidates=candidates,
            uncovered_requirements=frozenset(),
        )

    def _valid_candidates(
        self,
        task: LayerRemediationTask,
        candidates: tuple[RevisionCandidate, ...],
        configured_strategies: set[PatcherStrategy],
    ) -> list[RevisionCandidate]:
        requirements = _requirements(task)
        return [
            candidate
            for candidate in candidates
            if self._candidate_is_valid(
                candidate,
                requirements,
                configured_strategies,
                task,
            )
        ]

    def _candidate_is_valid(
        self,
        candidate: RevisionCandidate,
        requirements: frozenset[tuple[str, str]],
        configured_strategies: set[PatcherStrategy],
        task: LayerRemediationTask,
    ) -> bool:
        rejection_reason = self._candidate_rejection_reason(
            candidate,
            requirements,
            configured_strategies,
            task,
        )
        if rejection_reason:
            self.logger.warning("%s", rejection_reason)
            return False
        return True

    def _candidate_rejection_reason(
        self,
        candidate: RevisionCandidate,
        requirements: frozenset[tuple[str, str]],
        configured_strategies: set[PatcherStrategy],
        task: LayerRemediationTask,
    ) -> str | None:
        layer = task.name
        if candidate.strategy not in configured_strategies:
            return f"Ignoring candidate from unconfigured strategy {candidate.strategy}"
        unavailable_reason = self.config.get_unavailability_reason(
            candidate.strategy, layer
        )
        if unavailable_reason:
            return f"Ignoring candidate: {unavailable_reason}"
        if candidate.impact_rank < 0:
            return (
                "Ignoring candidate with negative impact rank from "
                f"{candidate.strategy}"
            )
        coverage_reason = self._candidate_coverage_rejection(
            candidate,
            requirements,
        )
        if coverage_reason:
            return coverage_reason
        if not _candidate_strategy_is_approved(candidate, task):
            return "Ignoring candidate from a strategy that is not approved"
        return None

    @staticmethod
    def _candidate_coverage_rejection(
        candidate: RevisionCandidate,
        requirements: frozenset[tuple[str, str]],
    ) -> str | None:
        if not candidate.covered_requirements:
            return (
                f"Ignoring candidate from {candidate.strategy} with invalid "
                "requirement coverage"
            )
        if not candidate.covered_requirements <= requirements:
            return (
                f"Ignoring candidate from {candidate.strategy} with invalid "
                "requirement coverage"
            )
        return None

    def _select_candidates(
        self,
        requirements: frozenset[tuple[str, str]],
        candidates: list[RevisionCandidate],
    ) -> tuple[RevisionCandidate, ...] | None:
        """Return the lowest-impact non-overlapping complete candidate set."""
        if not candidates:
            return None

        plans: dict[
            frozenset[tuple[str, str]],
            tuple[int, tuple[RevisionCandidate, ...]],
        ] = {frozenset(): (0, ())}
        for candidate in candidates:
            for covered, (cost, actions) in tuple(plans.items()):
                self._extend_plan(
                    plans,
                    candidate,
                    covered,
                    cost,
                    actions,
                )

        selected = plans.get(requirements)
        return selected[1] if selected is not None else None

    @staticmethod
    def _extend_plan(
        plans: dict[
            frozenset[tuple[str, str]],
            tuple[int, tuple[RevisionCandidate, ...]],
        ],
        candidate: RevisionCandidate,
        covered: frozenset[tuple[str, str]],
        cost: int,
        actions: tuple[RevisionCandidate, ...],
    ) -> None:
        if candidate.covered_requirements & covered:
            return
        combined = covered | candidate.covered_requirements
        proposed_actions = (*actions, candidate)
        proposed_cost = cost + candidate.impact_rank
        current = plans.get(combined)
        if current is None or _plan_key(proposed_cost, proposed_actions) < _plan_key(
            current[0], current[1]
        ):
            plans[combined] = (proposed_cost, proposed_actions)

    def _incomplete_plan(
        self,
        requirements: frozenset[tuple[str, str]],
        valid_candidates: tuple[RevisionCandidate, ...],
        candidates: tuple[RevisionCandidate, ...],
    ) -> RevisionPlan:
        reachable = _reachable_requirements(valid_candidates)
        uncovered = requirements - reachable
        if not uncovered:
            uncovered = requirements
        return RevisionPlan(
            actions=(),
            candidates=candidates,
            uncovered_requirements=uncovered,
        )

    def _execute(
        self,
        plan: RevisionPlan,
        task: LayerRemediationTask,
        workspace: Workspace,
        state: _RevisionRunState,
    ) -> bool:
        """Execute selected candidates through their owning strategies.

        Args:
            plan: Plan selected by ``_plan``.
            task: Requirements for the plan's upstream layer.
            workspace: Prepared workspace for strategy operations.
            state: State for this patch invocation.

        Returns:
            ``True`` if every selected action succeeds; otherwise ``False``.
        """
        strategies = {strategy.name: strategy for strategy in self.strategies}
        for candidate in plan.actions:
            outcome = self._execute_candidate(
                candidate, strategies, task, workspace, state
            )
            state.outcomes.append(outcome)
            if not outcome["success"]:
                return False
        return True

    def _execute_candidate(
        self,
        candidate: RevisionCandidate,
        strategies: dict[PatcherStrategy, RevisionStrategy],
        task: LayerRemediationTask,
        workspace: Workspace,
        state: _RevisionRunState,
    ) -> dict[str, Any]:
        strategy = strategies.get(candidate.strategy)
        if strategy is None:
            return self._failed_outcome(candidate, "Strategy is not configured")

        result = strategy.execute(candidate, task, workspace)
        outcome = _execution_outcome(candidate, result)
        if isinstance(result, StrategyOutcome):
            if result.requires_manual_resolution:
                state.revision_stop = True
            self._validate_record_changes(task, result.record_changes, state)
            if result.record_changes and state.revision_stop:
                outcome["success"] = False
                outcome["reason"] = "Record reassessment required or invalid"
        if not outcome["success"]:
            self.logger.error(
                "Revision strategy %s failed for layer %s",
                candidate.strategy,
                task.name,
            )
        return outcome

    def _failed_outcome(
        self,
        candidate: RevisionCandidate,
        reason: str,
    ) -> dict[str, Any]:
        return {
            "strategy": candidate.strategy,
            "success": False,
            "reason": reason,
            "evidence": [],
            "candidate": _candidate_data(candidate),
        }

    def _persist(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        state: _RevisionRunState,
        *,
        succeeded: bool,
    ) -> bool:
        """Persist the evaluated plan and execution outcomes for review."""
        path = workspace.state_dir / "revision-plan.json"
        try:
            _write_json_atomically(
                path, self._plan_data(task, succeeded, state), self.workflow_config
            )
        except OSError as error:
            self.logger.error("Unable to persist revision plan at %s: %s", path, error)
            return False
        return True

    def _plan_data(
        self,
        task: LayerRemediationTask,
        succeeded: bool,
        state: _RevisionRunState,
    ) -> dict[str, Any]:
        plan = state.plan
        return {
            "layer": task.name,
            "feature_branch": task.feature_branch,
            "requirements": _requirements_data(_requirements(task)),
            "candidates": _candidate_list(plan.candidates) if plan else [],
            "selected": _candidate_list(plan.actions) if plan else [],
            "uncovered_requirements": (
                _requirements_data(plan.uncovered_requirements) if plan else []
            ),
            "outcomes": list(state.outcomes),
            "unavailable_strategies": _unavailable_strategy_data(
                state.unavailable_reasons
            ),
            "succeeded": succeeded,
        }


def _requirements(task: LayerRemediationTask) -> frozenset[tuple[str, str]]:
    return frozenset(
        (package.name, vulnerability_id)
        for package in task.package_tasks
        for vulnerability_id in package.get_revision_records()
    )


def _reachable_requirements(
    candidates: tuple[RevisionCandidate, ...],
) -> frozenset[tuple[str, str]]:
    reachable: set[tuple[str, str]] = set()
    for candidate in candidates:
        reachable.update(candidate.covered_requirements)
    return frozenset(reachable)


def _candidate_strategy_is_approved(
    candidate: RevisionCandidate,
    task: LayerRemediationTask,
) -> bool:
    approved_strategies = {
        (package.name, vulnerability_id): record.strategy
        for package in task.package_tasks
        for vulnerability_id, record in package.get_revision_records().items()
    }
    return all(
        approved_strategies.get(requirement) == candidate.strategy
        for requirement in candidate.covered_requirements
    )


def _execution_outcome(
    candidate: RevisionCandidate,
    result: StrategyOutcome | bool,
) -> dict[str, Any]:
    if isinstance(result, StrategyOutcome):
        succeeded = result.succeeded
        reason = result.reason
        evidence = result.evidence
    else:
        succeeded = result
        reason = "" if succeeded else "Strategy execution failed"
        evidence = ()
    return {
        "strategy": candidate.strategy,
        "success": succeeded,
        "reason": reason,
        "evidence": list(evidence),
        "candidate": _candidate_data(candidate),
    }


def _requirement_data(recipe: str, vulnerability: str) -> dict[str, str]:
    return {"recipe": recipe, "vulnerability_id": vulnerability}


def _requirements_data(
    requirements: frozenset[tuple[str, str]],
) -> list[dict[str, str]]:
    return [
        _requirement_data(recipe, vulnerability)
        for recipe, vulnerability in sorted(requirements)
    ]


def _candidate_list(
    candidates: tuple[RevisionCandidate, ...],
) -> list[dict[str, Any]]:
    return [_candidate_data(candidate) for candidate in candidates]


def _unavailable_strategy_data(
    reasons_by_strategy: dict[PatcherStrategy, tuple[str, ...]],
) -> dict[str, list[str]]:
    return {
        str(name): list(reasons)
        for name, reasons in sorted(reasons_by_strategy.items())
    }


def _write_json_atomically(
    path: Path, payload: dict[str, Any], config: "WorkflowConfig | None"
) -> None:
    contents = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    write_file(path, contents, config, atomic=True)


def _plan_key(
    total_impact: int,
    actions: tuple[RevisionCandidate, ...],
) -> tuple[int, int, tuple[tuple[PatcherStrategy, str], ...]]:
    return (
        total_impact,
        len(actions),
        tuple(sorted((action.strategy, repr(action.action)) for action in actions)),
    )


def _candidate_data(candidate: RevisionCandidate) -> dict[str, Any]:
    action = candidate.action
    action_data = vars(action).copy()
    return {
        "strategy": str(candidate.strategy),
        "action": action_data,
        "covered_requirements": [
            {"recipe": recipe, "vulnerability_id": vulnerability}
            for recipe, vulnerability in sorted(candidate.covered_requirements)
        ],
        "impact_rank": candidate.impact_rank,
        "evidence": list(candidate.evidence),
    }


def _format_requirements(requirements: frozenset[tuple[str, str]]) -> str:
    return ", ".join(
        f"{recipe}/{vulnerability}" for recipe, vulnerability in sorted(requirements)
    )
