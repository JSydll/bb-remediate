"""Plan and coordinate layer revision strategies."""

import json
import logging
from dataclasses import dataclass, field
from threading import local
from pathlib import Path
from typing import Any

from bb_remediate.patching.patcher_config import PatcherConfig, get_strategy_priority
from bb_remediate.patching.revision_strategy import (
    LayerRevisionUpdateAction,
    RevisionCandidate,
    RevisionStrategy,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import (
    LayerPackageVersion,
    LayerRemediationTask,
)
from bb_remediate.workspace import Workspace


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


@dataclass
class RevisionPatcher:
    """Orchestrate revision strategies for one upstream-layer task.

    The patcher evaluates strategies, selects a whole-task plan, and executes
    its actions. Strategy-specific candidate discovery and mutations belong to
    the injected strategies.

    Attributes:
        strategies: Enabled strategies used for candidate evaluation and
            execution.
    """

    strategies: tuple[RevisionStrategy, ...]
    config: PatcherConfig = field(default_factory=PatcherConfig)
    logger: logging.Logger = field(init=False, repr=False)
    _diagnostics: local = field(init=False, repr=False)

    def __post_init__(self) -> None:
        names = [strategy.name for strategy in self.strategies]
        if len(names) != len(set(names)):
            raise ValueError("Revision strategy names must be unique")
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")
        self._diagnostics = local()

    @property
    def last_plan(self) -> RevisionPlan | None:
        """Return the last plan evaluated by the current worker thread."""
        return getattr(self._diagnostics, "last_plan", None)

    @last_plan.setter
    def last_plan(self, value: RevisionPlan | None) -> None:
        self._diagnostics.last_plan = value

    @property
    def last_outcomes(self) -> tuple[dict[str, Any], ...]:
        """Return execution outcomes recorded by the current worker thread."""
        return getattr(self._diagnostics, "last_outcomes", ())

    @last_outcomes.setter
    def last_outcomes(self, value: tuple[dict[str, Any], ...]) -> None:
        self._diagnostics.last_outcomes = value

    @property
    def unavailable_reasons(self) -> dict[str, tuple[str, ...]]:
        """Return unavailable strategy reasons for the current worker thread."""
        reasons = getattr(self._diagnostics, "unavailable_reasons", None)
        if reasons is None:
            reasons = {}
            self._diagnostics.unavailable_reasons = reasons
        return reasons

    @unavailable_reasons.setter
    def unavailable_reasons(self, value: dict[str, tuple[str, ...]]) -> None:
        self._diagnostics.unavailable_reasons = value

    def patch(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Plan and apply the least-impact remediation for a layer task.

        Args:
            task: Requirements for exactly one upstream layer.
            workspace: Prepared workspace used to inspect and modify the task.

        Returns:
            ``True`` when the selected plan and its required validations
            succeed, otherwise ``False``.
        """
        if not _requirements(task):
            return self._fail_empty_task(task, workspace)
        if task.remediation_record is None:
            self.logger.error("Layer task %s has no approved revision proposal", task.name)
            return False

        candidates = self._evaluate_strategies(task, workspace)
        plan = self._plan(task, candidates)
        self.last_plan = plan
        self.last_outcomes = ()
        if not self._plan_matches_approved_record(plan, task):
            self.logger.error(
                "Revision plan for %s does not match its approved proposal",
                task.name,
            )
            self._persist(task, workspace, succeeded=False)
            return False
        if plan.uncovered_requirements:
            return self._fail_incomplete_plan(task, workspace, plan)

        return self._execute_and_persist(plan, task, workspace)

    @staticmethod
    def _plan_matches_approved_record(
        plan: RevisionPlan,
        task: LayerRemediationTask,
    ) -> bool:
        record = task.remediation_record
        if record is None:
            return False
        layer_actions = [
            candidate
            for candidate in plan.actions
            if isinstance(candidate.action, LayerRevisionUpdateAction)
        ]
        if not layer_actions:
            return True

        approved_ids = set(record.affected_vulnerabilities)
        approved_requirements = {
            (package.recipe, vulnerability_id)
            for package in task.packages
            for vulnerability_id in package.first_fixed_versions
            if vulnerability_id in approved_ids
        }
        if {vulnerability_id for _, vulnerability_id in approved_requirements} != (
            approved_ids
        ):
            return False
        return all(
            candidate.action.base_revision == record.current_revision
            and candidate.action.target_revision == record.recommended_revision
            and candidate.covered_requirements == approved_requirements
            for candidate in layer_actions
        )

    def _fail_empty_task(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        self.logger.error(
            "Layer task %s has no fixed-version requirements",
            task.name,
        )
        self.last_plan = RevisionPlan((), (), frozenset())
        self.last_outcomes = ()
        self.unavailable_reasons = {}
        self._persist(task, workspace, succeeded=False)
        return False

    def _evaluate_strategies(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> tuple[RevisionCandidate, ...]:
        candidates: list[RevisionCandidate] = []
        self.unavailable_reasons = {}
        approved_strategies = {
            strategy
            for package in task.packages
            for strategy in package.strategies.values()
        }
        for strategy_name in approved_strategies:
            self._strategy_is_available(strategy_name, task.name)
        for strategy in self.strategies:
            if strategy.name not in approved_strategies:
                continue
            if not self._strategy_is_available(strategy.name, task.name):
                continue
            evaluation = strategy.evaluate(task, workspace)
            if isinstance(evaluation, StrategyEvaluation):
                candidates.extend(evaluation.candidates)
                self.unavailable_reasons[strategy.name] = evaluation.unavailable_reasons
            else:
                candidates.extend(evaluation)

        self._log_unavailable_strategies(task.name)
        return tuple(candidates)

    def _strategy_is_available(self, strategy_name: str, layer: str) -> bool:
        if not self.config.is_enabled(strategy_name, layer):
            self.unavailable_reasons[strategy_name] = (
                f"{strategy_name} disabled for layer {layer}",
            )
            return False
        if (
            strategy_name == "recipe_version_update_cherrypick"
            and not self.config.fork_url(layer)
        ):
            self.unavailable_reasons[strategy_name] = (
                f"fork URL missing for layer {layer}",
            )
            return False
        return True

    def _log_unavailable_strategies(self, layer: str) -> None:
        for strategy_name, reasons in sorted(self.unavailable_reasons.items()):
            for reason in reasons:
                self.logger.info(
                    "Revision strategy %s unavailable for %s: %s",
                    strategy_name,
                    layer,
                    reason,
                )

    def _fail_incomplete_plan(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        plan: RevisionPlan,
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
            workspace,
        )
        self._persist(task, workspace, succeeded=False)
        return False

    def _propose_replacement_strategies(
        self,
        task: LayerRemediationTask,
        uncovered_requirements: frozenset[tuple[str, str]],
        failure_reason: str,
        workspace: Workspace,
    ) -> None:
        records_by_requirement = {
            (record.recipe, record.vulnerability_id): record
            for package_task in task.package_tasks
            for record in package_task.records.values()
        }
        changed_requirements: set[tuple[str, str]] = set()
        for requirement in sorted(uncovered_requirements):
            if requirement in changed_requirements:
                continue
            record = records_by_requirement.get(requirement)
            if record is None:
                continue
            package = next(
                (
                    package
                    for package in task.packages
                    if package.recipe == record.recipe
                    and record.vulnerability_id in package.first_fixed_versions
                ),
                None,
            )
            if package is None:
                self.logger.warning(
                    "No layer requirement matches %s/%s",
                    record.recipe,
                    record.vulnerability_id,
                )
                continue
            fallback = self._next_feasible_strategy(
                task,
                requirement,
                package,
                workspace,
            )
            if fallback is None:
                continue
            strategy, candidate = fallback
            review_reason = self._unavailability_reason(
                record.strategy,
                failure_reason,
            )
            for recipe, vulnerability_id in candidate.covered_requirements:
                fallback_record = records_by_requirement.get((recipe, vulnerability_id))
                if fallback_record is None:
                    continue
                unavailable_strategy = fallback_record.strategy
                reason = self._unavailability_reason(
                    unavailable_strategy,
                    failure_reason,
                )
                fallback_record.strategy = strategy
                fallback_record.recommendation_rationale = _replacement_rationale(
                    fallback_record.recommendation_rationale,
                    unavailable_strategy,
                    reason,
                    f"{strategy} has a viable candidate requiring human approval",
                )
                changed_requirements.add((recipe, vulnerability_id))
                package_task = next(
                    package_task
                    for package_task in task.package_tasks
                    if package_task.name == recipe
                    and vulnerability_id in package_task.records
                )
                package_task.strategy_review_needed = True
                package_task.strategy_review_reason = reason
            task.strategy_review_needed = True
            task.strategy_review_reason = review_reason

    def _next_feasible_strategy(
        self,
        task: LayerRemediationTask,
        requirement: tuple[str, str],
        package: LayerPackageVersion,
        workspace: Workspace,
    ) -> tuple[str, RevisionCandidate] | None:
        priority = get_strategy_priority(has_fixed_version=True)
        approved_strategy = package.strategies.get(requirement[1])
        if approved_strategy is not None and approved_strategy in priority:
            start_index = priority.index(approved_strategy) + 1
        else:
            start_index = 0

        strategies_by_name = {strategy.name: strategy for strategy in self.strategies}
        for strategy_name in priority[start_index:]:
            strategy = strategies_by_name.get(strategy_name)
            if strategy is None or not self._strategy_is_available(
                strategy_name,
                task.name,
            ):
                continue
            fallback_task = _task_with_strategy(task, strategy_name)
            evaluation = strategy.evaluate(fallback_task, workspace)
            candidates = (
                evaluation.candidates
                if isinstance(evaluation, StrategyEvaluation)
                else tuple(evaluation)
            )
            valid_candidates = self._valid_candidates(
                fallback_task,
                candidates,
                {strategy_name},
            )
            candidate = next(
                (
                    candidate
                    for candidate in valid_candidates
                    if requirement in candidate.covered_requirements
                ),
                None,
            )
            if candidate is not None:
                return strategy_name, candidate
        return None

    def _unavailability_reason(self, strategy: str, fallback: str) -> str:
        reasons = self.unavailable_reasons.get(strategy)
        if reasons:
            return "; ".join(reasons)
        return f"{fallback} for approved strategy {strategy}"

    def _execute_and_persist(
        self,
        plan: RevisionPlan,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        succeeded = self._execute(plan, task, workspace)
        persisted = self._persist(task, workspace, succeeded=succeeded)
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
        configured_names = {strategy.name for strategy in self.strategies}
        valid_candidates = self._valid_candidates(
            task,
            candidates,
            configured_names,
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
        configured_names: set[str],
    ) -> list[RevisionCandidate]:
        requirements = _requirements(task)
        return [
            candidate
            for candidate in candidates
            if self._candidate_is_valid(
                candidate,
                requirements,
                configured_names,
                task,
            )
        ]

    def _candidate_is_valid(
        self,
        candidate: RevisionCandidate,
        requirements: frozenset[tuple[str, str]],
        configured_names: set[str],
        task: LayerRemediationTask,
    ) -> bool:
        rejection_reason = self._candidate_rejection_reason(
            candidate,
            requirements,
            configured_names,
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
        configured_names: set[str],
        task: LayerRemediationTask,
    ) -> str | None:
        layer = task.name
        if candidate.strategy not in configured_names:
            return f"Ignoring candidate from unconfigured strategy {candidate.strategy}"
        if not self.config.is_enabled(candidate.strategy, layer):
            return f"Ignoring candidate from disabled strategy {candidate.strategy}"
        if (
            candidate.strategy == "recipe_version_update_cherrypick"
            and not self.config.fork_url(layer)
        ):
            return f"Ignoring cherry-pick candidate without a fork URL for {layer}"
        if candidate.impact_rank < 0:
            return (
                "Ignoring candidate with negative impact rank from "
                f"{candidate.strategy}"
            )
        if (
            not candidate.covered_requirements
            or not candidate.covered_requirements <= requirements
        ):
            return (
                f"Ignoring candidate from {candidate.strategy} with invalid "
                "requirement coverage"
            )
        if not _candidate_strategy_is_approved(candidate, task):
            return "Ignoring candidate from a strategy that is not approved"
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
    ) -> bool:
        """Execute selected candidates through their owning strategies.

        Args:
            plan: Plan selected by ``_plan``.
            task: Requirements for the plan's upstream layer.
            workspace: Prepared workspace for strategy operations.

        Returns:
            ``True`` if every selected action succeeds; otherwise ``False``.
        """
        strategies = {strategy.name: strategy for strategy in self.strategies}
        outcomes: list[dict[str, Any]] = []
        for candidate in plan.actions:
            outcome = self._execute_candidate(candidate, strategies, task, workspace)
            outcomes.append(outcome)
            self.last_outcomes = tuple(outcomes)
            if not outcome["success"]:
                return False
        return True

    def _execute_candidate(
        self,
        candidate: RevisionCandidate,
        strategies: dict[str, RevisionStrategy],
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> dict[str, Any]:
        strategy = strategies.get(candidate.strategy)
        if strategy is None:
            return self._failed_outcome(candidate, "Strategy is not configured")

        result = strategy.execute(candidate, task, workspace)
        outcome = _execution_outcome(candidate, result)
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
        *,
        succeeded: bool,
    ) -> bool:
        """Persist the evaluated plan and execution outcomes for review."""
        path = workspace.state_dir / "revision-plan.json"
        try:
            _write_json_atomically(path, self._plan_data(task, succeeded))
        except OSError as error:
            self.logger.error("Unable to persist revision plan at %s: %s", path, error)
            return False
        return True

    def _plan_data(
        self,
        task: LayerRemediationTask,
        succeeded: bool,
    ) -> dict[str, Any]:
        plan = self.last_plan
        return {
            "layer": task.name,
            "feature_branch": task.feature_branch,
            "requirements": _requirements_data(_requirements(task)),
            "candidates": _candidate_list(plan.candidates) if plan else [],
            "selected": _candidate_list(plan.actions) if plan else [],
            "uncovered_requirements": (
                _requirements_data(plan.uncovered_requirements) if plan else []
            ),
            "outcomes": list(self.last_outcomes),
            "unavailable_strategies": _unavailable_strategy_data(
                self.unavailable_reasons
            ),
            "succeeded": succeeded,
        }


def _requirements(task: LayerRemediationTask) -> frozenset[tuple[str, str]]:
    return frozenset(
        (package.recipe, vulnerability_id)
        for package in task.packages
        for vulnerability_id in package.first_fixed_versions
    )


def _task_with_strategy(
    task: LayerRemediationTask,
    strategy: str,
) -> LayerRemediationTask:
    return LayerRemediationTask(
        name=task.name,
        packages=[
            LayerPackageVersion(
                recipe=package.recipe,
                current_version=package.current_version,
                first_fixed_versions=dict(package.first_fixed_versions),
                strategies={
                    vulnerability_id: strategy
                    for vulnerability_id in package.first_fixed_versions
                },
            )
            for package in task.packages
        ],
        remediation_record=task.remediation_record,
        feature_branch=task.feature_branch,
        package_tasks=task.package_tasks,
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
        (package.recipe, vulnerability_id): strategy
        for package in task.packages
        for vulnerability_id, strategy in package.strategies.items()
    }
    return all(
        approved_strategies.get(requirement) == candidate.strategy
        for requirement in candidate.covered_requirements
    )


def _replacement_rationale(
    existing_rationale: str,
    unavailable_strategy: str,
    reason: str,
    proposed_rationale: str,
) -> str:
    return "\n".join(
        part
        for part in (
            existing_rationale.strip(),
            f"Replacement proposal: {unavailable_strategy} is infeasible: {reason}",
            f"Proposed strategy: {proposed_rationale}",
        )
        if part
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
    reasons_by_strategy: dict[str, tuple[str, ...]],
) -> dict[str, list[str]]:
    return {
        name: list(reasons) for name, reasons in sorted(reasons_by_strategy.items())
    }


def _write_json_atomically(path: Path, payload: dict[str, Any]) -> None:
    temporary_path = path.with_suffix(".json.tmp")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary_path.replace(path)


def _plan_key(
    total_impact: int,
    actions: tuple[RevisionCandidate, ...],
) -> tuple[int, int, tuple[tuple[str, str], ...]]:
    return (
        total_impact,
        len(actions),
        tuple(sorted((action.strategy, repr(action.action)) for action in actions)),
    )


def _candidate_data(candidate: RevisionCandidate) -> dict[str, Any]:
    action = candidate.action
    action_data = {
        name: value for name, value in vars(action).items() if name != "fork_url"
    }
    if hasattr(action, "fork_url"):
        action_data["fork_url"] = _redact_url(action.fork_url)
    return {
        "strategy": candidate.strategy,
        "action": action_data,
        "covered_requirements": [
            {"recipe": recipe, "vulnerability_id": vulnerability}
            for recipe, vulnerability in sorted(candidate.covered_requirements)
        ],
        "impact_rank": candidate.impact_rank,
        "evidence": list(candidate.evidence),
    }


def _redact_url(url: str) -> str:
    from urllib.parse import urlsplit, urlunsplit

    parsed = urlsplit(url)
    if not parsed.scheme or not parsed.netloc:
        return url
    host = parsed.netloc.rsplit("@", maxsplit=1)[-1]
    return urlunsplit((parsed.scheme, host, parsed.path, "", ""))


def _format_requirements(requirements: frozenset[tuple[str, str]]) -> str:
    return ", ".join(
        f"{recipe}/{vulnerability}" for recipe, vulnerability in sorted(requirements)
    )
