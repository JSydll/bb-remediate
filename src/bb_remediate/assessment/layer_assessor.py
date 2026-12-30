"""Reconcile upstream layer evidence with package remediation strategies."""

from dataclasses import dataclass

from packaging.version import InvalidVersion, Version

from bb_remediate.adapters.upstream.layer_history import (
    FixCandidate,
    FixCandidateKind,
    LayerHistory,
)
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    PatcherStrategy,
    get_strategy_priority,
)
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


@dataclass(frozen=True)
class _FixCandidateCollection:
    record: RemediationRecord
    candidates: tuple[FixCandidate, ...]
    tip_version: str | None
    tip_covers_finding: bool


class LayerAssessor:
    """Reconcile deterministic upstream history with layer task strategies."""

    def __init__(self, history: LayerHistory, config: PatcherConfig) -> None:
        """Configure the upstream evidence and strategy adapters.

        Args:
            history: Read-only layer history inspection adapter.
            config: Patcher availability and per-layer configuration.
        """
        self.history = history
        self.config = config

    def assess(self, task: LayerRemediationTask, workspace: Workspace) -> bool:
        """Apply available upstream evidence to every revision-eligible finding.

        Args:
            task: Requirements for one upstream layer.
            workspace: Prepared workspace containing that layer.

        Returns:
            ``True`` after all findings have been reconciled.

        Raises:
            RuntimeError: If task identities conflict or branch history cannot
                be inspected.
            ValueError: If a fixed or resolved recipe version is invalid.
        """
        fixes = self._find_fixes(task, workspace)
        self._apply_strategies(task, fixes)
        return True

    def _find_fixes(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> dict[tuple[str, str], _FixCandidateCollection]:
        layer_config = self.config.upstream_layers.get(task.name)
        upstream_branch = (
            layer_config.upstream_branch if layer_config is not None else None
        )
        tracked = self.history.get_tracked_tip(workspace, task.name, upstream_branch)
        fixes: dict[tuple[str, str], _FixCandidateCollection] = {}
        for package in task.package_tasks:
            for vulnerability_id, record in package.get_revision_records().items():
                key = (package.name, vulnerability_id)
                if (
                    key in fixes
                    or record.layer != task.name
                    or record.recipe != package.name
                    or record.vulnerability_id != vulnerability_id
                ):
                    raise RuntimeError(f"Ambiguous or mismatched layer finding: {key}")
                candidates = tuple(
                    self.history.find_fix_candidates(
                        workspace,
                        task.name,
                        package.name,
                        vulnerability_id,
                        record.first_fixed_version,
                        summary=record.summary,
                        upstream_branch=upstream_branch,
                    )
                )
                tip_version = self.history.get_recipe_version_at(
                    workspace,
                    task.name,
                    package.name,
                    tracked.tip,
                )
                tip_covers_finding = self._version_covers(
                    tip_version,
                    record.first_fixed_version,
                    package.name,
                )
                fixes[key] = _FixCandidateCollection(
                    record,
                    candidates,
                    tip_version,
                    tip_covers_finding,
                )
        return fixes

    def _apply_strategies(
        self,
        task: LayerRemediationTask,
        fixes: dict[tuple[str, str], _FixCandidateCollection],
    ) -> None:
        for (recipe, vulnerability_id), fix in fixes.items():
            candidate = self._get_cherry_pick_candidate(fix.candidates)
            strategy = self._select_strategy(
                task.name, candidate, fix.tip_covers_finding
            )
            fix.record.strategy = strategy
            self._update_cherry_pick_fields(fix.record, candidate, strategy)
            rationale = self._get_strategy_rationale(
                recipe,
                vulnerability_id,
                candidate,
                fix,
                strategy,
            )
            fix.record.recommendation_rationale = "\n".join(
                filter(None, (fix.record.recommendation_rationale, rationale))
            )

    @staticmethod
    def _get_cherry_pick_candidate(
        candidates: tuple[FixCandidate, ...],
    ) -> FixCandidate | None:
        return next(
            (
                candidate
                for candidate in candidates
                if candidate.kind is FixCandidateKind.VERSION_BUMP
            ),
            None,
        )

    def _select_strategy(
        self,
        layer: str,
        candidate: FixCandidate | None,
        tip_covers_finding: bool,
    ) -> PatcherStrategy | None:
        for strategy in get_strategy_priority(has_fixed_version=True):
            if self.config.get_unavailability_reason(strategy, layer) is not None:
                continue
            if strategy is PatcherStrategy.RECIPE_CHERRY_PICK and candidate is not None:
                return strategy
            if strategy is PatcherStrategy.LAYER_REVISION_UPDATE and tip_covers_finding:
                return strategy
            if strategy is PatcherStrategy.PACKAGE_UPGRADE:
                return strategy
        return None

    @staticmethod
    def _update_cherry_pick_fields(
        record: RemediationRecord,
        candidate: FixCandidate | None,
        strategy: PatcherStrategy | None,
    ) -> None:
        if strategy is PatcherStrategy.RECIPE_CHERRY_PICK and candidate is not None:
            record.cherry_pick_commit = candidate.commit
            record.cherry_pick_paths = [path.as_posix() for path in candidate.paths]
            record.cherry_pick_target_version = candidate.target_version
            return
        record.cherry_pick_commit = None
        record.cherry_pick_paths = None
        record.cherry_pick_target_version = None

    @staticmethod
    def _get_strategy_rationale(
        recipe: str,
        vulnerability_id: str,
        candidate: FixCandidate | None,
        fix: _FixCandidateCollection,
        strategy: PatcherStrategy | None,
    ) -> str:
        evidence = [
            (
                f"{recipe}/{vulnerability_id}: upstream tip version "
                f"{fix.tip_version or 'unknown'}; "
                f"covered={str(fix.tip_covers_finding).lower()}."
            )
        ]
        if candidate is not None:
            evidence.append(
                f"Cherry-pick candidate {candidate.commit}: "
                f"{', '.join(candidate.signals)} "
                f"({candidate.confidence.value} confidence)."
            )
        elif fix.candidates:
            evidence.append(
                "Patch evidence without a cherry-pickable version bump: "
                + "; ".join(
                    sorted(signal for item in fix.candidates for signal in item.signals)
                )
                + "."
            )
        else:
            evidence.append("No upstream fix candidate was found.")
        evidence.append(
            f"Selected strategy: {strategy.value if strategy is not None else 'none'}."
        )
        return " ".join(evidence)

    @staticmethod
    def _version_covers(
        actual: str | None,
        minimum: str,
        recipe: str,
    ) -> bool:
        if actual is None:
            return False
        try:
            return Version(actual) >= Version(minimum)
        except InvalidVersion as exc:
            raise ValueError(
                f"Unable to compare recipe {recipe} version {actual!r} "
                f"with minimum {minimum!r}"
            ) from exc
