"""Reconcile upstream layer evidence with package remediation strategies."""

from dataclasses import dataclass, replace
from importlib.resources.abc import Traversable

from packaging.version import InvalidVersion, Version

from bb_remediate import TEMPLATES_PATH
from bb_remediate.assessment.layer_advisor_agent import (
    AdvisorVerdict,
    LayerAdvisorAgent,
)
from bb_remediate.adapters.upstream.layer_history import (
    FixCandidate,
    FixCandidateConfidence,
    FixCandidateKind,
    LayerHistory,
    LayerImpact,
    TrackedTip,
)
from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    RemediationRecord,
)
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    PatcherStrategy,
    get_strategy_priority,
)
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace

_RATIONALE_TEMPLATE = TEMPLATES_PATH.joinpath("layer_assessor.rationale")
_SIDE_EFFECTS_TEMPLATE = TEMPLATES_PATH.joinpath("layer_assessor.side_effects")


@dataclass(frozen=True)
class _FixContext:
    record: RemediationRecord
    candidates: tuple[FixCandidate, ...]
    tip_version: str | None
    tip_covers_finding: bool
    advisor_notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class _LayerAssessmentResult:
    tracked: TrackedTip
    fixes: dict[tuple[str, str], _FixContext]


class LayerAssessor:
    """Reconcile deterministic upstream history with layer task strategies."""

    def __init__(
        self,
        history: LayerHistory,
        config: PatcherConfig,
        advisor: LayerAdvisorAgent | None = None,
    ) -> None:
        """Configure the upstream evidence and strategy adapters.

        Args:
            history: Read-only layer history inspection adapter.
            config: Patcher availability and per-layer configuration.
            advisor: Optional read-only advisory layer for ambiguous evidence.
        """
        self.history = history
        self.config = config
        self.advisor = advisor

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
        assessment = self._find_fixes(task, workspace)
        assessment = self._advise_fixes(workspace, assessment)
        self._apply_strategies(task, assessment.fixes)
        deployed_recipes = tuple(
            sorted({package.name for package in task.package_tasks})
        )
        layer_config = self.config.upstream_layers.get(task.name)
        upstream_branch = (
            layer_config.upstream_branch if layer_config is not None else None
        )
        impact = self.history.get_impact(
            workspace,
            task.name,
            deployed_recipes,
            upstream_branch=upstream_branch,
        )
        impact_summary = (
            self.advisor.summarize_impact(
                workspace,
                assessment.tracked,
                task.name,
                impact,
            )
            if self.advisor is not None
            else None
        )
        task.remediation_record = self._build_record(
            task, assessment, impact, impact_summary
        )
        return True

    def _find_fixes(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> _LayerAssessmentResult:
        layer_config = self.config.upstream_layers.get(task.name)
        upstream_branch = (
            layer_config.upstream_branch if layer_config is not None else None
        )
        tracked = self.history.get_tracked_tip(workspace, task.name, upstream_branch)
        fixes: dict[tuple[str, str], _FixContext] = {}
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
                fixes[key] = _FixContext(
                    record,
                    candidates,
                    tip_version,
                    tip_covers_finding,
                )
        return _LayerAssessmentResult(tracked, fixes)

    @staticmethod
    def _build_record(
        task: LayerRemediationTask,
        assessment: _LayerAssessmentResult,
        impact: LayerImpact,
        impact_summary: str | None = None,
    ) -> LayerRemediationRecord:
        covered = sorted(
            {
                vulnerability_id
                for (_, vulnerability_id), fix in assessment.fixes.items()
                if fix.tip_covers_finding
            }
        )
        finding_rationales = []
        for (recipe, vulnerability_id), fix in sorted(assessment.fixes.items()):
            finding_rationales.append(
                LayerAssessor._get_strategy_rationale(
                    recipe,
                    vulnerability_id,
                    LayerAssessor._get_cherry_pick_candidate(fix.candidates),
                    fix,
                    fix.record.strategy,
                )
            )
        if covered:
            coverage_rationale = (
                f"The tracked tip covers {len(covered)} of "
                f"{len(assessment.fixes)} revision-eligible findings."
            )
        else:
            coverage_rationale = (
                "The tracked tip does not cover a finding; a full layer revision "
                "update is not recommended."
            )
        change_status = (
            "No upstream change is available beyond the product pin.\n"
            if assessment.tracked.base == assessment.tracked.tip
            else ""
        )
        rationale = LayerAssessor._render_template(
            _RATIONALE_TEMPLATE,
            {
                "branch": assessment.tracked.branch,
                "current_revision": assessment.tracked.base,
                "recommended_revision": assessment.tracked.tip,
                "change_status": change_status,
                "finding_rationales": (
                    "\n".join(finding_rationales) + "\n" if finding_rationales else ""
                ),
                "coverage_rationale": coverage_rationale,
            },
        )
        changed_recipe_details = (
            ": " + ", ".join(impact.changed_deployed_recipes)
            if impact.changed_deployed_recipes
            else "."
        )
        side_effects = LayerAssessor._render_template(
            _SIDE_EFFECTS_TEMPLATE,
            {
                "commit_count": str(impact.commit_count),
                "changed_path_count": str(len(impact.changed_paths)),
                "changed_deployed_recipe_count": str(
                    len(impact.changed_deployed_recipes)
                ),
                "deployed_recipe_count": str(impact.deployed_recipe_count),
                "changed_recipe_details": changed_recipe_details,
                "global_paths": (
                    ", ".join(path.as_posix() for path in impact.global_impact_paths)
                    if impact.global_impact_paths
                    else "none"
                ),
                "compatibility_changes": (
                    "; ".join(impact.compatibility_changes)
                    if impact.compatibility_changes
                    else "none"
                ),
                "impact_rank": str(impact.impact_rank),
                "advisor_summary": (
                    f"Advisor impact summary: {impact_summary}"
                    if impact_summary
                    else ""
                ),
            },
        )
        return LayerRemediationRecord(
            layer=task.name,
            current_revision=assessment.tracked.base,
            recommended_revision=assessment.tracked.tip,
            rationale=rationale,
            side_effects=side_effects,
            affected_vulnerabilities=covered,
        )

    def _advise_fixes(
        self,
        workspace: Workspace,
        assessment: _LayerAssessmentResult,
    ) -> _LayerAssessmentResult:
        if self.advisor is None:
            return assessment
        updated = dict(assessment.fixes)
        for key, fix in assessment.fixes.items():
            candidates = []
            notes = list(fix.advisor_notes)
            version_bumps = [
                candidate
                for candidate in fix.candidates
                if candidate.kind is FixCandidateKind.VERSION_BUMP
            ]
            for candidate in fix.candidates:
                if candidate.kind is not FixCandidateKind.VERSION_BUMP or (
                    candidate.confidence is FixCandidateConfidence.HIGH
                    and len(version_bumps) == 1
                ):
                    candidates.append(candidate)
                    continue
                advice = self.advisor.review_candidate(
                    workspace,
                    assessment.tracked,
                    fix.record,
                    candidate,
                )
                if advice is None:
                    candidates.append(candidate)
                    continue
                note = (
                    f"Advisor: {advice.verdict.value} for {advice.commit}; "
                    f"{advice.evidence}"
                )
                if advice.risks:
                    note += f" Risks: {advice.risks}"
                notes.append(note)
                if advice.verdict is AdvisorVerdict.UNRELATED:
                    continue
                candidates.append(
                    replace(candidate, confidence=FixCandidateConfidence.LOW)
                    if advice.verdict is not AdvisorVerdict.FIXES
                    else candidate
                )
            updated[key] = replace(
                fix,
                candidates=tuple(candidates),
                advisor_notes=tuple(notes),
            )
        return replace(assessment, fixes=updated)

    @staticmethod
    def _render_template(template_path: Traversable, values: dict[str, str]) -> str:
        return template_path.read_text(encoding="utf-8").format_map(values).rstrip("\n")

    def _apply_strategies(
        self,
        task: LayerRemediationTask,
        fixes: dict[tuple[str, str], _FixContext],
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
        fix: _FixContext,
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
        evidence.extend(fix.advisor_notes)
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
