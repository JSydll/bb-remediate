"""Use a read-only AI agent to annotate deterministic layer evidence."""

import json
import logging
import subprocess
from dataclasses import dataclass
from enum import Enum
from importlib.resources.abc import Traversable

from bb_remediate import TEMPLATES_PATH
from bb_remediate.adapters.agents import AgentCLI
from bb_remediate.adapters.upstream.layer_history import (
    FixCandidate,
    LayerImpact,
    TrackedTip,
)
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace

_PROMPT_TEMPLATE = TEMPLATES_PATH.joinpath("layer_assessment.prompt")


class AdvisorVerdict(str, Enum):
    """Advisory classifications for an existing upstream candidate."""

    FIXES = "fixes"
    PARTIAL = "partial"
    UNRELATED = "unrelated"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class CandidateAdvice:
    """Describe advisory evidence for one deterministic candidate."""

    commit: str
    verdict: AdvisorVerdict
    evidence: str
    risks: str


class LayerAdvisorAgent:
    """Ask a configured coding agent to review existing layer evidence."""

    def __init__(self, agent: AgentCLI, config: WorkflowConfig) -> None:
        """Configure the read-only agent and workflow templates.

        Args:
            agent: Coding-agent CLI used for bounded read-only requests.
            config: Workflow settings containing product context and templates.
        """
        self.agent = agent
        self.config = config
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def review_candidate(
        self,
        workspace: Workspace,
        tracked: TrackedTip,
        record: RemediationRecord,
        candidate: FixCandidate,
    ) -> CandidateAdvice | None:
        """Review one existing candidate without introducing new OIDs.

        Args:
            workspace: Prepared product workspace.
            tracked: Validated tracked branch and layer repository.
            record: Finding whose upstream fix is being assessed.
            candidate: Existing deterministic commit candidate.

        Returns:
            Strictly parsed advice, or ``None`` when advisory review is
            unavailable or invalid.
        """
        prompt = self._render_prompt(
            {
                "operation": "candidate",
                "layer": record.layer,
                "base_revision": tracked.base,
                "tip_revision": tracked.tip,
                "recipe": record.recipe,
                "vulnerability_id": record.vulnerability_id,
                "summary": record.summary,
                "candidate_commit": candidate.commit,
                "target_version": candidate.target_version,
                "candidate_paths": ", ".join(
                    path.as_posix() for path in candidate.paths
                ),
                "signals": ", ".join(candidate.signals),
                "product_context": self._get_product_context(),
                "impact_facts": "",
            }
        )
        payload = self._invoke_and_parse_json(
            prompt,
            workspace,
            tracked,
            required_keys={"verdict", "evidence", "risks"},
        )
        if payload is None:
            return None
        try:
            verdict = AdvisorVerdict(payload["verdict"])
            evidence = self._get_nonempty_string(payload, "evidence")
            risks = self._get_nonempty_string(payload, "risks", allow_empty=True)
        except (KeyError, TypeError, ValueError) as error:
            self.logger.warning("Ignoring invalid layer candidate advice: %s", error)
            return None
        return CandidateAdvice(candidate.commit, verdict, evidence, risks)

    def summarize_impact(
        self,
        workspace: Workspace,
        tracked: TrackedTip,
        layer: str,
        impact: LayerImpact,
    ) -> str | None:
        """Summarize deterministic layer-impact facts for human review.

        Args:
            workspace: Prepared product workspace.
            tracked: Validated tracked branch and layer repository.
            layer: Layer name represented by the impact facts.
            impact: Deterministic update impact facts.

        Returns:
            Advisory summary, or ``None`` when invocation or parsing fails.
        """
        impact_facts = (
            f"commits={impact.commit_count}; "
            f"changed_paths={len(impact.changed_paths)}; "
            f"changed_deployed_recipes="
            f"{', '.join(impact.changed_deployed_recipes) or 'none'}; "
            f"global_paths="
            f"{', '.join(path.as_posix() for path in impact.global_impact_paths) or 'none'}; "
            f"compatibility_changes="
            f"{'; '.join(impact.compatibility_changes) or 'none'}"
        )
        prompt = self._render_prompt(
            {
                "operation": "impact",
                "layer": layer,
                "base_revision": tracked.base,
                "tip_revision": tracked.tip,
                "recipe": "",
                "vulnerability_id": "",
                "summary": "",
                "candidate_commit": "",
                "target_version": "",
                "candidate_paths": "",
                "signals": "",
                "product_context": self._get_product_context(),
                "impact_facts": impact_facts,
            }
        )
        payload = self._invoke_and_parse_json(
            prompt,
            workspace,
            tracked,
            required_keys={"summary"},
        )
        if payload is None:
            return None
        try:
            return self._get_nonempty_string(payload, "summary")
        except (KeyError, TypeError, ValueError) as error:
            self.logger.warning("Ignoring invalid layer impact advice: %s", error)
            return None

    def _invoke_and_parse_json(
        self,
        prompt: str,
        workspace: Workspace,
        tracked: TrackedTip,
        *,
        required_keys: set[str],
    ) -> dict[str, object] | None:
        try:
            result = self.agent.invoke(
                prompt,
                workspace,
                working_directory=tracked.repository.repo_path,
                read_only=True,
            )
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            self.logger.warning("Layer advisor invocation failed: %s", error)
            return None
        if not result.succeeded:
            self.logger.warning(
                "Layer advisor exited with status %s: %s",
                result.returncode,
                result.stderr.strip(),
            )
            return None
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            self.logger.warning("Layer advisor returned invalid JSON: %s", error)
            return None
        if not isinstance(payload, dict) or set(payload) != required_keys:
            self.logger.warning("Layer advisor returned an unexpected JSON shape")
            return None
        return payload

    def _render_prompt(self, values: dict[str, str]) -> str:
        template_path: Traversable = _PROMPT_TEMPLATE
        if self.config.templates_dir is not None:
            custom = self.config.templates_dir / template_path.name
            if custom.is_file():
                return custom.read_text(encoding="utf-8").format_map(values)
        return template_path.read_text(encoding="utf-8").format_map(values)

    def _get_product_context(self) -> str:
        try:
            return self.config.product_context.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            self.logger.warning("Unable to load product context for advisor: %s", error)
            return "Unavailable."

    @staticmethod
    def _get_nonempty_string(
        payload: dict[str, object],
        key: str,
        *,
        allow_empty: bool = False,
    ) -> str:
        value = payload[key]
        if not isinstance(value, str) or (not allow_empty and not value.strip()):
            raise TypeError(f"Expected a non-empty string for {key}")
        return value.strip()
