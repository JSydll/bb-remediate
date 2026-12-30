"""Tests for read-only advisory layer assessment."""

import json
from pathlib import Path
from unittest.mock import Mock

from bb_remediate.adapters.agents import AgentCLI
from bb_remediate.assessment.layer_advisor_agent import (
    AdvisorVerdict,
    LayerAdvisorAgent,
)
from bb_remediate.adapters.agents.result import AgentCLIResult
from bb_remediate.adapters.upstream.layer_history import (
    FixCandidate,
    FixCandidateConfidence,
    FixCandidateKind,
    LayerImpact,
    TrackedTip,
)
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace


def _config(tmp_path: Path) -> WorkflowConfig:
    context = tmp_path / "context.txt"
    context.write_text("Internet-exposed service.", encoding="utf-8")
    return WorkflowConfig(
        sbom_path=tmp_path / "sbom.json",
        workspace_roots=[tmp_path],
        product_name="product",
        product_variant="main",
        product_layer=tmp_path / "meta-product",
        product_context=context,
        image_name="image",
    )


def _tracked(tmp_path: Path) -> TrackedTip:
    repo = tmp_path / "layer"
    repo.mkdir()
    return TrackedTip(Mock(), "main", "a" * 40, "b" * 40)


def _record() -> RemediationRecord:
    return RemediationRecord(
        vulnerability_id="CVE-2025-1000",
        recipe="curl",
        layer="meta-example",
        current_version="8.0",
        first_fixed_version="8.1",
        summary="CVE in curl",
        affected_sources=[],
        recommendation_rationale="",
        threat_model_context="",
        strategy=None,
        severity="HIGH",
    )


def _candidate() -> FixCandidate:
    return FixCandidate(
        commit="c" * 40,
        target_version="8.1",
        paths=(Path("recipes/curl/curl_8.1.bb"),),
        kind=FixCandidateKind.VERSION_BUMP,
        signals=("version:8.1>=8.1",),
        confidence=FixCandidateConfidence.MEDIUM,
    )


def test_reviews_candidate_read_only_and_parses_exact_json(tmp_path: Path) -> None:
    agent = Mock(spec=AgentCLI)
    agent.invoke.return_value = AgentCLIResult(
        0,
        json.dumps(
            {
                "verdict": "fixes",
                "evidence": "The recipe version reaches the fixed release.",
                "risks": "Build compatibility should be checked.",
            }
        ),
        "",
    )
    tracked = _tracked(tmp_path)
    workspace = Workspace(tmp_path, tmp_path, tmp_path / "state", {})

    advice = LayerAdvisorAgent(agent, _config(tmp_path)).review_candidate(
        workspace, tracked, _record(), _candidate()
    )

    assert advice is not None
    assert advice.verdict is AdvisorVerdict.FIXES
    assert advice.commit == "c" * 40
    _, kwargs = agent.invoke.call_args
    assert kwargs["working_directory"] == tracked.repository.repo_path
    assert kwargs["read_only"] is True


def test_rejects_extra_json_fields_and_failed_process(tmp_path: Path) -> None:
    agent = Mock(spec=AgentCLI)
    agent.invoke.side_effect = [
        AgentCLIResult(
            0,
            '{"verdict":"fixes","evidence":"x","risks":"","commit":"invented"}',
            "",
        ),
        AgentCLIResult(1, "", "unavailable"),
    ]
    tracked = _tracked(tmp_path)
    workspace = Workspace(tmp_path, tmp_path, tmp_path / "state", {})
    advisor = LayerAdvisorAgent(agent, _config(tmp_path))

    assert advisor.review_candidate(workspace, tracked, _record(), _candidate()) is None
    assert (
        advisor.summarize_impact(
            workspace,
            tracked,
            "meta-example",
            LayerImpact(0, (), 0, (), (), (), 0),
        )
        is None
    )
