"""Layer assessment fakes for deterministic upstream history scenarios."""

from pathlib import Path
from unittest.mock import Mock

from bb_remediate.adapters.layer_setup import LayerSetup
from bb_remediate.adapters.layer_setup.manager import LayerRepository
from bb_remediate.adapters.upstream.layer_history import (
    FixCandidate,
    LayerImpact,
    TrackedTip,
)
from bb_remediate.workspace import Workspace


class FakeLayerHistory:
    """Configurable layer history adapter used by CLI integration tests."""

    def __init__(
        self,
        workspace: Path,
        *,
        branch: str = "main",
        base: str = "a" * 40,
        tip: str = "b" * 40,
        versions: dict[str, str] | None = None,
        candidates: dict[str, list[FixCandidate]] | None = None,
        impact: LayerImpact | None = None,
    ) -> None:
        """Configure tracked revisions, recipe evidence, and impact facts."""
        repository = LayerRepository(
            workspace / "layers/core",
            workspace / "layers/core",
            Mock(spec=LayerSetup),
        )
        self.tracked = TrackedTip(repository, branch, base, tip)
        self.versions = versions or {}
        self.candidates = candidates or {}
        self.impact = impact or LayerImpact(0, (), 0, (), (), (), 0)
        self.calls: list[tuple[object, ...]] = []

    def get_tracked_tip(
        self,
        workspace: Workspace,
        layer: str,
        upstream_branch: str | None = None,
    ) -> TrackedTip:
        """Return the configured tracked tip."""
        self.calls.append(("get_tracked_tip", workspace, layer, upstream_branch))
        return self.tracked

    def find_fix_candidates(
        self,
        workspace: Workspace,
        layer: str,
        recipe: str,
        vulnerability_id: str,
        first_fixed_version: str,
        *,
        aliases: tuple[str, ...] = (),
        summary: str = "",
        upstream_branch: str | None = None,
    ) -> list[FixCandidate]:
        """Return configured candidates for one recipe."""
        self.calls.append(
            (
                "find_fix_candidates",
                workspace,
                layer,
                recipe,
                vulnerability_id,
                first_fixed_version,
                aliases,
                summary,
                upstream_branch,
            )
        )
        return list(self.candidates.get(recipe, ()))

    def get_recipe_version_at(
        self,
        workspace: Workspace,
        layer: str,
        recipe: str,
        reference: str,
    ) -> str | None:
        """Return the configured version at the tracked tip."""
        self.calls.append(
            ("get_recipe_version_at", workspace, layer, recipe, reference)
        )
        return self.versions.get(recipe)

    def get_impact(
        self,
        workspace: Workspace,
        layer: str,
        deployed_recipes: tuple[str, ...],
        *,
        upstream_branch: str | None = None,
    ) -> LayerImpact:
        """Return configured deterministic impact facts."""
        self.calls.append(
            (
                "get_impact",
                workspace,
                layer,
                deployed_recipes,
                upstream_branch,
            )
        )
        return self.impact


class FakeLayerSetupManager:
    """Record layer synchronization calls without requiring a setup checkout."""

    def __init__(self) -> None:
        """Initialize an empty synchronization history."""
        self.synchronized: list[Workspace] = []

    def synchronize_all(self, workspace: Workspace) -> None:
        """Record one all-layer synchronization."""
        self.synchronized.append(workspace)
