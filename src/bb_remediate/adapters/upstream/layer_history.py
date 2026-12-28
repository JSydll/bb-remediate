"""Inspect upstream history for one BitBake layer."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from math import ceil
from pathlib import Path

from packaging.version import InvalidVersion, Version

from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.git_client import CommitInfo, GitClient
from bb_remediate.adapters.layer_setup.manager import (
    LayerRepository,
    LayerSetupManager,
)
from bb_remediate.workspace import Workspace

MIN_LAYER_IMPACT_RANK = 0
MAX_LAYER_IMPACT_RANK = 10
GLOBAL_LAYER_IMPACT_RANK = MAX_LAYER_IMPACT_RANK


class FixCandidateKind(str, Enum):
    """Supported upstream fix candidate categories."""

    VERSION_BUMP = "version_bump"
    PATCH_ADDED = "patch_added"


class FixCandidateConfidence(str, Enum):
    """Confidence levels for deterministic upstream fix evidence."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class TrackedTip:
    """Describe a validated upstream branch tip.

    Attributes:
        repository: Resolved layer and its product setup.
        branch: Selected upstream branch name.
        base: Product-pinned revision.
        tip: Full object ID at the fetched branch tip.
    """

    repository: LayerRepository
    branch: str
    base: str
    tip: str


@dataclass(frozen=True)
class FixCandidate:
    """Describe one upstream commit supported by deterministic evidence.

    Attributes:
        commit: Full Git object ID of the candidate commit.
        target_version: Recipe version after applying the commit.
        paths: Repository-relative paths changed by the commit.
        kind: Whether the change updates a recipe version or only adds a patch.
        signals: Stable descriptions of the evidence that grouped this commit.
        confidence: Confidence used for later advisory review.
    """

    commit: str
    target_version: str
    paths: tuple[Path, ...]
    kind: FixCandidateKind
    signals: tuple[str, ...]
    confidence: FixCandidateConfidence


@dataclass(frozen=True)
class LayerImpact:
    """Summarize deterministic effects of updating a layer.

    Attributes:
        commit_count: Number of non-merge commits between base and tip.
        changed_paths: Repository-relative paths changed by the update.
        deployed_recipe_count: Number of product recipes considered.
        changed_deployed_recipes: Deployed recipes touched by the update.
        global_impact_paths: Paths that affect more than one recipe.
        compatibility_changes: Layer-series or dependency compatibility
            assignment changes.
        impact_rank: Relative impact from zero to ten.
    """

    commit_count: int
    changed_paths: tuple[Path, ...]
    deployed_recipe_count: int
    changed_deployed_recipes: tuple[str, ...]
    global_impact_paths: tuple[Path, ...]
    compatibility_changes: tuple[str, ...]
    impact_rank: int


@dataclass
class _CandidateEvidence:
    commit: CommitInfo
    order: int
    signals: set[str]
    target_versions: set[str]
    version_bump: bool = False


class LayerHistory:
    """Inspect read-only upstream facts for product layers."""

    def __init__(
        self,
        git: GitClient,
        resolver: LayerSetupManager,
        bitbake: Bitbake,
    ) -> None:
        """Configure adapters for Git, setup, and BitBake inspection.

        Args:
            git: Git operations used for remote and ancestry inspection.
            resolver: Adapter that maps a layer name to its repository and setup.
            bitbake: BitBake adapter retained for recipe inspection.
        """
        self.git = git
        self.resolver = resolver
        self.bitbake = bitbake

    def get_tracked_tip(
        self,
        workspace: Workspace,
        layer: str,
        upstream_branch: str | None = None,
    ) -> TrackedTip:
        """Resolve and validate the upstream tip tracked for a layer.

        The configured branch takes precedence over the setup declaration.
        If neither declares a branch, exactly one advertised branch containing
        the pinned revision must be identifiable.

        Args:
            workspace: Prepared product workspace.
            layer: Exact BitBake layer name.
            upstream_branch: Optional workflow-configured upstream branch.

        Returns:
            Selected branch, product base, and fetched tip.

        Raises:
            RuntimeError: If repository safety, origin, branch selection, or
                ancestry validation fails.
        """
        repository = self._get_resolved_repository(workspace, layer)
        root = workspace.root.resolve()
        repo = repository.repo_path
        base = repository.setup.validate_base(root, repo)
        self._validate_origin(repository, root)
        branch = upstream_branch
        if branch is not None:
            if not branch.strip():
                raise RuntimeError(f"Layer {layer} has an empty upstream branch")
        else:
            branch = repository.setup.get_tracked_branch(root, repo)
        if branch is None:
            branch = self._infer_unique_branch(repo, base, layer)

        if not self.git.fetch_ref(repo, branch):
            raise RuntimeError(f"Unable to fetch upstream branch {branch}")
        tip = self.git.head_commit_at_ref(repo, f"origin/{branch}")
        if not self.git.is_merged(repo, base, tip):
            raise RuntimeError(
                f"Pinned layer revision is not an ancestor of {layer}:{branch}"
            )
        return TrackedTip(repository, branch, base, tip)

    def get_recipe_dir(
        self,
        workspace: Workspace,
        layer: str,
        recipe: str,
    ) -> Path:
        """Return the repository-relative directory containing a recipe.

        Args:
            workspace: Prepared workspace containing the layer checkout.
            layer: Exact BitBake layer name.
            recipe: BitBake recipe name.

        Returns:
            Recipe directory relative to the containing Git repository.

        Raises:
            RuntimeError: If BitBake does not resolve the recipe to this layer
                or the source file is outside its repository.
        """
        repository = self._get_resolved_repository(workspace, layer)
        directory, _ = self._get_recipe_location(workspace, repository, recipe)
        return directory

    def get_recipe_version_at(
        self,
        workspace: Workspace,
        layer: str,
        recipe: str,
        reference: str,
    ) -> str | None:
        """Read the highest available recipe version from a Git reference.

        A moved recipe is resolved by its unique recipe filename in the
        referenced tree. Version values may come from BitBake recipe filenames
        or literal ``PV`` assignments.

        Args:
            workspace: Prepared workspace containing the layer checkout.
            layer: Exact BitBake layer name.
            recipe: BitBake recipe name.
            reference: Branch, tag, or commit to inspect.

        Returns:
            The highest resolvable version, or ``None`` if the recipe,
            version, or unique moved directory is unavailable.
        """
        repository = self._get_resolved_repository(workspace, layer)
        directory, _ = self._get_recipe_location(workspace, repository, recipe)
        return self._get_recipe_version_in_repository(
            repository.repo_path, directory, recipe, reference
        )

    def find_fix_candidates(
        self,
        workspace: Workspace,
        layer: str,
        recipe: str,
        vulnerability_id: str,
        first_fixed_version: str,
        *,
        aliases: Sequence[str] = (),
        summary: str = "",
        upstream_branch: str | None = None,
    ) -> list[FixCandidate]:
        """Find deterministic upstream fix commits for one recipe finding.

        Message, diff-content, patch-name, and version-change signals are
        grouped by commit. The branch tip's recipe version is inspected
        separately so callers can assess full-layer coverage. Patch-only
        evidence is retained, while only the earliest valid in-range version
        bump is returned as cherry-pickable.

        Args:
            workspace: Prepared workspace containing the layer checkout.
            layer: Exact BitBake layer name.
            recipe: Recipe affected by the finding.
            vulnerability_id: Primary vulnerability identifier.
            first_fixed_version: Minimum fixed package version.
            aliases: Additional identifiers associated with the finding.
            summary: Finding summary that may contain CVE or GHSA aliases.
            upstream_branch: Optional workflow-configured upstream branch.

        Returns:
            Earliest valid version bump plus patch-only evidence, ordered by
            repository history.

        Raises:
            RuntimeError: If the fixed version is invalid or the layer history
                cannot be inspected safely.
        """
        tracked = self.get_tracked_tip(workspace, layer, upstream_branch)
        repository = tracked.repository
        directory, base_version = self._get_recipe_location(
            workspace, repository, recipe
        )
        identifiers = self._get_finding_identifiers(
            vulnerability_id, aliases=aliases, summary=summary
        )
        fixed = self._parse_version(first_fixed_version, "fixed")
        evidence = self._collect_fix_evidence(
            repository.repo_path,
            tracked,
            directory,
            recipe,
            identifiers,
            fixed,
            first_fixed_version,
        )
        return self._build_fix_candidates(
            tracked,
            directory,
            recipe,
            base_version,
            fixed,
            evidence,
        )

    def _collect_fix_evidence(
        self,
        repo: Path,
        tracked: TrackedTip,
        directory: Path,
        recipe: str,
        identifiers: tuple[str, ...],
        fixed: Version,
        first_fixed_version: str,
    ) -> dict[str, _CandidateEvidence]:
        evidence: dict[str, _CandidateEvidence] = {}
        self._collect_message_evidence(
            repo,
            tracked,
            directory,
            identifiers,
            evidence,
        )
        self._collect_identifier_evidence(
            repo,
            tracked,
            directory,
            identifiers,
            evidence,
        )
        self._collect_version_evidence(
            repo,
            tracked,
            directory,
            recipe,
            fixed,
            first_fixed_version,
            evidence,
        )
        return evidence

    def _collect_message_evidence(
        self,
        repo: Path,
        tracked: TrackedTip,
        directory: Path,
        identifiers: Sequence[str],
        evidence: dict[str, _CandidateEvidence],
    ) -> None:
        scoped_messages = self.git.search_history(
            repo,
            tracked.base,
            tracked.tip,
            paths=(directory,),
            grep=identifiers,
        )
        scoped_oids = {commit.oid for commit in scoped_messages}
        for commit in scoped_messages:
            for identifier in identifiers:
                if self._commit_mentions(commit, identifier):
                    self._add_candidate_evidence(
                        evidence, commit, f"message:{identifier}"
                    )

        layer_messages = self.git.search_history(
            repo,
            tracked.base,
            tracked.tip,
            grep=identifiers,
        )
        for commit in layer_messages:
            if commit.oid not in scoped_oids:
                for identifier in identifiers:
                    if self._commit_mentions(commit, identifier):
                        self._add_candidate_evidence(
                            evidence, commit, f"layer-message:{identifier}"
                        )

    def _collect_identifier_evidence(
        self,
        repo: Path,
        tracked: TrackedTip,
        directory: Path,
        identifiers: Sequence[str],
        evidence: dict[str, _CandidateEvidence],
    ) -> None:
        for identifier in identifiers:
            for commit in self.git.search_history(
                repo,
                tracked.base,
                tracked.tip,
                paths=(directory,),
                pickaxe=(identifier,),
            ):
                self._add_candidate_evidence(evidence, commit, f"diff:{identifier}")
            patch_path = Path(f":(glob){directory.as_posix()}/**/*{identifier}*")
            for commit in self.git.search_history(
                repo,
                tracked.base,
                tracked.tip,
                paths=(patch_path,),
            ):
                self._add_candidate_evidence(
                    evidence, commit, f"patch-name:{identifier}"
                )

    def _collect_version_evidence(
        self,
        repo: Path,
        tracked: TrackedTip,
        directory: Path,
        recipe: str,
        fixed: Version,
        first_fixed_version: str,
        evidence: dict[str, _CandidateEvidence],
    ) -> None:
        history = self.git.search_history(
            repo,
            tracked.base,
            tracked.tip,
            paths=(directory,),
            name_status=True,
        )
        for commit in history:
            matching_recipe_files = set(
                self._get_matching_recipe_files(recipe, commit.paths)
            )
            changed_recipe_files = [
                path
                for path in commit.paths
                if path.parent == directory and path in matching_recipe_files
            ]
            if not changed_recipe_files:
                continue
            target_versions = self._get_versions_from_recipe_paths(
                recipe, changed_recipe_files
            )
            if not target_versions:
                target_versions = {
                    version
                    for path in changed_recipe_files
                    if path.suffix == ".bb"
                    for version in self._get_literal_pv_versions(
                        self.git.read_file_at_ref(repo, commit.oid, path)
                    )
                }
            for target in sorted(target_versions):
                try:
                    target_value = Version(target)
                except InvalidVersion:
                    continue
                if target_value >= fixed:
                    self._add_candidate_evidence(
                        evidence,
                        commit,
                        f"version:{target}>={first_fixed_version}",
                        target_version=target,
                        version_bump=True,
                    )

    @staticmethod
    def _add_candidate_evidence(
        evidence: dict[str, _CandidateEvidence],
        commit: CommitInfo,
        signal: str,
        *,
        target_version: str | None = None,
        version_bump: bool = False,
    ) -> None:
        item = evidence.setdefault(
            commit.oid,
            _CandidateEvidence(
                commit,
                len(evidence),
                set(),
                set(),
            ),
        )
        item.signals.add(signal)
        if target_version is not None:
            item.target_versions.add(target_version)
        item.version_bump = item.version_bump or version_bump

    def _build_fix_candidates(
        self,
        tracked: TrackedTip,
        directory: Path,
        recipe: str,
        base_version: str,
        fixed: Version,
        evidence: dict[str, _CandidateEvidence],
    ) -> list[FixCandidate]:
        candidates: list[FixCandidate] = []
        version_bumps: list[FixCandidate] = []
        for item in sorted(evidence.values(), key=lambda value: value.order):
            targets = self._get_candidate_targets(
                tracked.repository.repo_path,
                directory,
                recipe,
                base_version,
                item,
            )
            if not targets:
                continue
            target_version = max(targets, key=Version)
            if self._is_version_bump(item, target_version, base_version, fixed):
                candidate = self._get_validated_version_bump(
                    tracked, directory, item, target_version
                )
                if candidate is not None:
                    version_bumps.append(candidate)
                continue
            candidates.append(
                FixCandidate(
                    commit=item.commit.oid,
                    target_version=target_version,
                    paths=item.commit.paths,
                    kind=FixCandidateKind.PATCH_ADDED,
                    signals=tuple(sorted(item.signals)),
                    confidence=self._get_candidate_confidence(item.signals),
                )
            )
        if version_bumps:
            earliest_version_bump = next(iter(version_bumps))
            candidates.append(earliest_version_bump)
        return sorted(
            candidates,
            key=lambda candidate: next(
                item.order
                for item in evidence.values()
                if item.commit.oid == candidate.commit
            ),
        )

    @staticmethod
    def _is_version_bump(
        item: _CandidateEvidence,
        target_version: str,
        base_version: str,
        fixed: Version,
    ) -> bool:
        target = Version(target_version)
        return (item.version_bump or target > Version(base_version)) and target >= fixed

    def get_impact(
        self,
        workspace: Workspace,
        layer: str,
        deployed_recipes: Sequence[str],
        *,
        upstream_branch: str | None = None,
    ) -> LayerImpact:
        """Calculate deterministic impact facts for a layer-tip update.

        Args:
            workspace: Prepared workspace containing the layer checkout.
            layer: Exact BitBake layer name.
            deployed_recipes: Recipe names deployed by the product.
            upstream_branch: Optional workflow-configured upstream branch.

        Returns:
            Stable facts describing the update's recipe and global impact.
        """
        tracked = self.get_tracked_tip(workspace, layer, upstream_branch)
        repository = tracked.repository
        commit_count = len(
            self.git.search_history(
                repository.repo_path,
                tracked.base,
                tracked.tip,
            )
        )
        changed_paths = tuple(
            sorted(
                self.git.list_changed_files(
                    repository.repo_path,
                    tracked.base,
                    tracked.tip,
                ),
                key=Path.as_posix,
            )
        )
        recipes = tuple(
            sorted(
                set(deployed_recipes),
                key=str.casefold,
            )
        )
        changed_recipes = tuple(
            recipe
            for recipe in recipes
            if any(self._path_touches_recipe(path, recipe) for path in changed_paths)
        )
        global_paths = tuple(
            path for path in changed_paths if self._is_global_impact_path(path)
        )
        compatibility_changes = self._get_compatibility_changes(
            repository.repo_path,
            tracked.base,
            tracked.tip,
            changed_paths,
        )
        if global_paths:
            impact_rank = GLOBAL_LAYER_IMPACT_RANK
        elif recipes:
            changed_recipe_share = len(changed_recipes) / len(recipes)
            impact_rank = ceil(MAX_LAYER_IMPACT_RANK * changed_recipe_share)
        else:
            impact_rank = MIN_LAYER_IMPACT_RANK
        return LayerImpact(
            commit_count=commit_count,
            changed_paths=changed_paths,
            deployed_recipe_count=len(recipes),
            changed_deployed_recipes=changed_recipes,
            global_impact_paths=global_paths,
            compatibility_changes=compatibility_changes,
            impact_rank=impact_rank,
        )

    def _get_resolved_repository(
        self, workspace: Workspace, layer: str
    ) -> LayerRepository:
        repository = self.resolver.resolve(workspace, layer)
        if not repository.repo_path.resolve().is_relative_to(workspace.root.resolve()):
            raise RuntimeError("Layer repository must be isolated inside the workspace")
        return repository

    def _validate_origin(self, repository: LayerRepository, root: Path) -> None:
        url = repository.setup.get_remote_url(root, repository.repo_path)
        if not self.git.origin_matches(repository.repo_path, url, fetch_only=True):
            raise RuntimeError("Layer origin does not match the product setup")

    def _infer_unique_branch(self, repo: Path, base: str, layer: str) -> str:
        candidates = []
        for branch in self.git.list_remote_branches(repo, ""):
            if not self.git.fetch_ref(repo, branch):
                raise RuntimeError(f"Unable to fetch upstream branch {branch}")
            tip = self.git.head_commit_at_ref(repo, f"origin/{branch}")
            if self.git.is_merged(repo, base, tip):
                candidates.append(branch)
        expected_candidate_count = 1
        if len(candidates) != expected_candidate_count:
            reason = "ambiguous" if candidates else "missing"
            raise RuntimeError(f"Layer {layer} has {reason} upstream branch selection")
        unique_candidate = next(iter(candidates))
        return unique_candidate

    def _get_recipe_location(
        self,
        workspace: Workspace,
        repository: LayerRepository,
        recipe: str,
    ) -> tuple[Path, str]:
        source, version = self.bitbake.get_recipe_source_and_version(
            workspace, repository.layer_path, recipe
        )
        try:
            source = source.resolve()
            relative = source.relative_to(repository.repo_path.resolve())
        except ValueError as exc:
            raise RuntimeError(
                f"Recipe {recipe} source is outside its upstream repository"
            ) from exc
        return relative.parent, version

    def _get_recipe_version_in_repository(
        self,
        repo: Path,
        directory: Path,
        recipe: str,
        reference: str,
    ) -> str | None:
        files = self.git.list_files_at_ref(repo, reference, directory)
        recipe_files = self._get_matching_recipe_files(recipe, files)
        if not recipe_files:
            all_files = self.git.list_files_at_ref(repo, reference, Path("."))
            recipe_files = self._get_matching_recipe_files(recipe, all_files)
            expected_parent_count = 1
            if len({path.parent for path in recipe_files}) != expected_parent_count:
                return None
        versions = self._get_versions_from_recipe_paths(recipe, recipe_files)
        if not versions:
            contents = []
            for path in recipe_files:
                if path.suffix == ".bb":
                    contents.append(self.git.read_file_at_ref(repo, reference, path))
            versions = {
                version
                for content in contents
                for version in self._get_literal_pv_versions(content)
            }
        if not versions:
            return None
        return max(versions, key=Version)

    @staticmethod
    def _get_matching_recipe_files(recipe: str, paths: Sequence[Path]) -> list[Path]:
        expression = re.compile(rf"^{re.escape(recipe)}(?:_[^/]+)?\.(?:bb|inc)$")
        return [path for path in paths if expression.fullmatch(path.name)]

    @staticmethod
    def _get_versions_from_recipe_paths(recipe: str, paths: Sequence[Path]) -> set[str]:
        expression = re.compile(rf"^{re.escape(recipe)}_([^/]+)\.(?:bb|inc)$")
        versions = set()
        for path in paths:
            match = expression.fullmatch(path.name)
            if match is None:
                continue
            version = match.group(1)
            try:
                Version(version)
            except InvalidVersion:
                continue
            versions.add(version)
        return versions

    @staticmethod
    def _get_literal_pv_versions(content: str) -> set[str]:
        versions = set()
        for line in content.splitlines():
            match = re.match(r'^\s*PV\s*[:+?]?=\s*["\']?([^"\'\s]+)', line)
            if match is None:
                continue
            version = match.group(1)
            try:
                Version(version)
            except InvalidVersion:
                continue
            versions.add(version)
        return versions

    @staticmethod
    def _commit_mentions(commit: CommitInfo, identifier: str) -> bool:
        return identifier.casefold() in (f"{commit.subject}\n{commit.body}".casefold())

    @staticmethod
    def _get_finding_identifiers(
        vulnerability_id: str,
        *,
        aliases: Sequence[str],
        summary: str,
    ) -> tuple[str, ...]:
        identifiers = [vulnerability_id, *aliases]
        identifiers.extend(
            match.group(0).upper()
            for match in re.finditer(
                r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b",
                summary,
                flags=re.IGNORECASE,
            )
        )
        return tuple(
            dict.fromkeys(value.strip() for value in identifiers if value.strip())
        )

    @staticmethod
    def _parse_version(value: str, source: str) -> Version:
        try:
            return Version(value)
        except InvalidVersion as exc:
            raise RuntimeError(f"Invalid {source} recipe version {value!r}") from exc

    def _get_candidate_targets(
        self,
        repo: Path,
        directory: Path,
        recipe: str,
        base_version: str,
        item: _CandidateEvidence,
    ) -> set[str]:
        targets = set(item.target_versions)
        if not targets:
            version = self._get_recipe_version_in_repository(
                repo, directory, recipe, item.commit.oid
            )
            targets.add(version or base_version)
        parsed = set()
        for target in targets:
            try:
                Version(target)
            except InvalidVersion:
                continue
            parsed.add(target)
        return parsed

    def _get_validated_version_bump(
        self,
        tracked: TrackedTip,
        directory: Path,
        item: _CandidateEvidence,
        target_version: str,
    ) -> FixCandidate | None:
        paths = tuple(
            self.git.list_changed_files(tracked.repository.repo_path, item.commit.oid)
        )
        if not paths or not all(path.is_relative_to(directory) for path in paths):
            return None
        if not self.git.is_merged(
            tracked.repository.repo_path, tracked.base, item.commit.oid
        ):
            return None
        supported_by_finding_signal = any(
            signal.startswith(("message:", "diff:", "patch-name:"))
            for signal in item.signals
        )
        confidence = (
            FixCandidateConfidence.HIGH
            if supported_by_finding_signal
            else FixCandidateConfidence.MEDIUM
        )
        return FixCandidate(
            commit=item.commit.oid,
            target_version=target_version,
            paths=paths,
            kind=FixCandidateKind.VERSION_BUMP,
            signals=tuple(sorted(item.signals)),
            confidence=confidence,
        )

    @staticmethod
    def _get_candidate_confidence(
        signals: set[str],
    ) -> FixCandidateConfidence:
        supported_by_finding_signal = any(
            signal.startswith(("message:", "diff:", "patch-name:"))
            for signal in signals
        )
        return (
            FixCandidateConfidence.HIGH
            if supported_by_finding_signal
            else FixCandidateConfidence.LOW
        )

    @staticmethod
    def _path_touches_recipe(path: Path, recipe: str) -> bool:
        if recipe in path.parts:
            return True
        stem = path.name
        for suffix in (".bbappend", ".bbclass", ".bb", ".inc"):
            if stem.endswith(suffix):
                stem = stem.removesuffix(suffix)
                break
        return stem == recipe or stem.startswith(f"{recipe}_")

    @staticmethod
    def _is_global_impact_path(path: Path) -> bool:
        if any(part in {"classes", "conf", "lib", "wic"} for part in path.parts):
            return True
        if path.suffix == ".bbclass":
            return True
        in_recipe_dir = any(
            part == "recipes" or part.startswith("recipes-") for part in path.parts
        )
        return path.suffix == ".inc" and not in_recipe_dir

    def _get_compatibility_changes(
        self,
        repo: Path,
        base: str,
        tip: str,
        changed_paths: Sequence[Path],
    ) -> tuple[str, ...]:
        layer_configs = sorted(
            (
                path
                for path in changed_paths
                if path.parts[-2:] == ("conf", "layer.conf")
            ),
            key=Path.as_posix,
        )
        changes = []
        for path in layer_configs:
            base_values = self._get_compatibility_assignments(
                self.git.read_file_at_ref(repo, base, path)
            )
            tip_values = self._get_compatibility_assignments(
                self.git.read_file_at_ref(repo, tip, path)
            )
            for name in sorted(base_values.keys() | tip_values.keys()):
                old = base_values.get(name)
                new = tip_values.get(name)
                if old != new:
                    changes.append(
                        f"{path.as_posix()}:{name}: "
                        f"{old if old is not None else '<unset>'} -> "
                        f"{new if new is not None else '<unset>'}"
                    )
        return tuple(changes)

    @staticmethod
    def _get_compatibility_assignments(content: str) -> dict[str, str]:
        assignments = {}
        expression = re.compile(
            r"^\s*(LAYERSERIES_COMPAT_[A-Za-z0-9_+.-]+|"
            r"LAYERDEPENDS_[A-Za-z0-9_+.-]+)\s*(?:\??\+?=)\s*(.*?)\s*$",
            re.MULTILINE,
        )
        for match in expression.finditer(content):
            assignments[match.group(1)] = match.group(2).strip()
        return assignments
