# Layer assessment: upstream fix discovery

## State of implementation (findings)

- `AssessmentEngine.assess_layers` (`assessment/assessment_engine.py:273`) is **docstring-only**: it
  returns `None`. `Remediator.assess` (`remediator.py:255`) does `not assess_layers(...)`, so any run
  with a fixed-version finding currently logs "layer assessments failed" and aborts. Tests mock it.
- Nothing ever populates `LayerRemediationTask.remediation_record` (only loaded from merged records in
  `LayerTaskFactory._load_layer_record`) nor `RemediationRecord.cherry_pick_commit/_paths/_target_version`.
- The patch side is complete and *strict* about what assessment must deliver:
  - `RecipeCherryPickStrategy._evaluate/_validate_candidate` needs per finding: full-OID
    `cherry_pick_commit`, `cherry_pick_target_version`, `cherry_pick_paths` (unique files inside the recipe
    dir, exactly equal to `git diff-tree` of the commit), commit advertised by the layer remote
    (`find_advertised_ref`), layer writable.
  - `LayerRevisionUpdateStrategy._evaluate` needs a `LayerRemediationRecord` with non-empty
    `rationale`/`side_effects`, `current_revision` == checked-out base, `recommended_revision` a full OID
    advertised as branch/tag tip, and `affected_vulnerabilities` overlapping findings whose strategy is
    `layer_revision_update`.
- Reusable pieces: `LayerSetupManager.resolve` (repo/setup/layer path), `find_advertised_ref`,
  `GitClient.{list_remote_branches(include_tags_and_oids), fetch_ref, list_files_at_ref, read_file_at_ref,
  list_changed_files, head_commit_at_ref}`, `get_default_strategy/get_next_strategy` (`patcher_config.py`),
  `PackageRemediationTask.get_revision_records`, `RemediationRecordChange`, `persist_layer_record`,
  layer PR template. Default strategy is chosen in `assessment_report.py:126` purely by config priority —
  without checking that an upstream fix actually exists.
- Gaps: no way to know the pinned *branch* (`LayerSetup` exposes only revision + URL; kas `branch` is
  read at `kas.py:225`, bitbake-setup rejects branches), no history search, no recipe-version-at-commit
  reader, no diff/impact summary, `assess_layers` has no workspace.

## Concept

Deterministic search in Git adapters; engine only coordinates; AI (optional) only writes prose.

```
assess_packages  ->  create_layer_tasks  ->  assess_layers(tasks, workspace_of)   <- NEW
                                              for each layer task:
                                                resolve repo + tracked branch
                                                fetch tip of tracked branch
                                                per affected recipe: scan history -> FixCandidate
                                                reconcile strategy per finding
                                                build LayerRemediationRecord (if any layer_revision_update)
```

### New/changed components

1. `LayerSetup.get_tracked_branch(product_root, repo) -> str | None` (`adapters/layer_setup/__init__.py`;
   kas: `branch`; submodules: `.gitmodules` `branch`; bitbake-setup: `None`). Fallback in the history
   adapter: remote branches whose tip contains the base commit (`git branch -r --contains`), only
   accepted if exactly one (else skip with reason — "stop/skip, wait for manual resolution").
2. `GitClient` additions (all via `_run`): `list_commits(repo, base, ref, paths)` (`git log --reverse
   --format=%H base..ref -- paths`), `diff_stat(repo, base, ref)`, `list_remote_refs_containing`.
3. `adapters/upstream/layer_history.py` — `LayerHistory(git, resolver)`:
   - `tracked_tip(workspace, layer) -> TrackedTip(branch, commit, ref)` via `list_remote_branches` +
     `find_advertised_ref` + `fetch_ref(update_tracking=False)`.
   - `recipe_version_at(repo, commit, recipe_dir, recipe) -> str | None` from `list_files_at_ref`
     (`<pn>_<pv>.bb`, or `<pn>_git.bb` + `PV` via `read_file_at_ref`).
   - `find_fix_commit(repo, base, tip, recipe_dir, recipe, minimum) -> FixCandidate | None`: walk
     `list_commits(..., paths=[recipe_dir])`, first commit whose recipe version `>= first_fixed_version`
     (`packaging.Version`, same as `Bitbake._verify_version`); fill `paths = list_changed_files(commit)`;
     reject if any path leaves the recipe dir or the commit is not a single-recipe change.
   ```python
   @dataclass(frozen=True)
   class FixCandidate:
       commit: str; target_version: str; paths: tuple[str, ...]
   @dataclass(frozen=True)
   class LayerImpact:
       commits: int; changed_recipes: tuple[str, ...]; diff_stat: str
   ```
4. `assessment/layer_assessor.py` — `LayerAssessor(history, config)` with small private methods
   (`_find_fixes`, `_select_strategies`, `_build_record`):
   ```python
   def assess(self, task: LayerRemediationTask, workspace: Workspace) -> bool:
       tip = self.history.tracked_tip(workspace, task.name)
       for pkg in task.package_tasks:
           for vuln, rec in pkg.get_revision_records().items():
               fix = self.history.find_fix_commit(..., minimum=rec.first_fixed_version)
               self._apply_strategy(rec, fix, tip_version)
   ```
   Strategy reconciliation per finding (respects `get_strategy_priority`, `is_enabled`, `is_writable`):
   | upstream evidence | writable fork | result |
   |---|---|---|
   | isolated recipe commit found | yes | `recipe_version_update_cherrypick` + `cherry_pick_*` set |
   | tip version >= fixed version | – | `layer_revision_update` |
   | none | – | `get_next_strategy` (`package_upgrade`), rationale "no upstream commit on `<branch>`" |
   Partial coverage is explicit: `affected_vulnerabilities` lists only findings the tip fixes; the rest
   keep their own strategy (no silent stacking). Record: `current_revision`=base,
   `recommended_revision`=tip OID, `rationale`= per-finding evidence lines, `side_effects`= `LayerImpact`
   (commit count, changed recipes ∩ SBOM recipes, diffstat). Layer record only if ≥1 finding uses it.
5. `AssessmentEngine`: inject `LayerAssessor`; implement `assess_layers(tasks, get_workspace)` running
   tasks via the existing `ThreadPoolExecutor` pattern (one layer per task); per-layer failure → skip
   that layer, log, return `False` only for hard errors (git/remote). Update `Remediator.assess` to pass
   `self.workspace_manager.get_workspace`, and call `enable_layer_synchronization()` before assessment.
6. Schema/docs: no schema change required (fields exist). Update `docs/design.md` (assessment section),
   `assessment` docstrings, `docs/roadmap.md`.

### Constraints honoured (repo memories)
Recipe names unique across layers; one layer/recipe per vulnerability; no hosting-specific APIs (Git
only); failures that cannot be reconciled are skipped for manual resolution; assessment PRs independent.

### Open points / risks
- `_validate_candidate` demands the commit be an advertised *tip* of the layer remote — an arbitrary
  historic upstream commit is usually not. Either relax patch-side validation to
  "reachable from advertised branch tip" (preferred, one commit) or restrict assessment to tip commits.
  Needs a decision before commit 6.
- bitbake-setup branch-constrained sources are unsupported; those layers fall back to the
  `--contains` heuristic or are skipped.
- Recipe versions from filenames fail for `_git.bb`/`AUTOINC`; initial scope: filename versions + literal
  `PV`, otherwise "unknown → not covered".

## Commit sequence (small, reviewable; each with unit tests)

1. **assessment: Make `assess_layers` a safe no-op returning `True`** (fixes the stub/abort bug;
   regression test in `test_assessment_engine.py` + remediator signature test).
2. **git_client: Add `list_commits`, `diff_stat`, containing-branch lookup** (+ real-repo tests in
   `tmp_path`).
3. **layer_setup: Add `get_tracked_branch`** to base/kas/submodules/bitbake-setup (+ tests per setup).
4. **adapters/upstream: Add `LayerHistory.tracked_tip`** (fetch + advertised ref validation).
5. **adapters/upstream: Add recipe version reading and `find_fix_commit`** + `FixCandidate`/`LayerImpact`.
6. **patching: (if agreed) relax cherry-pick validation to branch reachability** + tests.
7. **assessment: Add `LayerAssessor` strategy reconciliation** populating `cherry_pick_*` fields on
   records (pure logic tests with mocked `LayerHistory`).
8. **assessment: Build `LayerRemediationRecord` (rationale, side effects, partial coverage).**
9. **assessment_engine/remediator: Wire `LayerAssessor` into `assess_layers`**, concurrency, workspace
   passing, layer sync; update remediator tests.
10. **integration: Extend `tests/integration` fakes + CLI workflow test** for cherry-pick and layer paths.
11. **docs: design/roadmap/IMPLEMENTATION updates.**
