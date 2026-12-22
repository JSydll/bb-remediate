# Layer assessment: upstream fix discovery

## 1. State of implementation

- `AssessmentEngine.assess_layers` (`assessment/assessment_engine.py`) is **not implemented**: it is
  docstring-only and returns `None`. `Remediator.assess` treats that as failure, so a run with any
  fixed-version finding currently aborts with "one or more layer assessments failed". There are no
  production calls that populate upstream-fix evidence before this point.
- `LayerTaskFactory` only *loads* an existing `LayerRemediationRecord`; it does not discover or build one.
  A stale or unrelated existing record is discarded by requiring an intersection with required findings,
  but it is never replaced during assessment. Package records may contain reviewed cherry-pick fields,
  but the current VulnScout/default-strategy path does not populate
  `cherry_pick_commit`, `cherry_pick_paths`, or `cherry_pick_target_version`.
- Initial strategy selection in `adapters/vulnscout/assessment_report.py` uses
  `get_default_strategy` and configuration priority only. It does not inspect upstream history or verify
  that a candidate fix exists.
- The patch side is complete and strict about what assessment must deliver:
  - `RecipeCherryPickStrategy._validate_candidate`: full-OID `cherry_pick_commit`, `cherry_pick_target_version`,
    `cherry_pick_paths` (unique files inside the recipe dir, equal to the commit's changed files), layer writable.
    It currently also demands that the commit be an *advertised branch/tag tip*
    (`find_advertised_ref`). The ancestry-based relaxation in §4 is proposed, not implemented.
  - `LayerRevisionUpdateStrategy._evaluate`: `LayerRemediationRecord` with non-empty `rationale` and
    `side_effects`, `current_revision` == checked-out base, `recommended_revision` full OID advertised as a
    branch/tag tip, `affected_vulnerabilities` overlapping findings whose strategy is `layer_revision_update`.
  - `Remediator.patch` builds layer tasks for every revision-eligible finding; `RevisionPatcher` plans across
    strategies. A layer record therefore never *forces* a layer update — it is input plus audit trail.
- Reusable now: `LayerSetupManager.resolve`, `Bitbake.get_recipe_source_and_version`,
  `AgentCLI.invoke(read_only=True)`
  (`adapters/agents/__init__.py`), `GitClient.{list_remote_branches, fetch_ref, list_files_at_ref,
  read_file_at_ref, list_changed_files(base, ref), is_merged, get_merge_base, head_commit_at_ref}`,
  `get_default_strategy/get_next_strategy`, `RemediationRecordChange`, `persist_layer_record`, and the
  layer PR template.

Not implemented yet: `GitClient.search_history`, `LayerHistory`, `LayerAssessor`,
`AgentLayerAdvisor`, and the `downstream_branch`/`upstream_branch` fields described below.

## 2. Decisions (from review)

1. Proposed candidate commit validity = **pinned revision is an ancestor of the commit** and the commit is on the
   configured/derived upstream branch (i.e. it lies in `pinned..tip`). No advertised-tip requirement.
   *(Interpretation: "reachable from the pinned revision" is read as "reachable going forward from it". If the
   intent was the reverse, such a commit would already be part of the pinned layer and need no fix.)*
2. `GitClient` should be extended only if existing methods cannot be chained/extended. Result: **one** proposed method
   (history search, §3.2); everything else is chained from existing calls.
3. A `LayerRemediationRecord` will be written for **every** layer task with revision-eligible findings — even if
   the chosen strategies are cherry-pick/package upgrade/none. It is the audit trail.
   This is proposed: today, only an existing record is loaded and no record is built or persisted by
   `assess_layers`.
4. Optional config shortcut for the upstream branch (§5). This is separate from
   `patching.upstream_layers.<layer>.downstream_branch`, which names a writable downstream review branch.
   The proposed `downstream_branch` name replaces the code's current `target_branch` spelling.
5. `agent_cli` may assist benefit/impact judgement (§6), advisory only. It is not currently wired to
   layer assessment.

## 3. How fix candidates are determined

The mechanisms in this section are a proposed implementation. They are not present in the current
codebase.

### 3.1 Search space

`base` = pinned revision (`validate_base`), `tip` = fetched tip of the upstream branch, `recipe_dir` = parent
of the recipe file from `Bitbake.get_recipe_source_and_version` (relative to repo root). Everything below runs
on `base..tip`, never on the working tree, so it is read-only and cheap (`git log` over a few thousand
commits with a pathspec takes seconds, especially with the commit-graph).

Commit messages are **hints, not requirements**: OE layers do often mention CVEs in subjects/bodies
("curl: fix CVE-2024-1234", "openssl: upgrade 3.2.1 -> 3.2.2 ... fixes CVE-…"), but plain version bumps often
don't. So the search combines independent signals and scores them.

### 3.2 Signals (per finding, per recipe)

| # | Signal | Git mechanism | Finds | Confidence |
|---|---|---|---|---|
| A | CVE/alias in message | `git log base..tip --grep=<ID> -i -E` (IDs: CVE, GHSA, aliases from SBOM summary) restricted to `-- recipe_dir` first, then layer-wide | fix commits and upgrade commits that cite the ID | high if inside recipe_dir |
| B | CVE in diff content | `git log base..tip -S<ID> -- recipe_dir` (pickaxe: added/removed string) and `-G` for `CVE[-_ ]YYYY[-_ ]NNNN` variants | `CVE-….patch` added, `CVE_STATUS[CVE-…]` lines, `CVE:` header tags | high |
| C | Patch filename | pathspec `:(glob)recipe_dir/**/*<ID>*` in the same log | patch-file backports without message hint | high |
| D | Version bump | `git log base..tip --name-status -M --diff-filter=AR -- recipe_dir`; parse `pn_X.bb → pn_Y.bb` (also `.inc`, `SRCREV` for `_git`) | upgrade commits; first with `Y ≥ first_fixed_version` | medium–high (no message needed) |
| E | Version at tip | `list_files_at_ref(tip, recipe_dir)` → file names → `Version` compare | whether the whole branch tip fixes the finding | high (for layer update) |

Moved/renamed recipes: if `recipe_dir` is missing at `tip`, resolve via `list_files_at_ref(tip, Path("."))`
filtered by `(^|/)<pn>(_[^/]+)?\.bb$` (single match required, else skip with reason).

Only *one* `GitClient` addition is needed because `git log` filtering has no equivalent today:

```python
@dataclass(frozen=True)
class CommitInfo:
    oid: str
    subject: str
    body: str
    paths: tuple[Path, ...]


def search_history(
    self,
    repo: Path,
    base: str,
    ref: str,
    *,
    paths: Sequence[Path] = (),
    grep: Sequence[str] = (),
    pickaxe: Sequence[str] = (),
    name_status: bool = False,
) -> list[CommitInfo]:
    """git log --reverse --no-merges <base>..<ref> [--grep ...] [-S ...] -- <paths>"""
```

`--reverse` yields oldest first, so "earliest fixing commit" is the first hit. Diff stat/impact needs no
new method: `list_changed_files(repo, base, tip)` (three-dot diff) already lists all changed paths;
commit counts come from `search_history` without filters. The previously proposed `diff_stat`,
`list_commits` and "branches containing" helpers are dropped; the branch fallback uses
`list_remote_branches` + `is_merged(base, tip)` per candidate branch.

### 3.3 Combining signals into a `FixCandidate`

```python
@dataclass(frozen=True)
class FixCandidate:
    commit: str
    target_version: str
    paths: tuple[Path, ...]
    kind: Literal["version_bump", "patch_added"]
    signals: tuple[str, ...]  # e.g. ("message:CVE-2024-1234", "version:8.6.0>=8.5.1")
    confidence: Literal["high", "medium", "low"]
```

1. Collect hits per signal; group by commit.
2. Accept a candidate as **cherry-pickable** only if it is a `version_bump` (matches the existing
   `recipe_version_update_cherrypick` semantics): `target_version ≥ first_fixed_version` (`packaging.Version`,
   same rule as `Bitbake._verify_version`), single-parent commit, all changed paths inside `recipe_dir`
   (`list_changed_files(commit)`), and `is_merged(base, commit)` (pinned is ancestor).
3. A `patch_added` hit (version unchanged, CVE patch added) is *not* cherry-pickable by this strategy
   (version minimum would fail); it is recorded as evidence in the layer record and may later feed
   `upstream_patch_backport`.
4. If there are several version bumps ≥ fixed version, choose the earliest (smallest change); if the
   earliest bump's commit message cites no ID and no other signal exists → `medium`, trigger advisor (§6).
5. No hit → "no upstream commit on `<branch>`" and the finding falls through to the next strategy.

### 3.4 Layer-wide fix (full revision)

Per recipe, evaluate signal E at `tip`. Findings with `Version(tip_version) ≥ first_fixed_version` (or a
`CVE_STATUS`/patch hit at tip) are *covered by the tip*. Coverage may be partial; only covered findings go
into `affected_vulnerabilities`. Uncovered findings keep other strategies — no silent stacking (as required
by `patching/IMPLEMENTATION.md`).

### 3.5 Impact of a layer update

Deterministic facts, all from `base..tip`:
- commit count (`search_history` unfiltered), changed paths (`list_changed_files(base, tip)`).
- changed recipe dirs ∩ **recipes in the product SBOM** (`load_sbom_findings`/`spdx.py` package names or
  `bitbake-layers`/`bitbake -s` in the prepared workspace) → "N of M deployed recipes change".
- global-impact paths: `classes/`, `conf/`, `lib/`, `wic/`, `*.bbclass`, `*.inc` outside recipe dirs.
- compatibility: diff of `conf/layer.conf` (`LAYERSERIES_COMPAT_*`, `LAYERDEPENDS_*`) via `read_file_at_ref`
  at `base` and `tip`.
- `impact_rank` heuristic: global-impact paths → high; otherwise by share of changed deployed recipes.
These become `side_effects`; `rationale` lists per-finding evidence lines (signals + confidence).

## 4. Validation relaxation (patch side)

**Proposed change.** Today `RecipeCherryPickStrategy._validate_candidate` still requires
`find_advertised_ref(commit)` and therefore rejects a valid commit that is not an advertised tip.

Change `_validate_candidate` to replace `find_advertised_ref(commit)` with
(a) fetch of the upstream branch ref (`fetch_ref`), (b) `git.is_merged(repo, base, commit)`; keep OID format,
path and changed-file checks. The `LayerRevisionUpdateStrategy` stays tip-based (`recommended_revision` is
the branch tip by construction).

## 5. Config: upstream branch shortcut

The following field is proposed. It does not yet exist in `workflow_config.yaml`,
`UpstreamLayerPatcherConfig`, or `parse_patcher_config`.

The existing `target_branch` setting has a different role: for a writable layer it names the downstream
branch that receives a review cherry-pick and may remain absent for layers that are not writable.
The clearer public names should be `downstream_branch` and `upstream_branch`: the first names the review
destination, while the second selects source history to search.

Per layer (layers track different branches), optional and absent by default:

```yaml
patching:
  upstream_layers:
    meta-openembedded:
      writable: true
      downstream_branch: master
      upstream_branch: scarthgap
```

- Schema: replace `upstream_layer.target_branch` with `downstream_branch: str(required=False)` and add
  `upstream_branch: str(required=False)` in `schema/workflow_config.yaml`. Parse both fields into
  `UpstreamLayerPatcherConfig`.
- Resolution order in `LayerHistory.tracked_tip`: (1) configured branch — used directly, no heuristics;
  (2) branch declared in the setup (`LayerSetup.get_tracked_branch`: kas `branch`, `.gitmodules` `branch`;
  bitbake-setup → `None`); (3) heuristic: remote branches `b` where `is_merged(base, tip_of_b)`; accept only if
  exactly one, otherwise skip the layer with a reason (manual resolution).
- Always verify the base is an ancestor of the branch tip, even for the configured branch.

## 6. AI assistance (`agent_cli`)

Feasible and bounded: `AgentCLI.invoke(prompt, workspace, read_only=True)` runs with the layer repo (tip
fetched, not checked out) so the agent can `git show <oid>`/`git diff base..tip -- <dir>` itself.

Use cases, in order of value:
1. **Triage of ambiguous candidates** (medium/low confidence, multiple bumps): "Does commit X address
   CVE-Y (summary Z) in recipe R?" Reply JSON `{"verdict": "fixes|partial|unrelated|unknown", "evidence": "…",
   "risks": "…"}`.
2. **Impact/benefit narrative** for the layer record: summarise `base..tip` for changed deployed recipes in
   light of the product threat model (`config.product_context`).
3. (Not initially) discovery when no deterministic hit exists.

Guardrails: advisory only — the agent may keep, downgrade or annotate deterministic candidates but cannot
introduce OIDs; every returned OID is re-validated (§3.3). Output parsed strictly; failure/timeout falls back
to deterministic text and does not fail the assessment. Prompts contain source and diffs → same trust
policy as other `AgentCLI` use; gated by an agent being configured and run only after the deterministic
pre-filter to bound cost. Implemented as concrete `AgentLayerAdvisor` (`adapters/agents/layer_advisor.py`,
prompt in `templates/layer_assessment.prompt`), injected optionally into `LayerAssessor` and mocked with
`Mock(spec=...)` in tests.

## 7. Components and flow

```
assess_packages -> create_layer_tasks -> assess_layers(tasks, get_workspace)      <- PROPOSED IMPLEMENTATION
   per layer task: tracked_tip -> per recipe: search signals A–E -> FixCandidate(s)
   -> (advisor) -> reconcile strategy per finding -> LayerRemediationRecord (always)
```

- `LayerSetup.get_tracked_branch` (base/kas/submodules/bitbake-setup).
- `GitClient.search_history` (only extension).
- `adapters/upstream/layer_history.py` — `LayerHistory(git, resolver, bitbake)`: `tracked_tip`,
  `recipe_dir`, `recipe_version_at`, `find_fix_candidates`, `impact`.
- `assessment/layer_assessor.py` — `LayerAssessor(history, config, advisor=None)` with small private methods
  (`_find_fixes`, `_apply_strategies`, `_build_record`).
- Strategy reconciliation per finding (respects `get_strategy_priority`, `is_enabled`, `is_writable`):

  | evidence | writable fork | strategy / fields |
  |---|---|---|
  | cherry-pickable version bump | yes | `recipe_version_update_cherrypick` + `cherry_pick_*` |
  | tip version ≥ fixed | – | `layer_revision_update` |
  | patch-added only / nothing | – | `get_next_strategy`, rationale names evidence |

- Record: `current_revision`=base, `recommended_revision`=tip OID, `affected_vulnerabilities`=findings the tip
  covers, `rationale`/`side_effects` as in §3.5. Written even when no finding uses `layer_revision_update`
  (rationale then states why not recommended). If the tip is not ahead of base, the record documents
  "no upstream change" and `affected_vulnerabilities` is empty.
  `LayerTaskFactory` currently discards a record that does not intersect required findings
  (`create_layer_tasks`); keep this for *patching* but ensure the *assessment* path persists it regardless.
- `AssessmentEngine.assess_layers(tasks, get_workspace)`: `ThreadPoolExecutor` like `assess_packages`; one
  layer per task; unreconcilable layer → log, skip, continue (manual resolution); returns `False` only for hard
  errors. `Remediator.assess` passes `workspace_manager.get_workspace` and enables layer synchronization first.
- Constraints: recipe names unique across layers, one layer/recipe per vulnerability, Git-only (no hosting
  features), assessment PRs independent.

Current `Remediator.assess` already calls `create_layer_tasks` and `assess_layers`, and publishes an existing
layer record only after both package and layer assessment methods succeed. It does not currently synchronize
all layers before `assess_layers`, pass a workspace getter into the engine, or implement the proposed
discovery/construction path. `AssessmentEngine.assess_layers` should remain a hard-failure boundary only
after the implementation supplies an explicit success/failure contract for each task.

## 8. Commit sequence (each with focused unit tests)

1. **assessment**: replace the docstring-only `assess_layers` implementation with the real contract
   (or, as the intermediate safety fix, a no-op returning `True`) — currently neither case is complete.
2. **git_client**: add `search_history` (real-repo tests in `tmp_path`: grep, pickaxe, pathspec, ordering).
3. **layer_setup**: add `get_tracked_branch` or equivalent (kas, submodules; bitbake-setup `None`).
4. **config**: add `upstream_branch` per upstream layer (schema, parser, tests), distinct from
   `downstream_branch`; rename the existing `target_branch` field and all in-memory uses to
   `downstream_branch`.
5. **adapters/upstream**: add `LayerHistory.tracked_tip` (config → setup → heuristic; ancestry check).
6. **adapters/upstream**: add recipe dir/version helpers + `find_fix_candidates`
   (signals A–E, `FixCandidate`).
7. **adapters/upstream**: add deterministic `impact` facts (`LayerImpact`).
8. **patching**: relax cherry-pick validation to ancestry (§4) + tests.
9. **assessment**: add `LayerAssessor` strategy reconciliation and populate `cherry_pick_*`.
10. **assessment**: always build/persist `LayerRemediationRecord` (audit trail, partial coverage).
11. **agents**: add `AgentLayerAdvisor` + prompt template and wire it optionally into `LayerAssessor`.
12. **engine/remediator**: complete `assess_layers(tasks, get_workspace)`, concurrency, layer sync, and
   tests. The call is currently wired in the orchestration flow, but the implementation is missing.
13. **integration**: extend fakes + CLI workflow tests (cherry-pick path, layer path, no-fix path).
14. **docs**: update design/roadmap/usage for the config option and assessment behavior.

## 9. Open points

- Interpretation of decision 1 (ancestry direction): forward from the pinned revision to the candidate.
- Prefer `downstream_branch` for the writable review destination and `upstream_branch` for source-history
  selection. Rename the current `target_branch` implementation; do not introduce both names ambiguously.
- Version extraction for `_git.bb`/`AUTOINC` recipes: initial scope uses filenames + literal `PV`; otherwise
  "unknown → not covered".
- Shallow clones of layer repos: `search_history` requires history; fetch with sufficient depth or
  `--unshallow` for the branch before searching.
- Source of "deployed recipes" for impact (SBOM names vs. `bitbake -s`); SBOM is the default.
