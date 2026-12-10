# Code review: implementation gaps and proposed fixes

## Scope and summary

This review evaluates the implementation against the concepts in
`/home/runner/work/bb-remediate/bb-remediate/IMPLEMENTATION.md` and the subsystem
implementation notes, with more weight given to actual code. The main risks are workspace ownership, workspace-relative path handling, staging fidelity, approval and resume semantics, and unfinished revision workflows. The recommendations below describe proposed changes only; the implementation has not been modified as part of this review.

Static inspection only; tests were not run.

## Requirements clarified after review

- Keep workflow and pull-request sequencing portable across Git hosting
  providers; do not rely on provider-specific merge queues.
- Each vulnerability affects one layer and recipe, and recipe names are
  unique across layers. Use collision-safe identities for branch and record
  paths.
- VulnScout is the initial source for fixed-version evidence. Missing or
  invalid evidence means no known fix. If a patcher changes the evidence,
  update the existing record and require renewed human review.
- Treat remote assessment branches as authoritative and ignore local-only
  assessment branches. Assessment proposals are independent and may all have
  open PRs simultaneously.
- Push patch branches promptly, but open patch PRs one at a time in priority
  order. Keep pending branches resumable. After a predecessor merges, rebase
  the next patch branch onto updated main and retest it before opening its PR.
  If a patch PR closes without merging, skip it and continue. Higher-priority
  patch work discovered while a PR is open waits for it to resolve, then leads
  the remaining sequence.
- If existing branches or records cannot be reconciled unambiguously, skip
  affected work for manual resolution rather than silently migrating it.

## Critical findings

### 1. A completed task loses its workspace before publication

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/patching/patch_scheduler.py:119-132`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/workspace_manager.py:434-443`.

`_process_next_completion()` schedules another task in the same workspace
before the completed task is integrated. Preparing that task checks out its
branch. `publish_branch()` later requires the completed task's branch to be
checked out, so multiple tasks assigned to one workspace can fail or interfere.

**Proposed fix:** Keep workspace ownership through publication and integration,
or use an isolated worktree for each in-flight task. For the serialized
workspace approach, defer starting the next task until integration succeeds:

```python
# On patch completion, retain the task and its workspace for integration.
state.ready_to_integrate[state.task_positions[id(task)]] = (task, workspace)
return True

# After successful integration, the workspace can be reassigned.
if not self._integrate_task(task, workspace):
    return False
state.next_to_integrate += 1
return self._start_next_task_in_workspace(executor, workspace, state)
```

Add a test using multiple tasks and an actual temporary Git repository so
branch-checkout and publication behavior are exercised together.

### 2. Configuration makes per-workspace paths shared absolute paths

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/workflow_config.py:155-167,184-185`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/assessment/remediation_records.py:100-122`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/workspace.py:64-67`.

The loader resolves `remediation_records_dir` and `bitbake_build_dir` against
the configuration file. `records_directory()` requires the records directory
to remain inside each workspace, while `Workspace.prepare()` treats an
absolute build directory as shared by all workspaces. In a multi-workspace
setup, this can reject record writes and cause concurrent builds to share a
directory.

**Proposed fix:** Resolve configuration-relative paths (for example the SBOM,
state, and templates) against the configuration file, but preserve
workspace-relative paths for build and record directories:

```python
config_relative_fields = (
    "sbom_path", "product_context", "state_dir", "templates_dir",
    "bitbake_init_script",
)
workspace_relative_fields = (
    "remediation_records_dir", "bitbake_build_dir",
)

for name in config_relative_fields:
    if config_values.get(name) is not None:
        config_values[name] = _config_path(config_values[name], config_dir)

for name in workspace_relative_fields:
    if config_values.get(name) is not None:
        config_values[name] = Path(config_values[name]).expanduser()
```

Validate that concurrent workspaces do not resolve to a shared build directory,
and document intended path semantics. Add a multi-workspace config test.

### 3. Staging may test only the feature branch tip commit

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/workspace_manager.py:452-475`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/adapters/git_client.py:195-208`.

`_collect_on_staging()` cherry-picks the branch reference, and `GitClient` runs
a single `git cherry-pick`. A resumed or multi-commit feature branch can
therefore yield a PR containing changes that were not included in the staging
image build.

**Proposed fix:** Integrate the complete feature-branch delta and record both
the feature head and tested staging head. Use a verified merge or an explicit
commit-range operation rather than cherry-picking only the tip:

```python
feature_head = git.head_commit_at_ref(target, reference)
if not git.merge_branch(target, reference, no_ff=True):
    return False

staging_head = git.head_commit(target)
record_tested_heads(task, feature_head, staging_head)
```

The implementation must define conflict handling and verify that the PR head
still matches the tested changes. On conflicts, abort without marking the
branch tested. Add a multi-commit branch test.

## High-priority findings

### 4. Layer assessment and revision execution are incomplete

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/assessment/assessment_engine.py:144`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/remediator.py:206`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/cli.py:48-67`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/patching/revision_strategy.py:186-214`.

`AssessmentEngine.assess_layers()` has no implementation and implicitly
returns `None`, which `Remediator.assess()` treats as failure. The CLI creates
revision strategies without operations; those strategies explicitly report
themselves unavailable. This leaves the advertised layer-revision path
inoperable.

**Proposed fix:** Until concrete adapters and approval checks exist, reject
unsupported strategy configuration early:

```python
unsupported = configured_revision_strategies - implemented_revision_strategies
if unsupported:
    raise ValueError(
        f"Revision strategies are not implemented: {', '.join(sorted(unsupported))}"
    )
```

When implemented, wire concrete operations, make layer assessment return an
explicit result, and require acceptance checks.

### 5. Fixed-version evidence does not reach strategy selection

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/tasks/assessment_task_factory.py:95-100`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/adapters/vulnscout/agent.py:128-130`.

Assessment records begin with an empty `first_fixed_version`. VulnScout
selects a strategy based on that field but does not populate it, so normal
assessment cannot choose revision strategies based on known fix versions.

**Proposed fix:** Read fixed-version evidence from the VulnScout assessment,
validate it, and populate the existing remediation record before strategy
selection. Missing or invalid evidence means no known fix. If a patcher later
changes the evidence, update that record and route it for renewed human review:

```python
fixed_version = fixed_version_provider.lookup(
    recipe=record.recipe,
    vulnerability_id=record.vulnerability_id,
)
record.first_fixed_version = fixed_version or ""
record.strategy = get_default_strategy(
    has_fixed_version=bool(record.first_fixed_version),
    layer=record.layer,
    config=config.patcher_config,
    known_strategies=patch_strategy_names(),
)
```

Test known and missing/invalid fixed versions. Never silently apply changed
patcher recommendations without renewed review.

### 6. The revision patcher does not enforce layer-level approval

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/tasks/layer_task_factory.py:101-117`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/patching/revision_patcher.py:67-90`.

Layer tasks may have no remediation record. `RevisionPatcher.patch()` plans
from package requirements without requiring an approved layer record or
constraining execution to the reviewed revision. The missing operations
currently limit this path, but adding them without an approval check creates a
review bypass.

**Proposed fix:** Require an approved record and validate exact revision and
finding scope:

```python
record = task.remediation_record
if record is None:
    raise ValueError(f"No approved layer proposal for {task.name}")

plan = self._plan(task, candidates)
if not plan_matches_approved_record(plan, record):
    raise ValueError(f"Revision plan for {task.name} requires renewed review")
```

The check must verify the selected revision and addressed findings, not just
whether any finding IDs intersect.

### 7. PR merge order and interrupted-run state are not enforced

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/remediator.py:285-310,386-393,423-435`.

`patch()` recreates staging and resets patch-order state every run. The
`patch-order.json` file is written but not loaded for reconciliation. Patch
PRs independently target `main`, so staging order does not enforce merge
order or restore a tested sequence after interruption.

**Proposed fix:** Persist and reconcile task status, immutable commit IDs,
build results, and PR state. Push patch branches promptly but expose only the
next eligible patch PR. Resume pending branches after restart, rebase each
onto updated main and retest before opening its PR. Assessment PRs are not
sequenced. If a patch PR closes without merging, skip it; higher-priority
patches discovered while a PR is open wait until it resolves, then lead the
remaining sequence. Keep this policy in hosting-neutral interfaces:

```python
state = load_patch_state(config.state_dir)
state = reconcile_with_git_and_pull_requests(state, git, pr_backend)

if state.has_open_patch_pull_request():
    return defer(task, "A patch pull request is already open")

task = state.next_patch_task()
rebase_onto_updated_main(task)
retest(task)
state.record_tested(task, feature_head, staging_head, build_result)
state.save_atomically()
```

Advance after the current patch PR merges or closes; skip closed-unmerged
proposals. Reconcile remote PR state and branch heads without requiring
provider-specific queue or branch-protection features.

### 8. Assessment discovery does not distinguish approved, open, and rejected work

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/tasks/assessment_task_factory.py:124-165`.

`_proposed_findings()` scans local assessment branches and open PR branches,
but does not explicitly read approved records from the authoritative main
branch. Approved records may be assessed again after branch cleanup; stale
local branches from closed, unmerged PRs can suppress assessment indefinitely.

**Proposed fix:** Reconcile approved records on authoritative main separately
from active remote proposals. Ignore local-only assessment branches;
assessment PRs remain independent and may be open simultaneously:

```python
approved = read_records_at_ref(integration_workspace, config.main_branch)
open_proposals = read_records_from_open_assessment_prs(pr_backend, git)
pending = findings - keys(approved) - keys(open_proposals)
```

Discover remote assessment branches through the Git adapter, not local branch
enumeration. Closed-unmerged remote proposals do not suppress future work.
Skip ambiguous legacy state for manual resolution rather than automatically
migrating it.

### 9. Package identity collides across layers and branch slugs

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/tasks/patch_task_factory.py:72-81`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/workspace_manager.py:209-233,478-482`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/assessment/assessment_engine.py:63-70`.

Tasks are grouped by layer and recipe, but branches and record filenames use
the recipe alone. Slug normalization can collide for distinct identifiers.
The clarified project constraints are that recipe names are unique across
layers and each vulnerability affects one layer/recipe, but collision-safe
identities are still required.

**Proposed fix:** Use a stable, layer-qualified identity consistently:

```python
def package_identity(layer: str, recipe: str) -> str:
    raw = json.dumps([layer, recipe], ensure_ascii=True, separators=(",", ":"))
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"{branch_slug(recipe)}-{digest}"
```

Use the identity for branches, records, workspace assignment, and state. Do
not silently migrate ambiguous existing record filenames or branches; skip
affected work for manual resolution.

### 10. Approved records can be applied after the package version changes

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/tasks/patch_task_factory.py:58-82`.

The factory matches records by layer, recipe, and vulnerability ID but does
not compare the assessed version with the SBOM version. It prefers the record
version when building the task.

**Proposed fix:** Reject stale assessment records before creating patch tasks:

```python
if not record.current_version or not finding.current_version:
    raise ValueError(f"Missing version for {record.layer}/{record.recipe}")

if record.current_version != finding.current_version:
    raise ValueError(
        f"Assessment is stale for {record.layer}/{record.recipe}: "
        f"{record.current_version} != {finding.current_version}"
    )
```

If version aliases are valid, define and test a normalization rule rather than
silently accepting mismatches.

### 11. Patching ignores the configured concurrency limit

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/patching/patch_scheduler.py:173`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/workflow_config.py:63,87`.

The scheduler creates one worker per assigned workspace, regardless of
`max_workers`, which can exceed resource and provider limits.

**Proposed fix:** Inject and enforce the configured limit while retaining
per-workspace exclusion and workspace ownership through publication:

```python
worker_count = min(self.max_workers, len(state.tasks_by_workspace))
with ThreadPoolExecutor(max_workers=worker_count) as executor:
    return self._run(executor, state)
```

Test more workspaces than workers and verify queued tasks do not switch a
workspace still owned by an active task.

## Medium-priority findings

### 12. Revision planning stores task results on a shared object

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/patching/revision_patcher.py:54-56`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/cli.py:52-67`.

`RevisionPatcher` stores `last_plan`, `last_outcomes`, and
`unavailable_reasons` as mutable instance state, while the CLI shares one
patcher. Concurrent layer tasks can overwrite each other's diagnostics.

**Proposed fix:** Keep state local and pass it to persistence:

```python
evaluation = self._evaluate_strategies(task, workspace)
plan = self._plan(task, evaluation.candidates)
outcomes = self._execute(plan, task, workspace)
return self._persist(task, workspace, plan, evaluation.reasons, outcomes)
```

### 13. Layer priority can omit or misattribute severity

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/tasks/__init__.py:181-219`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/remediator.py:442-449`.

Layer severity is derived from package tasks selected for package patching,
keyed only by recipe name. Revision-only findings can be ranked as
unassessed, and same-named recipes in different layers can share priority.

**Proposed fix:** Derive priority from each layer task's own package tasks:

```python
def layer_severity(task: LayerRemediationTask) -> int:
    return min(
        (get_package_severity(package) for package in task.package_tasks),
        default=UNASSESSED_PACKAGE_SEVERITY,
    )
```

Document whether the layer-before-package ordering rule takes precedence
over severity across task types.

### 14. External operations can wait indefinitely

**References:** `/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/adapters/git_client.py:31-40`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/adapters/pullrequest_backend/github.py:11-20`,
`/home/runner/work/bb-remediate/bb-remediate/src/bb_remediate/workspace.py:130-140`.

Git, the configured hosting CLI, and workspace subprocesses have no timeout. Network
operations, prompts, or hung processes can block automation indefinitely.

**Proposed fix:** Add configurable operation-specific timeouts and
contextual errors:

```python
try:
    result = subprocess.run(
        command,
        cwd=workspace,
        env={**environment, "GIT_TERMINAL_PROMPT": "0"},
        timeout=timeout_seconds,
        capture_output=True,
        text=True,
        check=False,
    )
except subprocess.TimeoutExpired as error:
    raise RuntimeError(
        f"Command timed out in {workspace}: {command[0]}"
    ) from error
```

Ensure timeout handling terminates child processes where needed.

### 15. Tests miss important real-workflow interactions

**References:** `/home/runner/work/bb-remediate/bb-remediate/tests/unit/patching/test_patch_scheduler.py:17-78`,
`/home/runner/work/bb-remediate/bb-remediate/README.md` ("Actual integration testing with a real project!").

Scheduler tests check ordering through mocked callbacks but do not exercise
real branch changes and publication. Real-project integration testing is
identified as outstanding.

**Proposed fix:** Add integration tests using temporary Git repositories and
controlled adapters:

```python
def test_shared_workspace_is_not_reassigned_before_publication(
    git_workspace, scheduler
):
    tasks = [package_task("first"), package_task("second")]

    assert scheduler.run(tasks)
    assert published_branch_for("first") == branch_for(tasks[0])
    assert published_branch_for("second") == branch_for(tasks[1])
```

Also cover multi-commit staging, changed PR heads, restart reconciliation,
remote-only assessment discovery, closed-unmerged assessment proposals,
package-version changes, ordered patch PR publication/rebase/retest, and
per-workspace build directories.

## Recommended implementation order

1. Fix workspace path semantics and scheduler ownership.
2. Ensure staging tests the complete, exact PR changes.
3. Enforce approval, identity, version, merge-order, and resume invariants.
4. Complete—or explicitly disable—the unfinished revision workflow.
5. Add integration coverage and bounded external-operation failure handling.
