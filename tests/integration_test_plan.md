# Integration test plan

Integration tests drive `bb_remediate.cli.main` the way a project CI does
(`bb-remediate assess|patch|run --config ...`). Everything outside the
process is normally replaced by a stateful in-memory fake: Git (shared origin
plus one clone per workspace), pull-request backend, BitBake, assessment agent
and code patcher. Layer revision tests also use isolated local Git repositories
to exercise actual setup adapters. The fakes are hosting-agnostic. Each scenario
states the situation and the goal, i.e. the behavior a CI user relies on.

Status: **done** = implemented, **gap** = a test documents a product gap,
**open** = not yet covered.

Mark tests for known product gaps with `@pytest.mark.known_gap`, not `xfail`
or `skip`. They are deselected by default. Run them explicitly with
`pytest -m known_gap tests/integration`; their assertions must still fail
normally until the gap is fixed. Remove the marker when the behavior works.

## Feature groups and case IDs

Each case ID starts with its feature-group prefix, so its owning group is
explicit. The implementation references identify the integration test module
and the main application area represented by that group. Tests live under
`integration/core/`, `integration/assess/`, and `integration/patch/`, with
end-to-end workflows at the integration root. A test covering multiple groups
lives with its primary behavior.

Tests use `@pytest.mark.case(id="...")`; multiple tests may cover one case, and
one test may have multiple case markers. Select one or several IDs with
pytest's native marker expressions:

```sh
pytest tests/integration -m 'case(id="ASSESS-PUBLISH-FINDING")'
pytest tests/integration -m 'case(id="ASSESS-PUBLISH-FINDING") or case(id="PATCH-PUBLISH-APPROVED-RECORD")'
```

Passing `-m` overrides the default exclusion of known gaps. Add
`and not known_gap` to exclude them, or select `known_gap` explicitly to run
their failing assertions. Open cases have no test to select yet.

## `CLI` Command-line and workflow entry points

Implementation: `integration/core/test_cli_configuration.py` and
`integration/core/test_run_command.py`; `cli.py`, `workflow_config.py`, and
`remediator.py`.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| CLI-INVALID-WORKFLOW-CONFIG | Workflow config is invalid | Fail before any collaborator is used. | done |
| CLI-RUN-ASSESS-ONLY | `run` has no approvals | Assess only; do not patch unreviewed findings. | done |
| CLI-RUN-APPROVED-RECORD | `run` has an approved record | Complete the workflow and open a patch PR. | done |

## `ASSESS` Assessment workflow and records

Implementation: `integration/assess/test_assess_workflow.py`;
`assessment/` and assessment record handling.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| ASSESS-PUBLISH-FINDING | An unreviewed finding is in the SBOM | Publish one record and one assessment PR. | done |
| ASSESS-RERUN-IDEMPOTENT | CI reruns with an unchanged SBOM | Do not duplicate the agent run, branch or PR. | done |
| ASSESS-SEPARATE-RECIPE-PR | Several recipes are affected | Publish an independent branch and PR per recipe, containing only that recipe's records. | done |
| ASSESS-SKIP-RECORDED-FINDING | A finding is already recorded on main | Assess only unrecorded findings. | done |
| ASSESS-NEW-FINDING-EXISTING-RECIPE | An already assessed recipe has a new CVE | Assess the new finding on its own. | done |
| ASSESS-ATOMIC-FAILURE | One recipe's assessment fails | Publish nothing. | done |
| ASSESS-MISSING-SBOM | The SBOM is missing | Report a configuration error without side effects. | done |
| ASSESS-REMOTE-UNAVAILABLE | Fetching main fails | Abort before running the assessment agent. | done |
| ASSESS-DIRTY-WORKSPACE | The workspace has local changes | Leave local changes untouched. | done |
| ASSESS-PR-CREATION-FAILURE | Assessment PR creation fails | Fail visibly. | done |
| ASSESS-RECOVER-PR-CREATION | A prior PR creation attempt failed transiently | Open the PR for the already-pushed branch on rerun. | gap |

## `STRATEGY` Strategy selection and reassessment

Implementation: strategy tests under `integration/patch/`, including
`test_strategy_selection.py`; assessment and patch strategy modules.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| STRATEGY-NO-FIX-EVIDENCE | Fixed-version evidence is missing or invalid | Proceed as having no known fix and select only an enabled, applicable strategy. | done |
| STRATEGY-REVIEW-ALTERNATIVE | A failed strategy proposes an alternative | Update the existing record in a new assessment PR; do not run the alternative before approval, while unrelated work continues. | done |
| STRATEGY-REVIEW-FIXED-VERSION-CHANGE | Reassessment changes fixed-version evidence | Preserve the updated evidence in the existing record and require renewed human review. | done |
| STRATEGY-PRESERVE-PUBLISHED-OR-STALE-PATCH | A patch is published or becomes stale during reassessment | Preserve published work, do not overwrite changed records, and require manual resolution. | done |
| STRATEGY-REJECT-UNAVAILABLE-OR-EXHAUSTED | Strategies are disabled or exhausted | Do not apply a disabled or unapproved strategy; report that an exhausted custom patch needs manual resolution. | gap |
| STRATEGY-REVIEW-NEW-PATCH-STRATEGY | Code patching fails and proposes a new strategy | Update the existing record in a strategy-branch assessment PR. The current strategy order has no successor to `custom_patch`. | open |
| STRATEGY-UNAVAILABLE-PACKAGE-UPGRADE | A package upgrade is unavailable | Surface its unimplemented status; do not report an upgrade or verified SBOM. | done |

## `COORD` Assessment and patch workflow coordination

Implementation: `integration/test_workflow_coordination.py`; workflow
coordination in `remediator.py`.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| COORD-PENDING-ASSESSMENT-BLOCKS-PATCH | An assessment PR is open for a recipe with approved findings | Do not patch the recipe while review is pending. | done |
| COORD-MERGED-ASSESSMENT-RESUMES-PATCH | The assessment PR is merged | Resume patching. | done |

## `PATCH` Patch application and recovery

Implementation: `integration/patch/test_patch_workflow.py`; patch execution
and staging build flow.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| PATCH-PUBLISH-APPROVED-RECORD | An approved record is on main | Push a branch, build on staging, and open one PR. | done |
| PATCH-REJECT-STAGING-BUILD | A staging build fails | Stop without opening a PR. | done |
| PATCH-NO-APPROVED-RECORDS | No records are approved | Do nothing. | done |
| PATCH-RECOVER-PR-CREATION | Patch PR creation fails | Open it on the next run without re-patching. | done |
| PATCH-CODE-PATCHER-FAILURE | The code patcher fails | Publish nothing; the retained dirty workspace blocks later runs (documented). | done |
| PATCH-KEEP-FIRST-PR-ON-LATER-BUILD-FAILURE | The second staging build fails | Keep the first PR open. | done |
| PATCH-RETRY-STAGING-BUILD | A staging build failed earlier | Retry the build on the next run. | done |
| PATCH-BLOCK-STALE-RECORD | A record changes on main after branch creation | Block the stale patch. | done |
| PATCH-REMOTE-UNAVAILABLE | The remote is unreachable | Abort before patching. | done |
| PATCH-DIRTY-WORKSPACE | The workspace has local changes | Never overwrite local changes. | done |

## `SCHED` Patch scheduling and branch safety

Implementation: `integration/patch/test_patch_sequence.py`,
`integration/patch/test_patch_safety.py`, and
`integration/patch/test_workspace_scheduling.py`; `patch_scheduler.py`.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| SCHED-OPEN-FIRST-PR | Several approved records are ready | Push branches but open only the first PR. | done |
| SCHED-OPEN-PR-RERUN | A patch PR is already open | Make no changes on rerun. | done |
| SCHED-ADVANCE-AFTER-MERGE | The open PR is merged | Rebase the next branch on main, rebuild it, and open its PR. | done |
| SCHED-SKIP-CLOSED-PR | The open PR is closed unmerged | Skip it and open the next PR. | done |
| SCHED-PRIORITIZE-NEW-WORK | Higher-priority patch work appears | Wait for the open PR, then place the new work ahead of pending work. | done |
| SCHED-STOP-ON-REBASE-CONFLICT | A pending branch conflicts with main during rebase | Stop without changing the branch. | done |
| SCHED-PRESERVE-CONCURRENT-BRANCH-CHANGE | Someone else changes a pending branch | Do not rebase or overwrite it. | done |
| SCHED-STOP-ON-REJECTED-FORCE-PUSH | A force-push after rebase is rejected | Stop the run. | done |
| SCHED-REQUIRE-REMOTE-PATCH-BRANCH | Only a local patch branch exists | Do not reuse or overwrite it; require manual resolution. | done |
| SCHED-REJECT-CORRUPT-ORDER-STATE | Patch-order state is corrupt | Fail the run. | done |
| SCHED-SKIP-LEGACY-ORDER-ENTRIES | Patch-order state contains legacy entries | Skip them without patching. | done |
| SCHED-LAYER-BEFORE-PACKAGE | Layer revision and package tasks are both ready | Integrate layer tasks first, using a revision-patcher fake. | done |
| SCHED-MULTI-WORKSPACE | Multiple workspace roots are configured | Spread tasks across workspaces while keeping integration serial. | done |

## `LAYER` Layer revision and setup

These scenarios need isolated layer repositories, realistic commits and a
configurable BitBake fake. Exercise the real revision strategies and setup
adapters rather than replacing them with a revision-patcher fake.

Implementation: `integration/patch/test_layer_revision.py` and the concurrent
setup-change case in `integration/patch/test_cherry_pick.py`; layer
revision strategies and `adapters/layer_setup/`.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| LAYER-PUBLISH-APPROVED-REVISION | A layer revision update is approved | Fetch an advertised target, verify recipe ownership and fixed versions, build, and commit only the product setup pin. | done |
| LAYER-REJECT-STALE-OR-UNADVERTISED-REVISION | A revision is unadvertised, stale, or based on changed setup | Reject it without publishing a product patch. | done |
| LAYER-REJECT-INVALID-RECIPE-OR-BUILD | An updated layer has an incorrect recipe version or fails a build | Reject the patch and leave no PR for the unvalidated revision. | done |
| LAYER-UPDATE-SUPPORTED-SETUP-PIN | Setup uses submodules, kas, or bitbake-setup | Pin the intended revision in the correct tracked product files. | done |
| LAYER-UPDATE-KAS-INCLUDE-SAFELY | Kas includes or conflicting declarations are present | Update the effective tracked include; reject ambiguous or unsupported setup without rewriting unrelated files. | done |
| LAYER-SYNCHRONIZE-MULTI-WORKSPACE | Layer changes span multiple workspaces | Synchronize isolated layer checkouts after branch changes and staging integration; stop on unsafe or unavailable revisions. | done |
| LAYER-COVER-APPROVED-FINDINGS | Multiple findings are approved for a layer | Select a revision that covers intended requirements; do not silently treat uncovered findings as fixed. | done |

## `DOWNSTREAM` Downstream cherry-pick and product review

These scenarios require separate product and writable downstream-layer
remotes, PR state and merge-commit simulation, and a backend that supports
draft and ready transitions.

Implementation: `integration/patch/test_cherry_pick.py`; downstream layer
patching and product PR coordination.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| DOWNSTREAM-PUBLISH-APPROVED-CHERRY-PICK | A recipe cherry-pick is approved | Validate the commit and recipe paths, build, publish the downstream branch and PR, and open the ordered product PR as a draft. | done |
| DOWNSTREAM-RESUME-OPEN-PR | The downstream PR remains open | Rediscover the proposal on rerun without duplicating branches or PRs; keep the product PR draft. | done |
| DOWNSTREAM-REPIN-ON-MERGE | The downstream PR merges | Repin to the reported merge commit, verify the recipe and image, and mark the ordered product PR ready; cover merge, squash and rebase outcomes. | done |
| DOWNSTREAM-KEEP-DRAFT-ON-CLOSE | The downstream PR closes unmerged | Do not repin or mark the product PR ready; report the blocked proposal for manual resolution. | done |
| DOWNSTREAM-REJECT-INVALID-CHERRY-PICK | Cherry-pick evidence is invalid or changes are out of scope | Reject missing, unadvertised, mismatched or unsafe commits and paths without publishing a layer PR. | done |
| DOWNSTREAM-PRESERVE-CONCURRENT-CHANGES | A layer branch or setup changes concurrently | Refuse unsafe publication, pinning or cleanup without overwriting remote work. | done |
| DOWNSTREAM-RECOVER-PUBLISHED-BRANCH | A failure occurs after downstream branch publication | Recover an unambiguous proposal on rerun without repeating the cherry-pick; require manual resolution for ambiguous or missing evidence. | done |
| DOWNSTREAM-CLEANUP-AFTER-RECOVERY | Product publication and downstream cleanup are reached | Delete the downstream branch only after safe recovery is verified; otherwise retain it and report an error. | done |
