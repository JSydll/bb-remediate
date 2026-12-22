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

## Fakes and fixtures

| Area | Goal |
| --- | --- |
| FakeGit semantics (`test_fake_git.py`) | Keep the fake honest: dirty tracking, checkout, lease/fast-forward push rules, conflicting rebase, merge/ancestry and consumable failure injection. |

## A. Assessment (`assess`)

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| A1 | Happy path: unreviewed finding in the SBOM | One record and one assessment PR are published. | done |
| A2 | CI rerun on unchanged SBOM | No duplicate agent run, branch or PR. | done |
| A3 | Several recipes affected | Independent branch and PR per recipe, containing only that recipe's records. | done |
| A4 | Finding already recorded on main | Only unrecorded findings are assessed. | done |
| A5 | New CVE for an already assessed recipe | The new finding is assessed on its own. | done |
| A6 | One recipe's assessment fails | All-or-nothing: nothing is published. | done |
| A7 | SBOM missing | Configuration error, no side effects. | done |
| A8 | Remote unreachable (fetch main fails) | Abort before the agent runs. | done |
| A9 | Dirty workspace | Local changes are never touched. | done |
| A10 | Invalid workflow config | Fail before any collaborator is used. | done |
| A11 | PR creation fails | Run fails visibly. | done |
| A12 | Rerun after transient PR creation failure | The PR for the already pushed branch is opened. | gap |

## B. Patching (`patch`)

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| B1 | Approved record on main | Branch is pushed, built on staging, one PR opened. | done |
| B2 | Staging build fails | Run stops, no PR. | done |
| B3 | No approved records | No-op. | done |
| B4 | Several approved records | Branches are pushed, only the first PR opens. | done |
| B5 | Rerun while a patch PR is open | No changes. | done |
| B6 | Open PR merged | Next branch is rebased on main, rebuilt, PR opened. | done |
| B7 | Open PR closed unmerged | It is skipped, next PR opens. | done |
| B8 | Higher-priority patch appears | Waits for the open PR, then goes ahead of pending work. | done |

## C. Failure and resume in `patch`

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| C1 | PR creation fails | Next run opens it without re-patching. | done |
| C2 | Code patcher fails | Nothing is published; the retained dirty workspace blocks later runs (documented). | done |
| C3 | Second staging build fails | First PR stays open. | done |
| C4 | Staging build failed earlier | Build is retried on the next run. | done |
| C5 | Rebase of pending branch conflicts with main | Run stops, branch untouched. | done |
| C6 | Pending branch changed by someone else | It is not rebased or overwritten. | done |
| C7 | Force-push after rebase rejected | Run stops. | done |
| C8 | Record changed on main after branch creation | Stale patch is blocked. | done |
| C9 | Remote unreachable | Abort before patching. | done |
| C10 | Dirty workspace | Local changes are never overwritten. | done |
| C11 | Local-only patch branch | Not reused or overwritten; manual resolution. | done |
| C12 | Corrupt patch-order state | Run fails. | done |
| C13 | Legacy patch-order entries | Skipped, no patching. | done |

## D. Interplay and entry points

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| D1 | Open assessment PR for a recipe with approved findings | Recipe is not patched while review is pending. | done |
| D2 | Assessment PR merged | Patching resumes. | done |
| D3 | `run` without approvals | Assess only; nothing unreviewed is patched. | done |
| D4 | `run` with approved record | Patch PR opens. | done |
| D5 | Code patcher fails and proposes a new strategy | Reassessment PR on the strategy branch updates the existing record. The current strategy order has no successor to `custom_patch`. | open |
| D6 | Layer revision tasks | Layers are patched before packages, using a revision-patcher fake. | done |
| D7 | Multiple workspace roots | Tasks are spread over workspaces; integration stays serial. | done |

## E. Layer revision and setup

These scenarios need isolated layer repositories, realistic commits and a
configurable BitBake fake. Exercise the real revision strategies and setup
adapters rather than replacing them with a revision-patcher fake.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| E1 | Approved layer revision update | Fetch an advertised target, verify recipe ownership and fixed versions, build, and commit only the product setup pin. | done |
| E2 | Revision is unadvertised, stale, or based on a changed setup | Reject the proposal without publishing a product patch. | done |
| E3 | Updated layer has an incorrect recipe version or fails a build | Reject the patch and leave no PR for the unvalidated revision. | done |
| E4 | Submodule, kas and bitbake-setup declarations | Each supported setup pins the intended revision in the correct tracked product files. | done |
| E5 | Kas includes and conflicting declarations | Update the effective tracked include; reject ambiguous or unsupported setup without rewriting unrelated files. | done |
| E6 | Layer changes with multiple workspaces | Synchronize each isolated layer checkout after branch changes and staging integration; unsafe or unavailable revisions stop the workflow. | open (success and dirty checkout covered) |
| E7 | Multiple approved findings on a layer | A selected revision covers the intended requirements; uncovered findings are not silently treated as fixed. | done |

## F. Downstream cherry-pick and product review

These scenarios require separate product and writable downstream-layer
remotes, PR state and merge-commit simulation, and a backend that supports
draft and ready transitions.

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| F1 | Approved recipe cherry-pick | Validate the commit and recipe paths, build, publish the downstream branch and PR, and open the ordered product PR as a draft. | done |
| F2 | Downstream PR remains open | A rerun rediscovers the proposal without duplicating branches or PRs; the product PR remains a draft. | done |
| F3 | Downstream PR merges | Repin to the reported merge commit, verify the recipe and image, and mark the ordered product PR ready; cover merge, squash and rebase outcomes. | open |
| F4 | Downstream PR closes unmerged | Do not repin or mark the product PR ready; report the blocked proposal for manual resolution. | open |
| F5 | Invalid cherry-pick evidence or out-of-scope changes | Reject missing, unadvertised, mismatched or unsafe commits and paths without publishing a layer PR. | done |
| F6 | Layer branch or setup changes concurrently | Refuse unsafe publication, pinning or cleanup without overwriting remote work. | open |
| F7 | Failure after downstream branch publication | A rerun recovers an unambiguous proposal without repeating the cherry-pick; ambiguous or missing evidence requires manual resolution. | open |
| F8 | Product publication and downstream cleanup | Delete the downstream branch only after safe recovery is verified; retain it and report an error otherwise. | open |

## G. Strategy reassessment and evidence

| ID | Scenario | Goal | Status |
| --- | --- | --- | --- |
| G1 | Missing or invalid fixed-version evidence | Assessment proceeds as no known fix and selects only an enabled, applicable strategy. | done |
| G2 | Failed strategy proposes an alternative | Update the existing record in a new assessment PR; do not execute the alternative before approval, while unrelated work continues. | done |
| G3 | Reassessment changes fixed-version evidence | Preserve the updated evidence in the existing record and require renewed human review. | done |
| G4 | Published or stale patch during reassessment | Do not discard published work or overwrite changed records; require manual resolution. | done |
| G5 | Exhausted or disabled strategies | Do not apply a disabled or unapproved strategy; an exhausted custom patch must also report that manual resolution is needed. | gap |
| G6 | Package upgrade is unavailable | Surface its current unimplemented status; do not report an upgrade or verified SBOM. | done |
