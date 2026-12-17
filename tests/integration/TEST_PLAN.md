# Integration test plan

Integration tests drive `bb_remediate.cli.main` the way a project CI does
(`bb-remediate assess|patch|run --config ...`). Everything outside the
process is replaced by a stateful in-memory fake: Git (shared origin plus one
clone per workspace), pull-request backend, BitBake, assessment agent and code
patcher. The fakes are hosting-agnostic. Each scenario states the situation
and the goal, i.e. the behavior a CI user relies on.

Status: **done** = implemented, **gap** = implemented as strict `xfail`
documenting a product gap, **open** = not yet covered.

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
| D5 | Code patcher fails and proposes a new strategy | Reassessment PR on the strategy branch updates the existing record. | open |
| D6 | Layer revision tasks | Layers are patched before packages (needs a revision-patcher fake). | open |
| D7 | Multiple workspace roots | Tasks are spread over workspaces; integration stays serial. | open |
