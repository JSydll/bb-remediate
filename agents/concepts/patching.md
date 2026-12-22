# Revision patcher - implementation concept

## Goal

The revision patcher should remediate affected recipes with the smallest
practical change to the product. It must prefer a targeted, single-recipe
operation over advancing an entire layer revision, and prefer either of those
over maintaining a product-owned recipe definition. The patcher evaluates
only the strategy approved for each remediation record. For a known fixed
version, the initial assessment should select the first enabled strategy in
this order: recipe version update, layer revision update, then package
upgrade. Without a known fixed version, it should prefer an upstream patch
backport, then a custom patch. A custom patch is a last resort. The assessment
record containing that default must be approved before patching.

All changes are prepared on the task's feature branch in its isolated workspace.
The patcher must retain enough provenance to explain which strategy it used,
what source revision or commit it selected, and which affected recipe versions
and vulnerabilities the change addresses.

## Revision strategy architecture

Implement the three execution alternatives as separate strategies:

- `RecipeCherryPickStrategy` finds and applies a suitable upstream recipe
  version-bump commit through the configured downstream layer repository.
- `LayerRevisionUpdateStrategy` evaluates and applies a stable revision change
  for one upstream layer.
- `PackageUpgradeStrategy` creates and validates a product-owned recipe
  upgrade, using `devtool` as one possible implementation mechanism.

Use a narrow `RevisionStrategy` protocol rather than putting these operations
in `RevisionPatcher`. Each strategy owns its candidate discovery,
strategy-specific prerequisite checks, and execution details. Evaluation is
non-mutating and returns candidate actions with their requirement coverage,
impact rank, evidence, and unavailable reasons. Execution accepts a selected
candidate and returns a structured outcome. Inject enabled strategy instances
and their required adapters/configuration; do not have `RevisionPatcher`
instantiate Git, BitBake, devtool, setup-editing, or agent clients internally.

`RevisionPatcher` owns whole-task planning and orchestration. Each remediation
record contains one approved strategy. It evaluates candidates only from those
strategies, selects a complete non-redundant plan across recipe requirements,
rejects uncovered requirements, then executes selected candidates through
their owning strategies and retains outcomes. Layer updates may cover several
recipes, so plan selection must consider the whole task before execution.
Keep candidate discovery, strategy-specific commands, agent prompts, and
setup-file editing inside the relevant strategy or its narrow collaborators;
do not extract a separate planner, validator, or executor without a
demonstrated need.

The strategy boundary is not an execution fallback chain. Evaluate only the
approved strategy. If it has no viable candidate or execution fails, propose
the next enabled strategy in a fresh assessment PR and stop the patch run.
Never evaluate or execute that replacement until its assessment is approved.
An execution failure does not authorize applying a different strategy or
carrying partial patch changes into the review. A strategy must not claim
success based only on its own command completing.

## Strategy configuration

`patching.strategies` is a list of strategy names declared by the workflow
schema. If omitted, all schema-supported strategies are available; if set,
only listed strategies are enabled. Select the initial strategy
deterministically from the fixed-version information and priority order above,
skipping disabled strategies and strategies whose required writable destination
is missing.
Record the selected strategy and rationale for review. The approved record,
rather than the enabled-strategy list, determines which strategy the patcher
may execute.

The cherry-pick sub-strategy additionally requires an explicit `writable: true`
declaration for the layer, identifying its existing setup URL as a writable,
durable downstream destination. A product commonly uses several upstream layers,
so this setting must be keyed by the layer's identity. Do not duplicate values
that can be reliably read from the product's existing layer setup, such as the
layer's upstream URL, current revision, or the path to its setup declaration.
The product setup remains authoritative for those values. If the writable flag
is not set for a layer or the strategy is disabled, mark
the approved strategy unavailable. Propose a replacement for human review
rather than executing another enabled strategy. Do not silently cherry-pick
only into the local workspace, since that would not provide a reproducible
layer revision.

For example:

```yaml
patching:
  strategies:
    - recipe_version_update_cherrypick
    - layer_revision_update
    - package_upgrade
  upstream_layers:
    meta-networking:
      enabled: [layer_revision_update]
    meta-oe:
      enabled: [recipe_version_update_cherrypick]
      writable: true
      target_branch: stable
```

The example shows the supported YAML shape. A layer's optional `enabled` list
overrides the global selection for that layer. The
product setup already identifies each layer's upstream URL, selected revision,
and where that layer is declared; do not repeat these in patching config.
`writable` records that the existing destination is writable, not its URL.
In implementation, first
resolve a recipe's layer from the prepared BitBake environment (for example,
the output of `bitbake-layers show-layers`) and map that canonical layer
identity to its existing setup entry. Update that entry through the project's
setup mechanism, preserving unrelated setup values.

Prefer typed nested configuration objects (for example, `PatchingConfig` with
package and layer settings, plus a mapping of upstream-layer strategy
overrides) over scattered booleans on `WorkflowConfig`. Parse nested JSON into
those types in `load_config`, and validate cross-field requirements before
creating workspaces. Define how unknown layer identities are handled; do not
silently apply one layer's writability configuration to another.

The global layer strategy settings are defaults for availability, not shared
layer state. Allow per-layer overrides for enabling strategies and for
strategy-specific inputs such as a candidate stable branch or revision policy.
Writability declarations are layer-scoped; destinations, base revisions and
setup entries should be discovered from the product setup and current workspace
instead of copied into config. For example, `meta-networking` may allow stable
revision updates but prohibit cherry-picks, while `meta-oe` allows cherry-picks
against its own configured downstream repository. A missing per-layer override should follow a
documented default; it must not cause one layer's configuration to be reused for
another.

Avoid building a general-purpose parser for every possible layer setup format
as part of the first implementation. Start with the setup mechanisms already
used by the target product, using deterministic parsing/update logic where the
format is known. If the setup cannot be identified or safely edited, have the
agent explain the limitation and mark the strategy unavailable rather than
guessing. Add support for other setup formats behind a small adapter boundary
when a real product requires them.

The initial assessment records the prioritized default strategy and rationale
for each affected finding. Approval applies only to that strategy. If its
non-mutating evaluation finds no viable candidate, record a clear reason, such
as `recipe_version_update_cherrypick disabled` or `layer is not configured as
writable`, then propose the next enabled strategy for human review.

## Evaluation before execution

Before changing the feature branch, evaluate the approved strategy for every
affected upstream layer, grouping recipe requirements by the layer that
provides their recipes. A layer revision can update several affected recipes
within that layer at once. If the approved strategy has no viable candidate,
propose the next enabled strategy without evaluating or applying
it; the replacement is an assessment update for human review, not
permission to continue patching. Do not assume a single upstream revision or
downstream repository applies across all upstream layers.

The evaluation should:

- Enumerate the affected recipes and their required fixed versions.
- Identify candidates for the approved strategy and determine their recipe
  coverage.
- If no complete candidate plan exists, propose the next enabled strategy in
  the documented priority order, without mutating the feature branch.
- Record candidate evidence and produce an explicit plan before applying
  changes.

The plan must prefer single-recipe changes where they provide the required
coverage without unnecessary impact. A layer update may be selected when its
broader effects are acceptable and it safely resolves multiple requirements or
is otherwise preferable to maintaining multiple recipe-specific changes. The
evaluation must make that trade-off explicit rather than treating a layer
update as an automatic fallback after recipe changes have already been made.

If a layer update is selected, mark all requirements it is expected to satisfy
and omit recipe cherry-picks or upgrades made redundant by that update. After
applying and validating the layer update, re-check actual recipe versions and
use the least-impact recipe-specific option only for requirements that remain
unmet. If the proposed plan's assumptions fail validation, stop or revise the
plan explicitly; do not silently layer additional strategies over partial or
obsolete changes.

A plan can be represented as structured data rather than free-form agent
output. Keep independent plans or plan sections for each upstream layer. For
example:

```json
{
  "layers": {
    "meta-networking": {
      "base_revision": "0123456789abcdef",
      "requirements": {
        "curl": {
          "required_version": "8.7.1",
          "covered_by": "layer_revision_update"
        }
      },
      "selected": ["layer_revision_update"],
      "skipped": {
        "recipe_version_update_cherrypick": "disabled for meta-networking",
        "package_upgrade": "requirement covered by layer revision"
      }
    },
    "meta-oe": {
      "base_revision": "fedcba9876543210",
      "requirements": {
        "libfoo": {
          "required_version": "2.4.1",
          "covered_by": "recipe_version_update_cherrypick"
        }
      },
      "selected": ["recipe_version_update_cherrypick"],
      "skipped": {
        "layer_revision_update": "broader layer changes not justified",
        "package_upgrade": "upstream recipe commit available"
      }
    }
  }
}
```

The evaluator should validate this output before execution: every requirement
must have an enabled strategy, a selected layer update must reference a
specific stable revision and include its impact assessment, and an individual
recipe action must not duplicate coverage already assigned to that layer's
update. Confirm that each recipe resolves to exactly one configured layer and
that every planned revision/downstream repository operation uses that layer's own base and
configuration. Keep the candidate evidence and agent rationale with the plan
so a reviewer can understand why a broader update was or was not chosen.

For example, if a proposed stable revision fixes `curl` and `libfoo` but also
changes many unrelated recipes, while two independent recipe commits address
only those packages, the plan should compare those alternatives explicitly.
It may choose the two recipe changes when their combined impact is lower; it
may choose the layer revision when its side effects are acceptable and the
broader update is preferred. It should not first apply both recipe commits and
then advance the layer as an automatic next step.

## Execution strategies

### 1. Cherry-pick an existing upstream recipe version bump

For each recipe assigned a cherry-pick in the evaluated plan, identify the
upstream branch and recipe history corresponding to the layer revision checked
out in the workspace. Search that history for an existing commit that updates
the recipe to a version satisfying the task's required fixed versions.

This strategy requires a writable downstream repository for the affected
non-product layer. The product setup URL must already identify that repository.
The reviewed upstream commit must be advertised by it, descend from the pinned
base and change exactly the approved recipe paths. The downstream target branch
must contain the base. The workflow applies the commit on a dedicated branch,
validates the recipe and build, and publishes it for downstream review before
proposing the immutable revision in the product repository. See the lifecycle
below for recovery and merge handling.

## Patcher and adapter boundaries

When implementing `RevisionPatcher`, reconsider whether `PatcherBase` is useful
as a shared abstraction. It is currently only a marker class, so do not retain
it solely for inheritance symmetry. Compare the actual stable responsibilities
and lifecycle of package patchers and the revision patcher, then either give the
base a meaningful narrow contract or remove it in a separate, consistently
applied change.

Also review whether any `CodePatcher` responsibilities should be shared. The
revision patcher may need devtool operations or workspace preparation, but that
does not automatically make those operations base-class behavior. Prefer
existing or extracted collaborators (for example, a devtool adapter for
commands and a workspace/setup service for preparation) when the operation is
shared; keep strategy-specific orchestration in each patcher. Move logic out of
`CodePatcher` only when both patchers genuinely need the same behavior and
tests can preserve the existing code-patching lifecycle. Avoid making
`PatcherBase` a grab-bag for unrelated Git, BitBake, devtool, and workspace
helpers.

Before accepting the result, verify that:

- The recipe and commit correspond to the layer and checked-out revision in
  this workspace, rather than a similarly named recipe or unrelated branch.
- The resulting recipe version satisfies all relevant fixed-version
  requirements.
- The cherry-pick applies without conflict and does not include unrelated
  changes.
- The package can be built.

If history cannot be inspected, the recipe or branch cannot be identified
unambiguously, no suitable commit exists, or the change fails validation, do
not guess or silently skip verification. If the approved strategy is
infeasible before execution, propose a replacement for human review; do not
switch strategies in the current run.

### 2. Advance the layer to an acceptable stable upstream revision

When the evaluated plan selects a layer update, move the layer to the identified
stable upstream point to provide the required package versions with acceptable
product-wide side effects. Assessment requires an AI agent because the layer
revision may be expressed through different project mechanisms, including
bitbake-setup, kas configuration, Git submodules, or other
repository-specific declarations.

During evaluation, the agent must inspect the product's actual layer-revision
mechanism, compare the current and proposed stable revisions, and report the
resulting changes that are relevant to the product. Its assessment must cover
at least:

- Whether every affected recipe reaches its required fixed version.
- Other recipe, layer, configuration, or dependency changes introduced by the
  revision update.
- Compatibility and build risks for the configured product.
- The exact files and revision references that would change.

Execute the update only when the proposed revision is identifiable and the
side-effects assessment passes the configured acceptance criteria. The
patcher must validate the changed revision references and build the affected
recipes; product-level validation should be run where available. If the agent
cannot establish the revision mechanism or provide sufficient evidence, or if
the side effects are unacceptable, exclude this option from the plan and use
the recipe-specific alternatives instead of applying a speculative layer-wide
update.

### 3. Create a product-owned recipe upgrade

For any requirement left uncovered by the selected upstream options, use the
package-upgrade strategy only when the evaluated plan determines that no suitable
upstream commit or acceptable layer revision will provide the required version.
Create a recipe definition for the desired package version in the product
branch. This is a local maintenance commitment: record why the narrower
upstream options were not viable and make the ownership and follow-up burden
visible in the patch result.

The implementation can use the configured build workspace and existing
`BitbakeDevtool` adapter, but will need an explicit upgrade operation; the
current adapter exposes `modify`, `finish`, and build operations, not the
complete upgrade flow. A typical interaction is to run `devtool upgrade` for
the recipe and target version, inspect the generated workspace changes, then
finish the result into the product layer. Treat generated changes as
untrusted until reviewed: constrain and inspect changed paths before committing
so the operation cannot accidentally modify unrelated recipes.

The upgrade must preserve and verify recipe metadata required by the product,
including source checksums, licensing, dependencies, patches, and relevant
configuration. Add the appropriate CVE metadata to the resulting recipe so
that the addressed vulnerabilities are marked as patched when the product
SBOM is generated. A version bump alone is not sufficient evidence that the
vulnerabilities will be reported as fixed.

For example, the recipe metadata should declare each addressed CVE using the
`CVE_STATUS` syntax supported by the product's OpenEmbedded release, with a
status/reason that identifies the fixed version. Do not hard-code a metadata
form based only on this concept: check the repository's layer conventions and
OE release, then test the resulting interpretation with the same SBOM/CVE
scanner used by the product.

Build and validate the upgraded recipe, regenerate or inspect the SBOM, and
confirm that the affected vulnerabilities are marked as patched. If the
generated recipe is incomplete, the build fails, or the SBOM does not reflect
the CVE metadata, report failure rather than treating `devtool` completion as
success.

## Writable-layer review and repin lifecycle

The cherry-pick strategy has two reviewable changes with different lifecycles:
the layer-repository change, and the product change that pins that layer. The
product may initially pin the feature-branch commit so it can build and review
the proposed fix. Once the layer PR is merged, update the product pin to the
commit that actually landed, then rerun validation. Do not treat publishing a
layer branch and editing a product setup file as completion of this workflow.

### Remote discovery and review

The downstream branch uses `PATCH_BRANCH_PREFIX` and a deterministic digest
of the product origin URL and branch, downstream target, layer, and approved
recipe action and requirements. The same configured product origin URL is
therefore required across workspaces. No downstream review state is stored
locally; the existing product PR ordering state remains separate.

The strategy validates and pushes the downstream branch without overwriting
one, verifies its remote head, and opens a downstream PR. It pins the proposed
commit on the product branch. When that task reaches its place in the product
PR order, the product PR opens as a draft while the downstream PR is open.
Draft status alone does not prevent merging: repository policy and reviewers
must enforce the dependency.

The revision patcher discovers and continues an existing proposal before
planning new work. It returns an in-memory publication dependency and readiness
to the workflow; downstream-specific discovery and cleanup stay within the
revision patcher. Resumed product branches are published with remote-head guards.

Keep the downstream source branch after merging; automatic branch deletion
must be disabled because a fresh workspace may need the source commit to
repin the product. Once the updated product PR is published and validated,
the workflow deletes the downstream branch using a lease on its verified head.
It retains the branch and reports an error if it cannot prove that recovery
will remain possible.

On retry the strategy discovers the deterministic branch and PR history,
checks the exact source and target, proposal head and approved commit patch,
and validates the product pin. A published branch without a PR can be
validated again and proposed. Closed, ambiguous, changed or unverifiable
proposals require manual resolution; unpublished work cannot be reconstructed
from remote evidence. If the source commit is unavailable after branch
deletion, recovery is allowed only when the product already pins the landed
commit and that commit's single-parent patch matches the approved change.
Git patch identity can reject an otherwise valid cherry-pick when its context
differs; this is a conservative manual-resolution outcome.

After a downstream merge, the PR backend supplies the landed commit, which
may differ from the proposed commit after squash or rebase. The strategy
checks that commit and the original base are on the target branch, repins the
product, and repeats recipe validation. The staging image must also build
before the ordered product PR is marked ready.

Only one selected revision action per layer task is supported. The setup
adapters update the immutable revision (`rev`, `commit`, or gitlink) but not
the URL. The declared URL must already match the writable downstream `origin`;
distinct upstream and downstream URLs are not modeled.

## Design feedback and constraints

The strategy pattern fits because these alternatives have distinct discovery,
prerequisite, mutation, and validation workflows. Its main risk here is
pretending they are interchangeable one-requirement-at-a-time algorithms:
layer updates can cover several recipes and can make recipe actions redundant.
Keep that cross-strategy coverage decision in the planner, not in whichever
strategy happens to run first.

The strategies also have materially different dependencies and side effects.
Avoid a universal base class that accumulates Git, BitBake, devtool, agent, and
workspace operations. Depend on narrow adapters in each concrete strategy,
and share an adapter only when the operation and lifecycle are genuinely the
same. Likewise, keep unavailable/configuration errors distinct from failed
execution so a disabled or unsafe option is not mistaken for a failed attempt.

The task model provides the layer boundary: a `LayerRemediationTask` represents
exactly one upstream layer, and every package in `task.packages` must be
supplied by that layer. The planner can therefore evaluate one layer's package
requirements and use that task's layer identity and configuration throughout.
Maintain this invariant when creating layer tasks. Strategies use the task's
layer identity; they do not resolve or infer a separate layer for each recipe
or reuse another layer's revision/downstream repository settings.

## Execution and failure behavior

- Follow the evaluated plan, honoring the least-impact preference while
  avoiding changes made redundant by a selected layer update.
- Persist the plan and execution outcomes in task state, including candidates
  considered, selected strategy per requirement, disabled/unavailable
  strategies and reasons, source commit IDs, per-layer downstream repository pins, validation
  commands,
  and build/SBOM outcomes.
- Do not combine a failed strategy's partial changes with a later strategy.
  Reset only task-owned changes in the isolated feature workspace, preserving
  unrelated user or workspace state, before escalating.
- Keep each attempt's outcome and reason for escalation available for review.
  Do not hide conflicts, missing history, uncertain recipe identity, agent
  uncertainty, build failures, or SBOM discrepancies behind a success result.
- Never infer that a CVE is fixed solely from a version string. Verify the
  fixed-version requirement and the generated SBOM outcome.
- Keep all accepted changes on the task feature branch so normal review,
  integration, and staging validation continue to apply.

Prefer disposable or separately managed checkouts for upstream and downstream repository
inspection. Before every mutation, verify the repository root, current
revision, clean state, and target remote. After a failed cherry-pick, do not
continue with a conflicted index; record the conflict and restore only the
task-owned downstream repository/worktree to its pre-attempt state using a safe, scoped recovery
operation.

## Completion criteria

The revision patcher is complete when focused tests demonstrate that it:

- Evaluates only approved strategies without mutating the workspace and
  proposes the next enabled strategy for human review without executing it.
- Reconsiders `PatcherBase` and shared `CodePatcher` responsibilities, keeping
  only useful common contracts/helpers and preserving existing patcher
  behavior.
- Honors strategy configuration, excludes disabled strategies, and rejects
  invalid selections or missing cherry-pick downstream repository prerequisites explicitly.
- Loads nested strategy configuration from JSON and validates its types,
  defaults, and cross-field requirements.
- Evaluates all affected recipes under the approved strategy before changing
  the feature branch, and produces a plan that avoids redundant recipe changes
  when that strategy is a layer update.
- Selects the existing upstream single-recipe commit when it is a valid,
  unambiguous fix, publishes the cherry-pick to the configured downstream repository,
  and pins that downstream repository revision in the feature branch.
- Refuses unsafe downstream repository operations, including a dirty checkout, unexpected base,
  unconfigured remote, non-immutable layer pin, or unrelated recipe changes.
- On missing, ambiguous, conflicting, invalid, or failed candidates, proposes
  the next enabled strategy and requests human approval.
- Requests an agent assessment during evaluation before any full layer revision
  update and applies only an update that passes the side-effect and validation
  gates.
- Uses the package-upgrade strategy only as a last resort, adds the necessary CVE
  metadata, and verifies the build and SBOM result.
- Preserves branch isolation, reports failures explicitly, and never reports
  success when the package version or SBOM does not meet the task requirements.
