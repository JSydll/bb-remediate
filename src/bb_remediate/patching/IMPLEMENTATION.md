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
  version-bump commit through the configured layer fork.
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
approved strategy first. If it has no viable candidate, check subsequent
enabled strategies in priority order without applying them. When one has a
viable candidate, update the remediation record on a fresh assessment feature
branch, publish it for human review, and stop the current patch run. Never
execute that replacement until its assessment is approved. An execution
failure is recorded with any partial state; it does not itself authorize a
different strategy. A strategy must not claim success based only on its own
command completing.

## Strategy configuration

`patching.strategies` is a list of strategy names declared by the workflow
schema. If omitted, all schema-supported strategies are available; if set,
only listed strategies are enabled. Select the initial strategy
deterministically from the fixed-version information and priority order above,
skipping disabled strategies and strategies whose required fork is missing.
Record the selected strategy and rationale for review. The approved record,
rather than the enabled-strategy list, determines which strategy the patcher
may execute.

The cherry-pick sub-strategy additionally requires downstream-fork
configuration for the specific upstream layer being changed: a writable,
durable fork remote. A product commonly uses several upstream layers, so any
fork override must be keyed by the layer's identity. Do not duplicate values
that can be reliably read from the product's existing layer setup, such as the
layer's upstream URL, current revision, or the path to its setup declaration.
The product setup remains authoritative for those values. If a fork URL is
needed, it is new configuration and may be supplied as a per-layer override.
If the fork is not configured for a layer or the strategy is disabled, mark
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
      fork_url: ssh://git.example.com/team/meta-networking.git
    meta-oe:
      enabled: [recipe_version_update_cherrypick]
      fork_url: ssh://git.example.com/team/meta-openembedded.git
```

The example shows the supported YAML shape. A layer's optional `enabled` list
overrides the global selection for that layer. The
product setup already identifies each layer's upstream URL, selected revision,
and where that layer is declared; do not repeat these in patching config.
`fork_url` is shown because it identifies a new downstream destination, not
information already owned by the product setup. In implementation, first
resolve a recipe's layer from the prepared BitBake environment (for example,
the output of `bitbake-layers show-layers`) and map that canonical layer
identity to its existing setup entry. Update that entry through the project's
setup mechanism, preserving unrelated setup values.

Prefer typed nested configuration objects (for example, `PatchingConfig` with
package and layer settings, plus a mapping of upstream-layer strategy
overrides) over scattered booleans on `WorkflowConfig`. Parse nested JSON into
those types in `load_config`, and validate cross-field requirements before
creating workspaces. Define how unknown layer identities are handled; do not
silently apply one layer's fork configuration to another.

The global layer strategy settings are defaults for availability, not shared
layer state. Allow per-layer overrides for enabling strategies and for
strategy-specific inputs such as a candidate stable branch or revision policy.
Fork destinations are layer-scoped; base revisions and setup entries should
be discovered from the product setup and current workspace instead of copied
into config. For example, `meta-networking` may allow stable revision updates
but prohibit cherry-picks, while `meta-oe` allows cherry-picks against its own
configured fork. A missing per-layer override should follow a documented
default; it must not cause one layer's configuration to be reused for another.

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
as `recipe_version_update_cherrypick disabled` or `fork URL missing`, then
evaluate the next enabled strategy. Any viable replacement requires a new
human review.

## Evaluation before execution

Before changing the feature branch, evaluate the approved strategy for every
affected upstream layer, grouping recipe requirements by the layer that
provides their recipes. A layer revision can update several affected recipes
within that layer at once. If the approved strategy has no viable candidate,
evaluate subsequent enabled strategies in priority order without applying
them; a viable replacement is an assessment update for human review, not
permission to continue patching. Do not assume a single upstream revision or
downstream fork applies across all upstream layers.

The evaluation should:

- Enumerate the affected recipes and their required fixed versions.
- Identify candidates for the approved strategy and determine their recipe
  coverage.
- If no complete candidate plan exists, evaluate the next enabled strategy in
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
that every planned revision/fork operation uses that layer's own base and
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

This strategy requires a configured downstream fork for the specific
non-product layer containing the recipe. A product with multiple community
layers may therefore use this strategy for one layer and disable it for
another; each fork starts from and tracks its own layer revision.
When exactly one suitable upstream change is identified, apply it to the
downstream fork's branch based on the exact layer revision used by the
workspace, publish it to the configured durable remote, and update the
project's layer setup on the feature branch to pin that fork revision. The
fork-based commit must remain scoped to the recipe change. This reuses the
upstream fix without advancing the product to an unrelated upstream layer
revision, while ensuring the result is reproducible and reviewable.

Do not treat a cherry-pick made only in the workspace's local layer checkout as
a completed strategy: it will be lost when the layer is fetched again and
cannot be reproduced by CI or other users. If the configured fork is not
writable, cannot be based on the checked-out revision, or cannot be pinned by
the project's layer setup, this strategy is unavailable and must be excluded
from the plan.

A practical execution sequence is:

1. Read the checked-out layer commit and configured upstream URL; confirm the
   candidate change is reachable from that upstream and applies to this exact
   base.
2. In a separate fork checkout, fetch the upstream commit and fork branch.
   Create a remediation branch from the fork branch only if it is based on the
   exact checked-out layer commit; otherwise create the branch from that
   checked-out commit and publish it to the fork.
3. Cherry-pick the identified upstream commit, then verify the branch contains
   only the expected recipe change relative to its base.
4. Push the result to the configured fork remote. Record the fork URL, branch,
   base commit, cherry-picked commit, and resulting commit ID.
5. Resolve the affected layer's declaration in the existing product setup
   from its canonical layer identity. Change only that declaration to point
   to the fork and pin the resulting commit (or an immutable tag resolving to
   it). Do not add a duplicate setup path or upstream URL to strategy config,
   and do not use a floating branch name as the reproducible layer revision.
6. Re-run layer setup, verify the checked-out layer commit equals the recorded
   fork commit, confirm the recipe version, and build the affected recipe.

For a kas-style setup, the intended result is conceptually an override of the
target layer's URL and `ref` to that layer's fork and immutable commit. For a
submodule-based setup, it is conceptually changing the target submodule URL if
required and updating its gitlink to that layer's fork commit. These are
examples of the desired invariant, not universal edit instructions: the
implementation must identify the exact layer entry and safely modify the
actual setup mechanism, or decline the strategy.

The existing Git adapter has branch, cherry-pick, and push primitives, but the
workflow still needs an explicit model for the fork checkout/remote, fetching
the upstream commit, checking its base, and pinning the resulting layer
revision. Keep the fork operation isolated from the product repository and
never push to a remote inferred from the current checkout without validating it
against the configured fork.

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
or reuse another layer's revision/fork settings.

## Execution and failure behavior

- Follow the evaluated plan, honoring the least-impact preference while
  avoiding changes made redundant by a selected layer update.
- Persist the plan and execution outcomes in task state, including candidates
  considered, selected strategy per requirement, disabled/unavailable
  strategies and reasons, source commit IDs, per-layer fork pins, validation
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

Prefer disposable or separately managed checkouts for upstream and fork
inspection. Before every mutation, verify the repository root, current
revision, clean state, and target remote. After a failed cherry-pick, do not
continue with a conflicted index; record the conflict and restore only the
task-owned fork/worktree to its pre-attempt state using a safe, scoped recovery
operation.

## Completion criteria

The revision patcher is complete when focused tests demonstrate that it:

- Evaluates only approved strategies without mutating the workspace, checks
  subsequent strategies in priority order when no complete candidate exists,
  and publishes a viable replacement for human review without executing it.
- Reconsiders `PatcherBase` and shared `CodePatcher` responsibilities, keeping
  only useful common contracts/helpers and preserving existing patcher
  behavior.
- Honors strategy configuration, excludes disabled strategies, and rejects
  invalid selections or missing cherry-pick fork prerequisites explicitly.
- Loads nested strategy configuration from JSON and validates its types,
  defaults, and cross-field requirements.
- Evaluates all affected recipes under the approved strategy before changing
  the feature branch, and produces a plan that avoids redundant recipe changes
  when that strategy is a layer update.
- Selects the existing upstream single-recipe commit when it is a valid,
  unambiguous fix, publishes the cherry-pick to the configured downstream fork,
  and pins that fork revision in the feature branch.
- Refuses unsafe fork operations, including a dirty checkout, unexpected base,
  unconfigured remote, non-immutable layer pin, or unrelated recipe changes.
- On missing, ambiguous, conflicting, or invalid candidates, evaluates the
  next enabled strategy without applying it and requests human approval for
  any viable replacement.
- Requests an agent assessment during evaluation before any full layer revision
  update and applies only an update that passes the side-effect and validation
  gates.
- Uses the package-upgrade strategy only as a last resort, adds the necessary CVE
  metadata, and verifies the build and SBOM result.
- Preserves branch isolation, reports failures explicitly, and never reports
  success when the package version or SBOM does not meet the task requirements.
