# Implementation notes

This document records the intended behavior and the implementation decisions
that still need to be made. The Python interfaces are design scaffolding only:
they declare configuration, data shapes, and component responsibilities, but
do not implement workflow behavior.

## Workflow

### Assessment

1. A CLI invocation is scoped to one product configuration and obtains the
   SBOM produced by the Yocto `sbom-cve-check` workflow.
2. Before assessment, create `PackageRemediationTask`s from unhandled SBOM
   findings, grouped by recipe/package and carrying the package's containing
   layer. Resolve that layer relationship from the SBOM or BitBake source
   tree. These are assessment work units; they are not yet the
   approved-record-based package tasks used for patching.
3. Evaluate each assessment task's findings against product context and the
   threat model, using VulnScout or another configured assessment agent.
4. Only findings assessed as patchable receive per-vulnerability remediation
   records. Each record should provide enough context for human review,
   including a vulnerability summary, affected-source links, the
   recommendation rationale, threat-model relationship, current package
   version, and first package version containing the fix.
5. Records are stored in the project's configurable root-level records
   directory (default: `remediation-records`) on the assessment task's
   feature branch. An assessment PR can be opened as soon as its task is
   complete.
6. Merging the assessment PR to the configured main branch is the approval
   signal. Record contents remain in Git. A vulnerability identifier is used
   to avoid reopening a finding that has already been completed; a finding is
   pending while it is still present in the SBOM.

### Patching

1. At startup, reconstruct the staging branch from the current configured
   main branch. Inspect existing open patch branches/PRs so the staging queue
   can be resumed and completed branches can be cleaned up.
2. Separately reconstruct patching `PackageRemediationTask`s from approved,
   pending records. Each package task identifies its recipe, current version,
   and containing layer, using SBOM data or the BitBake source tree. It may
   contain multiple vulnerability records.
3. Only after the included package tasks have remediation records, derive
   `LayerRemediationTask`s. Each layer task contains its layer and the
   affected recipes with their current versions and first fixed versions
   taken from their package records. This package/version matrix is input to
   selecting a common layer revision that provides all listed fixes.
4. Run a separate layer assessment on each derived layer task. It considers
   whether the candidate layer revision is appropriate and evaluates possible
   compatibility risks and side effects across the layer. The result is a
   layer-level remediation record, distinct from the per-vulnerability
   package records, and is retained with the layer task for human review.
   Package versions cannot be incremented independently of the layer revision
   that ships them.
5. Select a remediation strategy during assessment. The patching stage routes
   package tasks to appropriate upstream or AI-assisted code patchers and
   layer tasks to a revision patcher. The strategy-selection policy and any
   agent support needed for it remain to be designed.
6. Create patch branches based directly on main. Package tasks use
   package-scoped branches for package-level changes; layer tasks use a
   layer-scoped branch for a shared revision change. Run the recipe build and
   ptests where available for every affected package in the corresponding
   task workspace(s).
7. Prioritize tasks by vulnerability severity, most critical first. For a
   layer task, priority is based on the highest severity among its package
   tasks. Collect task commits synchronously on staging in the same order
   that patch PRs must be merged to main. Existing pending PRs stay on
   staging; newly discovered work is placed after them. Resolve conflicts on
   staging and cherry-pick the resolution back to the last patch branch that
   caused the conflict.
8. Run the configured image build on staging. A patch PR requires both a
   clean package build and a clean staging image build. Patching PRs are
   separate from assessment PRs.
9. Failures that cannot be resolved, including with agent assistance, stop
   processing. Preserve intermediate results on the relevant feature branches
   so work can be resumed.

### Execution and workspaces

The CLI should expose separate assessment and patching commands plus a
combined shortcut. Resume/retry is implicit from Git state rather than a
separate user-facing mode. The workflow has a central integration workspace;
package tasks may use additional workspaces in parallel. The default is one
BitBake/build workspace. Subprocess concurrency and build-workspace
concurrency are separate limits and should both be configurable.

## Draft component responsibilities

- **`Remediator`** coordinates assessment and patching, and is the entry point
  for the separate and combined workflow operations.
- **`PackageRemediationTaskFactory`** creates package work units for both
  stages: assessment tasks from unhandled SBOM findings and patching tasks
  from approved, pending records. Only after package recommendations have
  been recorded does it aggregate eligible package tasks into layer tasks
  and derive their shared layer-revision target.
- **`AssessmentEngine`** invokes the assessment agent on assessment package
  tasks and produces per-vulnerability proposals.
- **`LayerAssessmentEngine`** separately assesses the candidate layer
  revision derived from package recommendations, including compatibility
  risks and side effects, and produces a layer remediation record.
- **`PatchEngine`** dispatches tasks to revision, upstream, or code patchers.
- **`WorkspaceManager`** owns assessment and patch branches, the integration
  workspace, staging reconstruction/collection, and task workspace
  synchronization.
- **`Bitbake` / `BitbakeDevtool`** adapt image and recipe builds, ptests, and
  devtool source/patch operations. Build and devtool operations receive the
  workspace explicitly so they can target the integration workspace or an
  appropriate package task workspace.
- **`GitClient`** adapts branch, commit, cherry-pick, synchronization, and
  status operations. Each operation receives the workspace explicitly so one
  client can operate on the integration and package-scoped workspaces.
- **`PullRequestBackend`** opens and inspects assessment/patch PRs and their
  merge state. Its operations receive the relevant workspace explicitly
  because PR operations may be associated with different workspaces.
- **`VulnScoutAgent` / Yocto Security Tools adapters** wrap the external
  assessment and patching tools rather than embedding their implementation.

The interfaces in `src/bb_remediate` are declarations only. They are intended
to make these boundaries visible before behavior is implemented.

## Provisional data and configuration shape

`WorkflowConfig` is the project-specific configuration object. Its proposed
fields include the project root, SBOM, product context and threat model,
product layer, BitBake build directory, image name, record directory,
main/staging branch names, and independent subprocess/workspace concurrency
limits. Paths and branch names should have usable defaults where appropriate
and remain configurable. The default record directory is
`remediation-records`; the default build workspace concurrency is one. The
default subprocess limit remains to be chosen.

`RemediationRecord`, `PackageRemediationTask`, and `LayerRemediationTask` are
draft data shapes, defined in `src/bb_remediate/__init__.py`, not a final
storage schema. Every package task, including assessment-stage tasks,
identifies the recipe and its containing layer, resolved from the SBOM or
BitBake source tree. It groups per-vulnerability records; each package record
includes the current package version and first fixed version. Only after
package recommendations exist is a layer task derived; it contains the
affected packages and their current versions and first-fixed versions. A
separate layer assessment evaluates a candidate revision's broader effects
and adds a `LayerRemediationRecord`, retained with the layer task for human
review. Revision patching operates on that assessed layer task, not on a
single package task.
Records remain in Git; approval is inferred from merge state, and pending
status from SBOM presence rather than a separate mutable status field. The
precise serialization format and the full record schema remain open.
Assessment tasks are created from SBOM findings before records are proposed;
patching tasks are independently reconstructed later from approved records
that remain pending.

## Design decisions

**Severity and ordering:** Contextual assessment risk shall be the priority
source, package task severity is defined as the highest vulnerability
severity in its records, layer task severity from its package tasks,
and ties are ordered by package name alphabetically.

## Decisions still required

1. **Record schema and serialization:** Settle the required record fields,
   schema/versioning, and on-disk format. The Python record type is a
   starting point only.
2. **Finding, recipe, and layer identity:** Define the stable vulnerability
   key and how SBOM package identifiers map to BitBake recipes and layers,
   including renamed or versioned packages.
3. **Strategy selection:** Define the supported strategy values, how the
   assessment agent chooses among them, and fallback/agent assistance
   behavior.
5. **PR ordering:** Decide how the tool enforces that patch PR merges follow
   staging order, and how it treats a newly discovered higher-severity task
   while lower-severity PRs are already pending.
6. **Build gates:** Define whether ptests are mandatory when present, how
   missing ptests are handled, and whether staging image builds run after
   each task or a batch.
7. **Failure and resume semantics:** Define what happens to other concurrent
   tasks after one unresolvable failure, how failed staging changes are
   retained for diagnosis, and how implicit retries choose branches and
   tasks.
8. **Git/PR state authority:** Define which source is authoritative when
   branch state and pull-request state disagree, and the rules for detecting
   pending/completed branches and cleaning completed workspaces.
9. **CLI/config loading:** Define the CLI syntax, configuration file format,
   and how CI supplies the SBOM path and product-specific paths.
