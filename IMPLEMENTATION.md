# Implementation concept

## Overall description of desired behavior

`bb-remediate` is a product-scoped remediation workflow for Yocto projects.
A run starts from the SBOM produced for a configured product and uses that
product's context, threat model, and metadata to assess and remediate package
and layer findings.

Assessment creates package remediation tasks from unhandled SBOM findings,
selecting a patching strategy where appropriate and recording the result for
every vulnerability. Recommendations that require a layer revision are
assessed separately, including compatibility and side effects. Assessment
results are stored as records in Git on assessment branches. Opening review
PRs makes the records visible to humans, and merging those PRs approves them.
A finding remains pending while its vulnerability is still present in the
SBOM; merged records provide the source of truth for completed work.

Patching reconstructs work from approved, pending records and Git state. It
creates package tasks and, for accepted recommendations, layer revision tasks.
Layer revisions are applied before package patches. Tasks are prioritized,
prepared on resumable feature branches, and assigned to isolated build
workspaces. Completed branches are integrated onto a staging branch in strict
priority order, with package builds and staging image builds required before a
patch PR is opened. The staging/PR sequence is retained so interrupted runs can
resume and merged PRs remain in the required order.

The CLI provides assessment and patching operations, plus a combined shortcut.
Its Git-based state is authoritative: no separate retry mode is required.
Existing branches, PRs, staging state, and approved records determine whether
work resumes, waits, or can be cleaned up. Remote AI providers and external
tools are optional adapters and must receive no implicit trust or credentials
beyond the configured environment.

## To be implemented

- Finalize the remediation record schema and stable identifiers for findings,
  recipes, package versions, and layers, including handling renamed or
  versioned packages.
- Complete strategy selection during assessment. Define supported values,
  agent fallback behavior, and which strategy selects an upstream patch,
  AI-assisted code patch, or layer revision.
- Implement a revision-specific patcher and acceptance checks for approved
  layer tasks. It must apply the assessed revision and preserve a resumable,
  reviewable feature branch.
- Finish the code patcher workflow for recipe-specific and staging builds,
  including whether ptests are required, how missing ptests are handled, and
  whether image builds run per task or per batch.
- Implement and verify staging repair: on a staging build failure, an
  agent-assisted fix may be proposed and committed back to the relevant feature
  branch only after human or automated acceptance checks pass.
- Define and enforce patch PR merge order, including behavior for newly
  discovered higher-priority work while lower-priority patch PRs are already
  pending.
- Specify failure and resume semantics for concurrent tasks: how unresolvable
  failures affect other work, what diagnostic state is retained, and how retries
  select the correct branch and workspace.
- Define Git/PR state precedence, including handling disagreements between
  branch state and pull-request state and safely detecting and cleaning
  completed branches and workspaces.
- Complete CLI and configuration loading, including the assessment and patch
  command syntax, configuration-file format, and CI provision of product paths,
  SBOM input, credentials, and concurrency limits.
