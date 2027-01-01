# Design

## Principles

- **Determinism:** static code for well-defined steps; AI only where context is needed.
- **Reuse:** build on VulnScout, Yocto Security Tools, `devtool`, Git and PR review.
- **Developer-centricity:** no custom UI; everything is branches, files and PRs.
- **Separation of concerns:** vulnerability processing is decoupled from the Yocto build.
- **Human-in-the-loop:** proposals and implementations are both reviewed.

## Workflow

```mermaid
flowchart LR
  SBOM --> A[Assessment] --> AR[Assessment PRs] -->|merge = approve| P[Patching]
  P --> F[Feature branches] --> S[Staging build] --> PR[Patch PRs]
```

1. **Assessment:** one task per package with unhandled findings. VulnScout
   assesses each CVE; the result is a remediation record on an assessment
   branch. Findings with fixed versions are then grouped by upstream layer.
   A read-only history pass produces deterministic fix candidates, strategy
   reconciliation and a separate layer audit record.
2. **Patching:** tasks are rebuilt from approved records and Git state, layer
   revisions first, then prioritized packages. Each task runs in an isolated
   workspace on a feature branch.
3. **Integration:** finished branches are applied to the staging branch in
   priority order; package and image builds must pass before a PR opens.

## Architecture overview

```mermaid
flowchart TB
  CLI["<b>CLI</b><br/>entry point, composition root"] --> REM["<b>Remediator</b><br/>orchestrates both stages"]
  CFG[/"<b>Workflow config</b><br/>validated YAML"/] -.-> REM
  REM --> TASKS["<b>Tasks</b><br/>package and layer work units"]
  REM --> WS["<b>Workspaces</b><br/>isolated checkouts, branches, staging"]
  REM --> PRB["PR backend"]

  subgraph ASM["Assessment stage"]
    AE["<b>Assessment engine</b><br/>assess findings per package"]
    LA["<b>Layer assessor</b><br/>find upstream layer fixes"]
    AE --> LA
  end
  REC[("<b>Remediation records</b><br/>reviewed via PRs")]
  REM --> AE
  AE --> REC
  VS["VulnScout"]
  AE --> VS
  LA -.-> AG

  subgraph PAT["Patching stage"]
    PE["<b>Patch engine</b><br/>route record to patcher"]
    RP["<b>Revision patcher</b><br/>layer and package strategies"]
    OP["<b>Upstream patcher</b><br/>backport existing fixes"]
    CP["<b>Code patcher</b><br/>AI-assisted custom patch"]
    PE --> RP
    PE --> OP
    PE --> CP
  end
  REM --> PE
  REC -->|approved on main| PE
  YST["Yocto Security Tools"]
  AG["AI agent"]
  BB["BitBake / devtool"]
  OP --> YST
  CP --> AG
  RP --> BB
  CP --> BB

  GIT["Git"]
  WS --> GIT
  LA --> GIT
  WS --> BB

  classDef ext fill:#fff3e0,stroke:#e65100,stroke-dasharray:4 3;
  classDef key fill:#e3f2fd,stroke:#0d47a1,stroke-width:4px;
  class AG,BB,GIT,PRB ext;
  class VS,YST key;
```

Orange dashed boxes are external tools wrapped by adapters; the bold blue
boxes (VulnScout, Yocto Security Tools) are the key external dependencies.

## Patch priority

Patch order is derived from the `severity` in the remediation records:

1. A package task ranks by its most severe record:
   `CRITICAL` > `HIGH` > `MEDIUM` > `LOW` > `NEGLIGIBLE`. Missing or unknown
   severities rank last.
2. A layer task ranks by the most severe package task among its recipes.
3. Ties break by name (case-insensitive). At equal rank, layer tasks come
   before package tasks, since layer revisions must be applied first.

The resulting order is the integration order and the PR order.

## Branching strategy

All branches are created from `main` and use fixed prefixes, so state can be
rebuilt from Git alone.

| Branch | Purpose |
| --- | --- |
| `bb-remediate/assessment/<package>` | Records for one package |
| `bb-remediate/assessment/layer/<layer>` | Layer revision assessment |
| `bb-remediate/assessment/strategy/<...>` | Replacement strategy proposal when the approved one is unavailable |
| `bb-remediate/patch/<package>` | Patch for one package |
| `bb-remediate/patch/layer/<layer>` | Layer revision patch |
| `bb-remediate/staging` (configurable) | Throwaway integration branch |

Rules:

- **Assessment branches are independent.** Their PRs may all be open at once.
- **Patch branches are pushed immediately** but only the next PR in priority
  order is opened. The following branch stays pending and resumable.
- **Staging is recreated from `main` on every `patch` run.** Finished patch
  branches are cherry-picked onto it in priority order, then the package and
  image builds must pass. Staging is never merged or reviewed itself; it only
  proves that the sequence builds.
- **Before its PR opens,** a pending branch is rebased onto the updated `main`
  and retested.
- **After merge,** the branch is deleted. A PR closed without merge is skipped.
- **New higher-priority work** waits for the open PR, then goes ahead of
  remaining pending branches.
- Only remote branches count; local-only branches are ignored.

## Parallelization

Both stages parallelize across packages, never within one, and in both cases
the unit of isolation is a private working environment.

### Assessment: VulnScout and layer workers

A bounded pool of containerized VulnScout workers (`max_workers`). Each
package leases one worker and its CVEs run serially in one invocation.
Workers have a private cache and SQLite DB, are never shared, and return to
the pool on success or failure. Layer histories are assessed concurrently with
the same worker limit after package assessment completes.

Layer assessment synchronizes every active external checkout to its validated
product pin. It searches `base..tip` using CVE/alias message, diff, patch-name
and version-bump evidence. Tip version and deterministic impact facts cover
full-layer updates. A candidate is cherry-pickable only when the pinned
revision is its ancestor and it is contained by the selected upstream branch.
The optional agent advisor can annotate or downgrade that evidence, but cannot
introduce commit IDs.

### Patching: workspaces

Each entry in `workspace_roots` is a full checkout with its own sourced
BitBake environment and build directory. The first root is the integration
workspace (staging, image build); the others run task patches and builds.
With a single root it serves both roles.

- A task is assigned to a workspace by a stable hash of its name, so a retry
  lands in the same workspace and finds its branch.
- Workspaces run concurrently; tasks sharing one run serially.
- Revision patching keeps planning and execution state per call; its result
  carries the plan and outcomes without sharing them between workspace tasks.
- Patching is parallel, **integration is not**: results wait until all
  higher-priority tasks have been integrated.

Considerations:

- Every workspace needs its own build dir and a (shared) sstate/download
  cache to keep builds affordable. Disk and CPU are the practical limit.
- Workspaces must be clean before patching. If reassessment is required, the
  unpublished patch branch and its changes are discarded before publishing
  the review; ignored build artifacts are preserved.
- Hash assignment can load workspaces unevenly.
- Parallel patches are built against `main`, not against each other; only
  staging verifies the combination.

## Components

| Package | Role |
| --- | --- |
| `cli`, `remediator` | Entry points and orchestration of both stages |
| `workflow_config` | Typed config loaded from schema-validated YAML |
| `tasks` | Package and layer task models and factories (visitor-based) |
| `assessment` | `AssessmentEngine`, `LayerAssessor`, remediation record persistence |
| `patching` | `PatchEngine`, scheduler, revision and code patchers, strategies |
| `workspace`, `workspace_manager` | Isolated workspaces, branches, staging, cleanup |
| `adapters` | Git, BitBake, devtool, VulnScout, Yocto Security Tools, AI agents, PR backend |

Collaborators are injected in `cli._create_remediator`, the single
composition root.

### Adapters

| Adapter | Wraps |
| --- | --- |
| `vulnscout` | Containerized VulnScout; pool of workers, one private cache/DB each |
| `yocto_security_tools` | Upstream patch search/backport behind an abstract patcher |
| `agents` | `codex` / `aider` CLIs, optional read-only layer evidence advisor |
| `upstream` | Read-only tracked-tip, recipe fix-candidate and layer-impact inspection |
| `pullrequest_backend` | PR creation (`github` via `gh`) |
| `git_client`, `bitbake`, `bitbake_devtool` | Subprocess wrappers |

### Patching

`PatchEngine` routes a record to the patcher for its approved strategy:

- `RevisionPatcher` with `RecipeCherryPickStrategy`, `LayerRevisionUpdateStrategy`, `PackageUpgradeStrategy`
- `OpenEmbeddedPatcher` for upstream backports
- `CodePatcher` for AI-assisted custom patches

Strategies evaluate without mutating, then execute a chosen candidate.
Success is never claimed from a command exit alone.

#### Revision patcher

The revision patcher groups approved fixed-version requirements by upstream
layer and plans coverage using only approved strategies. A failed or
unavailable strategy proposes the next enabled option in an assessment PR;
no alternative is executed without approval. Changed fixed-version evidence
also updates the existing record for renewed review. Review branches start
from current remote main and do not include partial patch workspace changes.

Patchers return proposed record edits without changing approved records. The
record's Git commit is retained for the run; an edit is published only if the
entire record still matches that commit on remote main. Changed, missing, or
ambiguous records require manual resolution. An open assessment blocks the
affected package and layer patch work. A pushed reassessment branch without a
PR is checked and resumed when safe; closed, unmerged branches are left for
manual resolution. Pending patch branches are checked against current approved
records before reuse and before opening a PR.

## Remediation record

One YAML file per vulnerability and package, validated by
`schema/remediation.package-record.yaml`: vulnerability, recipe, layer,
current and first fixed version, summary, affected sources, rationale, threat
model context, strategy, severity, assessment status
(`affected`, `not_affected`, `under_investigation`).

A finding is pending while it is in the SBOM; merged records are the source of
truth for completed work.

Every layer task with revision-eligible findings also gets one YAML file
validated by `schema/remediation.layer-record.yaml`. It records the product
pin, tracked tip, rationale, deterministic side effects and covered findings.
The record is retained even for partial or no-fix outcomes, so the independent
layer assessment PR documents why a full revision was or was not recommended.

## State and recovery

Git is authoritative. Only remote branches count. Branches, PRs and records
decide whether work resumes, waits or is cleaned up; completed branches and
workspaces are removed automatically.

## Quality attributes

- **Resumability:** interrupted runs continue from Git state.
- **Reviewability:** every change arrives as a PR with rationale and provenance.
- **Testability:** adapters are replaceable; engines run against mocks.
- **Isolation:** one workspace per task; VulnScout workers never share a database.
- **Portability:** no Git host specific features in the workflow logic.
- **Security:** credentials come from the environment only; remote providers need HTTPS.

## Constraints

- One affected layer and recipe per vulnerability; recipe names unique across layers.
- Requires an existing SBOM, Yocto build environment and Docker.
- Product tests must provide the real verification.
- Patch PRs merge in the order opened; assessment PRs are independent.
