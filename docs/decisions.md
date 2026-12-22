# Decisions

## Records in Git, merge = approval
Records are files reviewed via normal PRs. **Rejected:** database or web UI
(extra infrastructure, bypasses developer workflow).
*Limitation:* review latency gates patching.

## Git as the only state store
No retry mode or state DB; branches, PRs and records are re-read each run.
**Rejected:** local job database (drifts from reality, not shareable in CI).
*Limitation:* conflicting branch/record state is skipped and needs manual resolution.
Only remote branches are authoritative; local-only branches are ignored.

## Two stages with an approval gate
Assessment proposes, patching executes only approved strategies. A strategy
that turns out unavailable yields a replacement proposal for review, not a
silent fallback. **Rejected:** automatic fallback chain (unreviewed changes).

## Least-impact strategy order
Recipe cherry-pick, then layer revision, then package upgrade; with no known
fix, upstream backport, then custom patch. Smaller product impact first;
product-owned recipes are a last resort.

## Fixed-version evidence
VulnScout provides the initial evidence; missing or invalid evidence means
"no known fix". Patcher reassessment updates the existing record for renewed
review instead of creating a parallel proposal. Target-specific OSV fixed
events take precedence over CVE-level NVD constraints; NVD uncertainty is
retained for reviewers. A reviewer may change or supply a version during
the initial review.

## VulnScout as container with a worker pool
Pinned image, private cache and DB per worker; CVEs of one package run
serially, packages in parallel. **Rejected:** Python library or shared
instance (version coupling, SQLite contention).

## Python workflow, agents at the edges
Orchestration is plain code; agents only assess and write code patches
through a swappable CLI adapter (`codex`, `aider`). **Rejected:** agent-driven
orchestration (non-deterministic, hard to resume).

## Strict ordered patch PRs
Branches are pushed immediately, but only the next PR is opened. After the
predecessor merges, the branch is rebased onto `main` and retested. Closed
unmerged PRs are skipped. New higher-priority work goes first once the open PR
resolves. **Rejected:** all PRs at once (merge conflicts, stale builds).
Assessment PRs are independent and may all open at once.

## Sequential patch PRs, severity first
Each fix may interact with others (shared layers, dependencies), so merging
in parallel would make failures hard to attribute. Sequencing keeps every PR
tested on top of the real `main` and puts the most severe fix first.
**Rejected:** merge-queue style batching (hides which patch broke the build).
*Limitation:* throughput is bounded by review speed.

## Throwaway staging branch
Staging is rebuilt from `main` each run instead of being kept and repaired.
Derived state cannot drift from Git. **Rejected:** long-lived integration
branch (accumulates stale or unmerged changes).

## VulnScout worker pool for assessment
Assessments are independent and slow, so they run in parallel. One worker per
package keeps the CVEs of a package consistent in a single serial run; one DB
per worker avoids SQLite write contention. **Rejected:** one shared instance
(locking), one container per CVE (startup cost, fragmented history).
*Limitation:* history lives in private worker caches; aggregation is a
serial export/import.

## Workspaces for patching
Parallel builds cannot share one BitBake build dir or checkout, so each
worker gets a full workspace. Stable hash assignment makes retries resume the
right branch without extra state. **Rejected:** `git worktree` over one build
dir (BitBake locks and shared `tmp/`), dynamic assignment (retries lose their
branch). *Limitations:* uneven load, disk cost, and integration stays serial
by design.

## No host-specific features
Target projects may use other Git hosting, so only plain Git plus a small PR
backend interface is used. GitHub is the only backend today.

## Identity assumptions
Recipe names are unique across layers; each vulnerability affects one layer
and recipe. Simplifies records and branch naming; revisit if monorepos need it.

## Downstream-based cherry-pick
Cherry-picking requires a writable downstream repository per layer so the layer revision stays
reproducible. **Rejected:** local-only cherry-picks.
