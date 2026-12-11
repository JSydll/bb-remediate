# Scope

## Problem

Yocto products accumulate CVE findings in their SBOM faster than teams can
triage and fix them. Generic scanner output lacks product context, and fixes
(recipe bumps, layer updates, backports) are repetitive but risky.

## What the tool does

- Reads the product SBOM (SPDX) and groups unhandled findings per package.
- **Assess:** puts each finding into product context (via VulnScout) and
  records status, rationale and a proposed remediation strategy as a
  schema-validated YAML *remediation record*.
- **Patch:** for human-approved records, prepares fixes on isolated feature
  branches, builds them per package, and integrates them on a staging branch
  with an image build.
- Opens pull requests so humans review both assessments and patches.
- Resumes from Git state (branches, PRs, merged records); no separate state store.

## Aspects covered

| Aspect | Covered by |
| --- | --- |
| Applicability and risk | Assessment stage |
| Fix selection | Strategy per record (recipe cherry-pick, layer revision, package upgrade, upstream backport, custom patch) |
| Application of fixes | Patching stage, via `devtool` and Yocto Security Tools |
| Build validation | Per-package and staging image builds |
| Review and approval | Regular PRs on the Git host |
| Ordering and recovery | Prioritized patch queue, resumable branches |

## What it does not do

- Replace product integration or system tests. Patch verification beyond
  builds remains product-specific.
- Merge anything on its own. Every record and patch needs human approval.
- Run a SBOM scanner or build the initial SBOM.
- Provide a UI, service or database.
- Support several layers or recipes per vulnerability, or duplicate recipe
  names across layers.
- Rely on features specific to one Git host (see [Decisions](decisions.md)).
