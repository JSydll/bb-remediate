# bb_remediate

A workflow-as-code implementation for automated vulnerability remediation in bitbake-based embedded Linux projects.

> 💡Cyber resilience should be easy as possible.

Given there are excellent tools for parts of the workflow in the community already, `bb_remediate` focuses on the integration of those in the software development lifecycle.
And while leveraging the power of AI agents in the assessment and patching process, all changes are enforced to be human reviewed.

In a nutshell, `bb_remediate`

- defines a remediation record format to be reviewed in a regular pull request flow, 
- creates package-scoped working branches,
- runs the assessment and patching tools,
- maintains an integration branch close to the current main branch, and
- opens pull request for human review of remediation and patch proposals.

The workflow is split into two stages: the **assessment** stage puts the generic findings from an SBOM into the context of the specific product and proposes remediation strategies.
Only for human-approved strategies, the **patching** stage then performs the actual metadata or code changes and runs per-package and integration builds.

> ⚠️ As the actual verification of patches remains specific to the product. The implemented workflow assumes and requires existing integration and system tests to be useful in productive scenarios.

## Core principles

- _Determinism/reproducibility_: Use static code for well-defined parts of the workflow, only use AI-augmentation for dynamic parts.
- _Reuse_: Leverage established software engineering processes - they already solved common problems.
- _Developer-centricity_: Keep the process close to how developers are used to work, avoid custom UIs/tools.
- _Separation of concerns_: Separate the vulnerability processing from the Yocto build, also allowing to re-run it without rebuild.
- _Human-in-the-loop_: Gate both proposed and implemented changes by human review.

## Reused components

Most notably, `bb_remediate` leverages

- [VulnScout](https://github.com/savoirfairelinux/vulnscout) in the **assessment stage**: process the SBOM, determine applicability and risk of individual CVEs and propose a remediation strategy.
- [Yocto Security Tools](https://github.com/Ericsson/yocto-security-tools) in the **patching stage**: scan for upstream patches, apply them to the Yocto metadata and smoketest the result (using devtool).

## Usage

_to be documented_

## Contributions

Feedback and code contributions are highly welcome! Please open an issue or a pull request.