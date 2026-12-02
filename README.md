# bb_remediate

A workflow-as-code implementation for automated vulnerability remediation in
bitbake-based embedded Linux projects.

> 💡Making cyber resilience as easy as possible.

`bb_remediate` connects established vulnerability and Yocto tools to a
human-reviewed remediation workflow for BitBake-based embedded Linux projects.
It aims to keep deterministic workflow operations in ordinary Python and uses
agents only for context-dependent assessment and patching.

TODO: ADD DIAGRAM HERE

The workflow does not replace product-specific integration or system tests.

In a nutshell, `bb_remediate`

- defines a remediation record format to be reviewed in a regular pull request flow, 
- creates package-scoped working branches,
- runs the assessment and patching tools,
- maintains an integration branch close to the current main branch, and
- opens pull request for human review of remediation and patch proposals.

The workflow is split into two stages: the **assessment** stage puts the 
generic findings from an SBOM into the context of the specific product and 
proposes remediation strategies.
Only for human-approved strategies, the **patching** stage then performs the 
actual metadata or code changes and runs per-package and integration builds.

> ⚠️ As the actual verification of patches remains specific to the product. 
The implemented workflow assumes and requires existing integration and system 
tests to be useful in productive scenarios.

## Core principles

- _Determinism/reproducibility_: Use static code for well-defined parts of the workflow, only use AI-augmentation for dynamic parts.
- _Reuse_: Leverage established software engineering processes - they already solved common problems.
- _Developer-centricity_: Keep the process close to how developers are used to work, avoid custom UIs/tools.
- _Separation of concerns_: Separate the vulnerability processing from the Yocto build, also allowing to re-run it without rebuild.
- _Human-in-the-loop_: Gate both proposed and implemented changes by human review.

## Reused components

Most notably, `bb_remediate` leverages

- [VulnScout](https://github.com/savoirfairelinux/vulnscout) in the **assessment stage**: 
  process the SBOM, determine applicability and risk of individual CVEs and propose a remediation strategy.
- [Yocto Security Tools](https://github.com/Ericsson/yocto-security-tools) in the **patching stage**: 
  scan for upstream patches, apply them to the Yocto metadata and smoketest the result (using devtool).

## Usage

Install the package to add the `bb-remediate` command to the Python
environment's scripts directory:

```bash
python -m pip install .
bb-remediate --help
```

The command accepts `assess`, `patch`, or `run` and requires a JSON workflow
configuration.

## WORK IN PROGRESS

- Actual integration testing with a real project!
- SBOM import and remediation task creation
  - Identifying pending and accepted remediation records
- Revision patcher implementation
  - Checkout https://docs.yoctoproject.org/dev//ref-manual/release-process.html#stable-point-release-upgrades and https://docs.yoctoproject.org/dev/dev-manual/upgrading-recipes.html for existing upstream tooling!
- Code patcher extension: Letting it run ptest
- Check if PatcherBase still needed
- PR backends for GitHub, GitLab, ADO, ...
- Patch strategy definition (e.g. skipping layer/recipe upgrades)
- Schema validation for WorkflowConfig
- Cleanup and refactoring

## Contributions

Feedback and code contributions are highly welcome! Please open an issue or a pull request.