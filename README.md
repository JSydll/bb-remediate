# bb_remediate

⚠️ UNRELEASED - WORK IN PROGRESS ⚠️

---

A workflow-as-code implementation for automated vulnerability remediation in
bitbake-based embedded Linux projects.

> 💡Goal: Making cyber resilience as easy as possible.

`bb_remediate` connects established vulnerability and Yocto tools to a
human-reviewed remediation workflow for BitBake-based embedded Linux projects.
It aims to keep deterministic workflow operations in ordinary Python and uses
agents only for context-dependent assessment and patching.

The workflow does not replace product-specific integration or system tests.

In a nutshell, `bb_remediate`

- defines a remediation record format to be reviewed in a regular pull request flow, 
- creates package-scoped working branches,
- runs the assessment and patching tools,
- maintains an integration branch close to the current main branch, and
- opens pull request for human review of remediation and patch proposals.

![Workflow overview](docs/img/bb-remediate_flow.jpg)

The workflow is split into two stages: the **assessment** stage puts the 
generic findings from an SBOM into the context of the specific product and 
proposes remediation strategies.
Only for human-approved strategies, the **patching** stage then performs the 
actual metadata or code changes and runs per-package and integration builds.
Remediation records are persisted and loaded as schema-validated YAML.
If a revision strategy discovers a different first fixed version, patching
stops and a new assessment PR is proposed from the latest remote main branch.
Any partial patch work remains in its workspace for inspection. Strategy
implementations report these discoveries using `FirstFixedVersionRevision`
in `StrategyEvaluation` or `StrategyOutcome`; an empty version means no
known fix, and a candidate's target version is not a first fixed version.
An existing reassessment branch is left untouched for manual resolution.

> ⚠️ The actual verification of patches remains specific to the product. 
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
- [Bitbake's devtool](https://docs.yoctoproject.org/dev/dev-manual/devtool.html) for all operations that affect the code base / metadata.

## Prerequisites and dependencies

Besides the obvious Yocto build environment and the above mentioned tools, `bb_remediate` requires

- `python3` (>= 3.10)
- `git`
- `docker`
- an OpenAI compatible LLM endpoint for AI assistance
- if selected: [GitHub CLI (`gh`)](https://cli.github.com/) authenticated for the repository

## Usage

Install the package to add the `bb-remediate` command to the Python
environment's scripts directory:

```bash
python -m pip install .
bb-remediate --help
```

The command accepts `assess`, `patch`, or `run` and requires a YAML workflow
configuration. See the [example configuration](examples/workflow.yaml).

The CLI currently requires `patching.strategies` to exclude
`recipe_version_update_cherrypick`, `layer_revision_update`, and
`package_upgrade`: these strategies are not implemented. Omitting the list
enables all strategies, and layer overrides must also exclude these strategies.

Relative configuration paths are resolved against the configuration file,
except `remediation_records_dir` and `bitbake_build_dir`, which are relative
to each workspace root, and `build_sbom_path`, which is relative to each
workspace's build directory. Each configured workspace must have a distinct
build directory; an absolute build directory cannot be shared.

## WORK IN PROGRESS

- Revision patcher design and implementation
  - Selection of patch strategies (e.g. skipping layer/recipe upgrades)
  - Check if PatcherBase still needed
- Code patcher extension: Letting it run ptest
- Actual integration testing with a real project!
- Logging for external tool calls, following the bitbake conventions
- Cleanup and refactoring

## Contributions

Feedback and code contributions are highly welcome! Please open an issue or a pull request.