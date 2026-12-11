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

For recipe cherry-picks, set `fork: true` under the affected layer in
`patching.upstream_layers` only when its existing setup URL is a writable
downstream fork. The previous `fork_url` setting is no longer accepted.
Reviewed layer revision updates require a full commit ID advertised as a remote
branch or tag tip; the tool checks recipe versions and builds before committing
the product pin. Recipe cherry-picks require the same remote availability and
the following reviewed fields in the affected package remediation record:

```yaml
upstream_commit: <full-commit-id>
cherry_pick_target_version: "1.2.3"
cherry_pick_paths:
  - recipes-example/example/example_1.2.3.bb
```

List every changed file, relative to the layer repository. The files must be
within the current recipe's directory. The tool checks the exact file list,
resulting version and build before publishing the fork branch and updating the
product pin; it does not discover upstream commits automatically.

The layer setup resolver recognizes submodules, `kas*.yml` / `kas*.yaml` in
the product worktree root, and
`config/config-upstream.json` from bitbake-setup. When the active setup is
elsewhere or detection is ambiguous, select it:

```yaml
patching:
  layer_setup:
    type: kas              # kas, bitbake-setup, or submodule
    path: config/kas.yml   # required for kas and bitbake-setup
    work_dir: sources      # checkout root, relative to the product worktree
```

The initial file adapters support same-repository kas includes, but reject
cross-repository includes, overrides, and constrained or patched repositories.
They also reject bitbake-setup branch-constrained or multi-remote sources.
Separate bitbake-setup source overrides are not discovered; select an
authoritative configuration that contains the effective overrides.
Mutating operations require layer repositories to be inside the task
workspace. Configuration files must be tracked by the product repository;
generated bitbake-setup fixed-revision snapshots are not modified.
When layer tasks are present, all active external layers must have a unique
supported setup and a full commit pin. Their clean checkouts are synchronized
after product branch switches and staging collection; unavailable commits,
dirty worktrees, and unsupported setups stop the workflow. Each workspace
must have its own layer checkouts. Synchronization needs a working BitBake
environment and may require the pinned commit to be locally available or
advertised by the declared origin.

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