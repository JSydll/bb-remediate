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

```mermaid
flowchart TB
  G["<b>bb_remediate</b><br/>Making cyber resilience<br/>as easy as possible"]

  subgraph FLOW["How it works"]
    direction LR
    IN(["<b>Your product</b><br/>SBOM with known<br/>vulnerabilities"])
    A["<b>① Assess</b><br/>Which findings really matter<br/>for this product?<br/>Propose a fix strategy"]
    R1{{"👤 <b>Review</b><br/>Assessment PR"}}
    P["<b>② Patch</b><br/>Implement approved fixes,<br/>prove they build"]
    R2{{"👤 <b>Review</b><br/>Patch PR,<br/>most severe first"}}
    OUT(["<b>Fixed product</b><br/>Verified by your own<br/>integration tests"])
    IN --> A --> R1 -->|approved| P --> R2 --> OUT
  end

  subgraph STRAT["Fix strategies: one proposed per finding, least product impact first, approved in review"]
    direction LR
    S1["<b>① Recipe cherry-pick</b><br/>Recipe-scoped upstream<br/>update commit"]
    S2["<b>② Layer update</b><br/>Move the layer to a<br/>revision with the fix"]
    S3["<b>③ Package upgrade</b><br/>Upgrade the package<br/>to a fixed version"]
    S4["<b>④ Upstream backport</b><br/>Reuse an existing<br/>upstream patch"]
    S5["<b>⑤ Custom patch</b><br/>AI-assisted custom patch,<br/>last resort"]
    S1 ~~~ S2 ~~~ S3 ~~~ S4 ~~~ S5
  end

  subgraph PRINC["Guiding principles"]
    direction LR
    PR1["<b>Human in the loop</b><br/>Every proposal and<br/>change is reviewed"]
    PR2["<b>Developer-centric</b><br/>Just branches, files<br/>and pull requests"]
    PR3["<b>Deterministic first</b><br/>AI only where<br/>context is needed"]
    PR4["<b>Resumable</b><br/>State lives in Git,<br/>not in a tool"]
  end

  subgraph TOOLS["Built on proven tools"]
    direction LR
    VS["<b>VulnScout</b><br/>assessment"]
    YST["<b>Yocto Security Tools</b><br/>upstream patches"]
    DT["BitBake devtool<br/>changes and builds"]
    GIT["Git and pull requests<br/>review and state"]
  end

  PR1 ~~~ PR2 ~~~ PR3 ~~~ PR4
  VS ~~~ YST ~~~ DT ~~~ GIT
  G --> FLOW --> STRAT --> PRINC --> TOOLS

  classDef goal fill:#e3f2fd,stroke:#0d47a1,stroke-width:3px;
  classDef stage fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px;
  classDef human fill:#fff8e1,stroke:#f9a825,stroke-width:3px;
  classDef io fill:#eceff1,stroke:#455a64,stroke-width:2px;
  classDef princ fill:#f3e5f5,stroke:#6a1b9a;
  classDef key fill:#e3f2fd,stroke:#0d47a1,stroke-width:4px;
  classDef tool fill:#fff3e0,stroke:#e65100,stroke-dasharray:4 3;
  class G goal;
  class A,P stage;
  class S1,S2,S3,S4,S5 strat;
  classDef strat fill:#e8f5e9,stroke:#2e7d32;
  style STRAT fill:#f6fbf6,stroke:#a5d6a7
  class R1,R2 human;
  class IN,OUT io;
  class PR1,PR2,PR3,PR4 princ;
  class VS,YST key;
  class DT,GIT tool;
  style FLOW fill:#fafafa,stroke:#bdbdbd
  style PRINC fill:#fdf7ff,stroke:#ce93d8
  style TOOLS fill:#fffaf3,stroke:#ffcc80
```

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

> ⚠️ Fixed-version selection assumes VulnScout's assessment REST API already
> exposes the NVD and target-specific OSV version evidence described in the
> documentation. This extension is not yet available upstream.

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
For layer setup and synchronization requirements, see the [usage guide](docs/usage.md#layer-setup).

## WORK IN PROGRESS

- TODO: Contribute the assessment API version-evidence extension to VulnScout.
- Revision patcher design and implementation
  - Selection of patch strategies (e.g. skipping layer/recipe upgrades)
- Code patcher extension: Letting it run ptest
- Actual integration testing with a real project!
- Logging for external tool calls, following the bitbake conventions
- Cleanup and refactoring

## Contributions

Feedback and code contributions are highly welcome! Please open an issue or a pull request.