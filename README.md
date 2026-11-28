# bb_remediate

A workflow-as-code implementation for automated vulnerability remediation in
bitbake-based embedded Linux projects.

> 💡Making cyber resilience as easy as possible.

`bb_remediate` connects established vulnerability and Yocto tools to a
human-reviewed remediation workflow for BitBake-based embedded Linux projects.
It aims to keep deterministic workflow operations in ordinary Python and uses
agents only for context-dependent assessment and patching.

The workflow does not replace product-specific integration or system tests.
The available verification gate is a package build (and ptests where
available), followed by an image build configured for the product.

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

_to be documented_

### Assessment configuration

Assessment and patching integrations share the same AI settings. Credentials
are supplied through an environment variable rather than stored in workflow
configuration:

```python
from pathlib import Path

from bb_remediate.workflow_config import AIConfig, WorkflowConfig

config = WorkflowConfig(
    product_context=Path("product-context.json"),
    threat_model=Path("threat-model.json"),
    image_name="product-image",
    workspace_roots=[Path("workspaces")],
    product_layer=Path("meta-product"),
    sbom_path=Path("sbom.spdx.json"),
    product_name="product-a",
    product_variant="release-2026-11",
    state_dir=Path(".bb-remediate"),
    agent_config=AgentConfig(
        provider="openai",
        model="gpt-5",
        credential_env="OPENAI_API_KEY",
    ),
)
```

The VulnScout adapter runs the pinned container image internally and keeps each
worker's database, outputs, result files, and private provider configuration
below `state_dir`. Set `OPENAI_API_KEY` in the process environment before
preparing a worker. Cache directories are private to the current user and must
not be shared between workers.

Before its first AI assessment, each worker imports the configured SBOM to
create the VulnScout project and variant, then imports the configured
`product_context` JSON file as-is into that scope. The context file is mounted
read-only and is never rewritten by the adapter. The worker repeats setup when
the SBOM, context file, project scope, or selected VulnScout image version
changes.

Build the matching custom worker image once from a `bb_remediate` source
checkout before preparing workers:

```bash
make vulnscout-image
# Or, when using Podman:
make vulnscout-image CONTAINER_RUNTIME=podman
```

The image tag is derived from the package version and includes the helper used
to query VulnScout's private API. Installing the Python package does not invoke
Docker or build the image.

Use a distinct `worker_id` for each concurrent VulnScout worker. Each worker
reuses its own cache across package jobs; jobs on the same worker are
serialized, while different workers can assess separate packages concurrently.
The worker starts VulnScout's REST API on container-local loopback, runs the
package's CLI assessment, fetches the assessment records referenced by its JSON
report, and atomically writes an enriched JSON result under the worker's
`results` directory. No API port is published to the host. VulnScout processes
the CVEs in one package job sequentially.

Remote AI endpoints must use HTTPS; Azure and local providers require
`base_url`. For a model server on the Docker host, use a container-reachable
address such as `http://host.docker.internal:11434/v1`.

## Contributions

Feedback and code contributions are highly welcome! Please open an issue or a pull request.