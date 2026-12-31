# Usage

## Prerequisites

- Yocto build environment with a prior build that produced an SPDX SBOM
- Python >= 3.11, `git`, `docker`
- One supported headless AI configuration described below
- For OpenAI: `codex` or `aider` (untested) with direct API access
- For Copilot: GitHub Copilot CLI `1.0.129`, with a fine-grained PAT whose
  account is Copilot-entitled and whose **Copilot Requests** permission is
  enabled; classic PATs are unsupported
- `gh` CLI authenticated for the repository (GitHub backend)
- Product context file (threat model, product description) in the product layer

## Install

```bash
python -m pip install .
bb-remediate --help
```

Build the pinned VulnScout worker image once per version:

```bash
make vulnscout-image   # CONTAINER_RUNTIME=podman to override docker
```

## Commands

```bash
bb-remediate [--log-level LEVEL] [--dryrun] {assess|patch|run} -c workflow.yaml
```

`--log-level` defaults to `WARNING`; `DEBUG` shows the function call chain with
key data and query results. `--dryrun` skips all writing operations (commits,
branch changes, pushes, pull requests, record and configuration files) and
logs them on debug level instead; it implies `--log-level DEBUG`. Later steps
that depend on skipped writes may fail in a dry run.

| Command | Effect |
| --- | --- |
| `assess` | Create assessment branches and PRs with remediation records |
| `patch` | Patch approved records, integrate on staging, open the next patch PR |
| `run` | `assess` followed by `patch` |

Parallelism is set by two settings:

- `max_workers`: concurrent package and layer assessment tasks during `assess`.
- `workspace_roots`: one prepared checkout with BitBake environment per
  entry. The first is used for staging and image builds; further entries run
  patch tasks in parallel. Provide as many as your disk and CPU allow, and
  share sstate/download caches between them.

Patch PRs open in severity order, one at a time. Merge the open PR, then
re-run `patch` to open the next. See [branching strategy](design.md#branching-strategy).

Exit status is `0` on success, `1` on failure. Re-running is the retry
mechanism: Git state decides what resumes, waits or is cleaned up.

## Recommended flow

1. Run `assess` (e.g. nightly in CI) after the product build.
2. Review and merge assessment PRs. Merging approves a record.
3. Run `patch`. Review and merge patch PRs in the order they are opened.
4. Rebuild the product; fixed findings disappear from the SBOM.

## Configuration

A YAML file validated against `schema/workflow_config.yaml`. See
[`examples/workflow.yaml`](https://github.com/JSydll/bb-remediate/blob/main/examples/workflow.yaml).

| Key | Meaning | Default |
| --- | --- | --- |
| `sbom_path` | SBOM of the product build to remediate | required |
| `workspace_roots` | Checkouts used as workspaces; first is the integration workspace | required |
| `product_name`, `product_variant` | VulnScout project and variant | required |
| `product_layer` | Layer holding records and product recipes | required |
| `product_context` | Product context file | – |
| `remediation_records_dir` | Record location | `remediation-records` |
| `image_name` | Image built to validate staging | required |
| `main_branch` | Review target | `main` |
| `staging_branch` | Integration branch | `bb-remediate/staging` |
| `bitbake_init_script`, `bitbake_build_dir` | Build environment setup | required / – |
| `build_sbom_path` | SBOM path inside the build dir (package upgrades) | – |
| `state_dir` | Workflow state | `.bb-remediate` |
| `max_workers` | Concurrent package and layer assessment tasks | `1` |
| `agent_config` | `provider`, `model`, `base_url`, `credential_env` | OpenAI, `OPENAI_API_KEY` |
| `agent_cli` | `codex`, `aider` or `copilot` | `copilot` |
| `upstream_backport_trust` | Auto-confirm cve-agent trust mode | `true` |
| `pullrequest_backend` | PR adapter | `github` |
| `templates_dir` | Override PR/commit/prompt templates | bundled |
| `patching.strategies` | Enabled strategies | all |
| `patching.upstream_layers.<layer>` | Per-layer `enabled`, `writable`, `downstream_branch`, and `upstream_branch` settings | – |
| `patching.layer_setup.type` | Layer setup selection: `auto`, `submodules`, `kas` or `bitbake-setup` | `auto` |
| `patching.layer_setup.path` | Setup configuration file for `kas` or `bitbake-setup` | – |
| `patching.layer_setup.work_dir` | Base directory for source repository paths | See [layer setup](#layer-setup) |

!!! note
    Credentials are read from the environment variable named by
    `credential_env`; never put keys into the YAML.

### Headless AI configuration

The same `agent_config` is used by VulnScout assessment, coding-agent
patching, and Yocto Security Tools backporting. Select one complete
configuration whose model is enabled for every component:

```yaml
# GitHub Copilot: inject a provisioned fine-grained PAT as COPILOT_TOKEN.
agent_config:
  provider: github
  model: gpt-6.1-terra
  credential_env: COPILOT_TOKEN
agent_cli: copilot
upstream_backport_trust: true
```

```yaml
# Direct OpenAI: inject the API key as OPENAI_API_KEY.
agent_config:
  provider: openai
  model: gpt-6.1-terra
  base_url: https://api.openai.com/v1
  credential_env: OPENAI_API_KEY
agent_cli: codex
upstream_backport_trust: true
```

These provider/CLI pairs are explicit: use `github` with `copilot`, and direct
`openai` with `codex` (or `aider` where separately enabled). Local Aider
endpoints remain supported. Direct OpenAI accepts only the canonical HTTPS API
root shown above; custom remote endpoints require the adapters' existing
provider-specific opt-in.

Inject secrets through the CI secret store or an already provisioned
environment. Do not put a token in YAML, process arguments, shell history, or
logs. Copilot authentication uses the token from `COPILOT_GITHUB_TOKEN` in the
child process and does not invoke a browser login. Provisioning the PAT may
still require prior human or administrator approval. Confirm both account
entitlement and model availability before enabling a model in production.

!!! warning
    `upstream_backport_trust` defaults to `true`. It supplies only cve-agent's
    exact `Continue in trust mode?` confirmation and suppresses the human
    review **inside cve-agent**. Set it to `false` to retain that interactive
    review; unattended execution then fails if no terminal is available.
    Trust mode does not approve VulnScout suggestions, skip assessment record
    review, skip build or image verification, authorize a merge, or replace
    release review.

VulnScout AI results remain suggestions until the generated assessment record
has passed the normal review and merge gates. Patches generated in trust mode
must still be reviewed before release.

### Layer setup

The layer setup resolver and adapters support the following common mechanisms:
`auto` looks for matching Git submodules, `kas*.yml` and `kas*.yaml` files in
the product workspace root, and `config/config-upstream.json` for
bitbake-setup. Resolution requires exactly one matching declaration. Select a
specific type if multiple mechanisms match.

For `kas` or `bitbake-setup`, specify `path`; it is not used by `auto` or
`submodules`. Configuration files must be tracked in the product repository.
`work_dir` is the base for repository paths in the setup: it defaults to
`KAS_WORK_DIR` from the workspace environment for kas, or to the workspace root
if unset. For bitbake-setup it defaults to the workspace root. Relative `path`
and `work_dir` values are resolved against each product workspace root;
absolute paths are also accepted, but the configuration file must be inside
the product worktree.

```yaml
patching:
  layer_setup:
    type: kas
    path: config/kas.yml
    work_dir: sources
  upstream_layers:
    meta-networking:
      writable: true
      downstream_branch: wrynose-stable
      upstream_branch: wrynose
```

Kas includes are supported when they refer to tracked files within the product
worktree. They are resolved in kas merge order, and pinning updates the file
that provides the effective commit. Cross-repository includes, overrides, YAML
aliases, and constrained or patched repositories are not supported.
Bitbake-setup requires a single unambiguous remote and does not support
branch-constrained sources.

For an approved layer revision, the layer repository must be inside the
workspace and the full target commit must be an advertised remote branch or
tag tip. The tool verifies recipe ownership, fixed versions and builds before
committing the updated product pin.

When layer tasks are present, every active external layer must have a unique
supported setup and a full commit pin. Each workspace needs isolated layer
checkouts and a working BitBake environment. Clean checkouts are synchronized
after relevant branch changes, rebases and staging merges; missing commits must
be available locally or advertised by the declared origin. Unsupported setups
or unsafe worktrees stop the workflow.

During `assess`, the tracked source history is selected per layer. An explicit
`upstream_branch` is used as-is; otherwise the layer setup's declared branch is
used, then the tool heuristically accepts exactly one remote branch containing
the product pin. The selected tip must descend from the pin. `upstream_branch`
selects source history, while `downstream_branch` names the writable review
destination and is unrelated to it.

### Strategies

`patching.strategies` controls global strategy availability. A layer's
`enabled` list overrides that global selection for the layer. The `writable`
flag defaults to `false` and marks that layer's existing remote as writable.

Initial selection is deterministic and honors the enabled list:

- Known fix: `recipe_version_update_cherrypick` → `layer_revision_update` → `package_upgrade`
- No known fix: `upstream_patch_backport` → `custom_patch`

`recipe_version_update_cherrypick` requires `writable: true` and an explicit
`downstream_branch` for a layer whose existing setup points to a writable destination.
Its approved package record must specify `cherry_pick_commit` (a full commit ID),
`cherry_pick_target_version`, and the exact repository-relative
`cherry_pick_paths` changed by that commit. The commit may be behind the
tracked upstream tip, but the product pin must be its ancestor and the commit
must be contained by the selected upstream branch.
Paths must be within the recipe's directory. The tool verifies the version and
build before publishing the layer branch and opening its PR. The ordered product
PR is opened as a draft while the downstream PR is open. After the downstream
PR merges, the tool repins to its
reported merge commit, validates the recipe and image, and marks the product PR
ready. A draft can be made ready manually; repository policies and reviewers
must prevent premature merging.
Downstream proposals are rediscovered from deterministic remote branches and PR
history, without a local review store. All workspaces must use the same product
origin URL. **Keep the downstream source branch after merging**, including by
disabling automatic branch deletion: a fresh workspace may need its commit to
update the product pin. After the updated product PR is published and validated,
the tool deletes the downstream branch if it can verify safe recovery; otherwise
it retains the branch and reports an error. If the branch was deleted earlier
and its commit is unavailable, manual resolution may be required. Ambiguous or
changed proposals also require manual resolution. Only one selected revision
action per layer task is supported.
Reviewers can always change the fixed version (including adding one found manually) and strategy before approving.
If an approved strategy fails, the next enabled strategy is proposed in a new assessment PR; it is not run until approved.
Once revision options are exhausted, the order continues with upstream backport and then custom patch.
If none remains, the failure requires manual resolution.

Layer assessment is deterministic first: message, diff, patch-name and version
signals are grouped by commit; tip versions determine full-layer coverage; and
changed deployed recipes, global paths, compatibility assignments and impact
rank are recorded. If an AI model is configured, the coding agent may
review ambiguous existing candidates and summarize impact in read-only mode.
It cannot add a commit ID, and invocation or parsing failures fall back to the
deterministic assessment.

`assess` publishes the package proposal and a layer audit proposal on
independent branches. The layer record is written even when only a cherry-pick
or package upgrade is selected, when coverage is partial, or when no upstream
fix is found. Merge each assessment PR independently to approve its record.

A record update edits the existing record in a new assessment PR. The affected
package and layer wait for review; unrelated packages can continue. Before
publishing, the tool discards the unpublished patch branch and its tracked
and untracked changes; ignored build artifacts are preserved. If the branch
was published, a record changed since patching started, or a review branch
cannot be safely resumed, inspect the logs and resolve the conflict manually.
A closed, unmerged reassessment branch remains blocked while it exists
remotely; after resolving it, delete that remote branch or open a replacement
review.
