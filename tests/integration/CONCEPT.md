# Integration test implementation concept

## Objective and scope

Add a small, deterministic pytest suite that exercises the real CLI and
workflow coordination across component boundaries. The tests should catch
broken wiring between configuration loading, task discovery, assessment,
record persistence/loading, patch scheduling, staging integration, builds, and
pull-request descriptions.

These are **in-process workflow integration tests**, not tests against a
deployed Yocto project. They must not call Git, BitBake, devtool, Docker,
GitHub CLI, a network service, or an AI agent. Existing adapter and component
unit tests remain responsible for command construction and individual
behaviors.

The first slice is package-only. Layer assessments and layer revision patching
should be added after the package path is stable, using the same isolation
principles rather than expanding the first test into a broad, hard-to-debug
scenario.

## Current seams and test boundary

The production composition root is `bb_remediate.cli._create_remediator`.
It currently constructs its collaborators directly, but its module-level
constructors and factories can be replaced in tests with `monkeypatch`.
Initially, this allows the test to exercise the real parser, config loader,
composition, `Remediator`, and task factory without changing production APIs
just to support tests.

Keep these components real:

- `cli.main`, `_create_remediator`, and `load_workflow_config`
- `WorkspaceManager` and `Workspace` (with no BitBake init script configured)
- `RemediationTaskFactory`, its assessment/patch task factories, and layer
  factory
- `AssessmentEngine` and `PatchEngine`
- record schema validation, YAML persistence/loading, and SPDX parsing
- `Remediator` and `PatchSchedulerFactory`/`PatchScheduler`
- bundled PR templates and patch-order serialization

Replace only side-effecting or nondeterministic edges constructed by the CLI:

- `GitClient` with a stateful in-memory fake
- `create_pullrequest_backend` with a recording fake
- `VulnScoutAgent` with a deterministic assessment fake
- `CodePatcher` and `OpenEmbeddedPatcher` with patcher fakes
- `Bitbake` with a build fake
- `create_agent_cli` with a harmless sentinel or a fake that fails if invoked
- `BitbakeDevtool` with a harmless sentinel if constructor wiring requires it

Use `monkeypatch` on the names imported by `bb_remediate.cli`; replacing
similarly named objects in their defining modules will not replace the
references already imported by the CLI. Keep deterministic strategy selection
and revision-patcher construction if they remain inert for the package-only
scenario. The selected test strategy must not invoke the agent or a real
patching strategy.

If future behavior makes constructor monkeypatches awkward or brittle, first
consider a small explicit dependency factory at this composition root. Do not
add an adapter framework or a new general-purpose dependency-injection layer
for this suite.

## Test fixtures

### Workflow fixture

Create all inputs under `tmp_path`:

- A YAML workflow configuration with one temporary workspace root and an
  isolated `state_dir` and remediation-record directory.
- `bitbake_init_script: null`, so constructing the real `WorkspaceManager`
  creates a `Workspace` without sourcing an environment or starting a
  subprocess.
- A minimal valid SPDX 3 JSON SBOM. Reuse the established shape in
  `tests/tasks/test_task_factories.py`, reduced to one recipe and one CVE.
- Minimal product-layer and product-context paths only where config loading
  requires them. The assessment fake must not read or modify product files.

Write the config as YAML and call `cli.main([...])` with its path. This tests
path resolution and schema validation rather than bypassing them with a
prebuilt `WorkflowConfig`.

### Deterministic assessment fake

The fake assessment agent should operate on the supplied task and populate
the record fields required by the package-record schema, including an explicit
`assessment_status` of `"affected"`, a supported strategy such as
`"custom_patch"`, and a severity. It should return success and record the
task/findings it received. It must not depend on fixture ordering, credentials,
or external data.

Use `"custom_patch"` for the first vertical slice: it exercises the
`PatchEngine` dispatch to the code-patcher boundary without requiring an
upstream patch or layer revision fixture. The test should assert serialized
records through the real schema validator, not merely inspect the fake's
in-memory task.

### Stateful Git fake

Implement only the subset of the `GitClient` API exercised by the scenarios,
but model meaningful state rather than returning success for every call. The
fake should track, per workspace:

- the current branch and known local branches
- clean/dirty state
- branch creation, checkout, synchronization, commit, push, and cherry-pick
  calls
- ordered events/arguments for later assertions

Its methods should return success only for valid expected transitions and
should make unexpected operations fail loudly. It must not call `subprocess`
or execute Git. Use a spec based on `GitClient` where practical so changes to
the adapter surface are visible to tests.

The initial package scenarios need branch listing/cleanup, clean-state checks,
feature-branch preparation/publication, staging-branch synchronization and
collection. Add ref/file-at-branch behavior only if a scenario actually
discovers records through an assessment branch; do not make a fake Git object
that returns invented record contents.

### Other fakes

- The code-patcher fake records the task and workspace and writes one
  deterministic marker file under the temporary workspace to represent a
  patch. It performs no subprocess or network work.
- The BitBake fake records `build_image(workspace, image_name)` and returns a
  configured result. The current remediator invokes the integration image
  build after each staged patch; it does not currently request package builds
  or ptests through this adapter.
- The PR-backend fake records `list_open` and `create_pull_request` calls and
  returns explicit, configurable results. Return a non-empty identifier on
  success and a false-like value on failure, matching the workflow's boolean
  checks.
- Any fake agent or adapter method not expected in a scenario should raise an
  assertion rather than silently return a plausible success value.

## First implementation slice

### 1. Assessment through the CLI

Invoke:

```python
cli.main(["assess", "--config", str(config_path)])
```

with no pre-existing assessment branches or open assessment PRs. Verify that:

1. The real config loader accepts the fixture and resolves its paths.
2. The real task factory parses the SBOM and creates one package task for the
   expected `(layer, recipe, CVE)`.
3. The fake assessor receives that finding and marks it affected.
4. The real assessment engine persists one schema-valid YAML record in the
   configured records directory, including its workspace-relative
   `source_path`.
5. The real workspace manager requests the expected assessment branch,
   selected record commit, and publication operations through the Git fake.
6. The PR fake receives the expected source branch, configured main branch,
   assessment title, and rendered body containing the finding.
7. `cli.main` returns `0`; no fake patcher, BitBake build, or agent invocation
   occurs.

Assert both the durable record contents and the relevant adapter interactions.
Avoid asserting incidental log wording or private implementation details.

### 2. Patching an approved-record fixture through the CLI

For patching, seed one schema-valid package record in the integration
workspace's configured remediation-record directory and mark it `"affected"`.
Treat the fixture as a record already available to the patch workflow; the
test is not simulating a real remote merge. The same recipe and CVE must be
present in the SBOM so the real `PatchTaskFactory` can enforce its matching
rules.

Invoke:

```python
cli.main(["patch", "--config", str(config_path)])
```

Verify that:

1. The real patch factory loads the record and matches it to the SBOM.
2. The real ordering/scheduler/patch-engine path prepares and patches the
   expected package task. The code-patcher fake sees the expected strategy,
   task, and workspace and writes its marker file.
3. The Git fake observes patch-branch publication, staging synchronization,
   and collection in the expected order.
4. The BitBake fake receives one integration image build for the configured
   `image_name`.
5. The workflow writes `state_dir/patch-order.json` with sequence `1`, the
   task name, and the task's prepared feature branch.
6. The PR fake receives a patch PR from that feature branch to the configured
   main branch, with a rendered body that names the task and finding.
7. `cli.main` returns `0`.

Assert the branch values captured from the workflow rather than hard-coding
unrelated implementation details of branch-name sanitization.

### 3. Failure gate

Add one focused negative-path test by configuring the build fake to fail.
Assert that `cli.main` returns `1`, the patch PR is not created, and no
subsequent successful-publication event is recorded. Keep the expected
already-completed effects explicit: the current implementation publishes the
feature branch, collects it on staging, and saves patch order before the
staging image build. This test should document that behavior rather than
assuming the workflow rolls those actions back.

PR-backend failure can be a follow-up case if the build-gate test leaves a
meaningful untested boundary. Avoid multiplying near-identical failure tests.

## Follow-up scenarios

Only add these when the first slice is passing and there is a specific
regression risk:

- `assess` with no eligible SBOM findings: succeeds without assessment or PR
  creation.
- `patch` with no records, a non-affected record, or a record that no longer
  matches the SBOM: no patcher/build/PR calls.
- Existing open assessment PR: discovery excludes its findings, using
  deterministic fake PR and Git branch contents.
- Layer assessment and revision patching: separate fixture and assertions for
  layer records, layer task ordering, revision strategy, and layer PR content.
- PR creation failure: the CLI reports failure and returns `1`.

The tests should focus on user-visible workflow outcomes and the external
boundaries that coordinate them. Do not duplicate exhaustive Git command,
schema edge-case, strategy, or scheduler tests already owned by unit suites.

## Important behavioral boundary

`Remediator.run()` currently calls `assess()` and then `patch()` immediately.
The current patch factory reads matching, affected records from the integration
workspace's filesystem; it does not independently verify that an assessment
PR has been merged. Therefore:

- Do not describe the combined `run` path as proving human approval or a
  merge-gated workflow.
- Do not use a same-run assessment record as evidence that the approval
  boundary works.
- Keep the initial assessment and patch CLI tests independently seeded as
  described above.
- If an end-to-end `run` test is later added, characterize its present
  sequencing explicitly; treat merge/approval enforcement as a separate
  product behavior and test requirement.

Likewise, these tests prove orchestration around a fake patch and a fake
build. They do not prove that a real patch compiles, that BitBake or ptests
pass, or that product integration/system behavior is correct.

## Isolation and acceptance criteria

The workflow configuration, SBOM, and seeded package record are maintained as
files in `test_data/`. Each environment copies the configuration and SBOM into
its temporary directory; seeded records are loaded from the fixture and written
to the temporary workspace.

Every test must use temporary paths and leave the developer's checkout
untouched. No credentials should be required, and no network, external process,
real repository, Docker daemon, BitBake environment, or external agent should
be available or invoked. Keep the integration group runnable with the
project's existing pytest test dependencies.

The first slice is ready when:

- the real CLI/config/task/engine/scheduler/remediator path runs for the
  package assessment and patch scenarios;
- persisted YAML is read back by real production code in the patch scenario;
- success and build-failure exit statuses and PR/build side effects are
  asserted;
- fakes fail loudly on unexpected calls and Git state transitions;
- all test data and writes are confined to `tmp_path`; and
- the tests pass without invoking external tools.

Suggested implementation location: `tests/integration/test_cli_workflow.py`,
with small local pytest fixtures in that module until reuse justifies a
`conftest.py`. Run the targeted module first, then the existing suite after
the integration tests are added.
