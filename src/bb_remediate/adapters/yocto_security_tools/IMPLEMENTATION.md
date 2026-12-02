# Implementation concept

## Overall description of desired behavior

`yocto-security-tools` is wrapped behind an abstract patcher interface and
used once per package task, with CVEs processed sequentially in the task
workspace. The adapter extracts CVE metadata, invokes the configured AI agent,
and reports a success or failure result without coupling the workflow to a
provider-specific implementation.

Setup validates the sourced Yocto environment and required executables, verifies
the configured AI backend once, and records no credentials or implicit trust
settings. Patching receives the task and workspace, uses that workspace's
working directory and subprocess environment, and isolates metadata in the
workspace state directory. The configured BitBake environment is used for the
recipe and build operations.

Provider access is optional and configured separately. Remote OpenAI-compatible
providers and loopback local providers are supported without exposing API keys
in command lines or configuration files. Trust is disabled by default and must
be explicitly enabled only when autonomous access is acceptable to human review.

## To be implemented

- Finalize the repository adapter and abstract patcher interface, including setup
  lifecycle, task/workspace integration, metadata isolation, and result types.
- Implement CVE validation and metadata extraction for recipe-scoped patch work,
  with terminal failures recorded and recoverable failures routed back to the
  agent or workflow.
- Integrate provider configuration and verification for local and remote
  backends, including named profiles, environment precedence, endpoint consent,
  HTTPS enforcement, key handling, and explicit trust mode.
- Define agent invocation and exit-code handling for conflicts, ptests, builds,
  trust denial, internal errors, and timeouts without retrying terminal failures.
- Integrate patch outcomes with staging, branch, build, and review state, and
  preserve per-CVE diagnostics and resumable workspace state.
- Add focused tests for setup validation, provider policy, metadata and command
  construction, exit-code mapping, and task/workspace behavior.
