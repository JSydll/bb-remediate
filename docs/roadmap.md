# Roadmap

Open work, in rough priority:

- Enforce the one-open-patch-PR rule, including rebase and retest of pending branches (currently, every integrated patch opens its PR)
- Integration testing with a real project
- Revision patcher: strategy selection (e.g. skipping layer/recipe upgrades); check whether `PatcherBase` is still needed
- Code patcher: run ptests
- Staging repair: agent-assisted fixes committed back to feature branches after acceptance
- Failure and resume semantics for concurrent tasks
- Stable identifiers for findings, recipes, versions and layers (renames, versioned packages)
- Logging for external tool calls following BitBake conventions
- Cleanup and refactoring
