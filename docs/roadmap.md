# Roadmap

Open work, in rough priority:

- Retry pull-request creation for pushed assessment branches that never got a PR (known gap in `tests/integration/assess/test_assess_workflow.py`)
- Clean up the workspace after a failed code patch (it stays dirty and blocks later runs)
- Integration testing with a real project
- Package-upgrade execution and SBOM verification
- Code patcher: run ptests
- Staging repair: agent-assisted fixes committed back to feature branches after acceptance
- Extend layer-advisor narratives and evaluate additional deterministic history signals
- Failure and resume semantics for concurrent tasks
- Stable identifiers for findings, recipes, versions and layers (renames, versioned packages)
- Logging for external tool calls following BitBake conventions
- Cleanup and refactoring
