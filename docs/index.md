# bb_remediate

!!! warning "Unreleased – work in progress"

A workflow-as-code implementation for automated vulnerability remediation in
BitBake-based embedded Linux projects.

`bb_remediate` connects established vulnerability and Yocto tools to a
human-reviewed remediation workflow. Deterministic steps are plain Python;
AI agents are used only for context-dependent assessment and patching.

![Workflow overview](img/bb-remediate_flow.jpg)

## Central ideas

1. **Remediation records are the gate.** Assessment only writes records;
   patching only acts on records a human has merged.
2. **Reviews are normal code reviews.** Records and patches arrive as
   ordinary PRs. No custom UI or approval tooling.
3. **Patch PRs are strictly sequential.** Patches are ordered by severity and
   merged one after another, each on top of the current `main`, to limit side
   effects between fixes. A defined [branching strategy](design.md#branching-strategy)
   makes this resumable.

| Page | Content |
| --- | --- |
| [Scope](scope.md) | Problem, coverage, non-goals |
| [Usage](usage.md) | Prerequisites, configuration, running |
| [Design](design.md) | Architecture, principles, constraints |
| [Decisions](decisions.md) | Rationale, limitations, rejected options |
| [Development](development.md) | Conventions, testing, contributing |
| [Roadmap](roadmap.md) | Open work |
