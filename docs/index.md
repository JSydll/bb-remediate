# bb_remediate

!!! warning "Unreleased – work in progress"

A workflow-as-code implementation for automated vulnerability remediation in
BitBake-based embedded Linux projects.

`bb_remediate` connects established vulnerability and Yocto tools to a
human-reviewed remediation workflow. Deterministic steps are plain Python;
AI agents are used only for context-dependent assessment and patching.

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
