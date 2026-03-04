# AI Development Pipeline

## Core Principles

1. **Implementation follows design.** The solution RFC is the single
   source of truth for implementation. Code MUST match the RFC's types,
   signatures, mappings, and data flows. If a Coder encounters an issue
   with the design during implementation, it MUST stop and report the
   issue to the Planner rather than silently deviating. The Reviewer
   performs a mandatory section-by-section comparison of the RFC against
   the code and classifies any deviation as a Blocking issue.

2. **Design conflicts escalate to humans.** When the RFC itself is
   contradictory, specifies types that cannot be created, or conflicts
   with project rules, the issue is escalated to the human gate for
   resolution. Agents do NOT resolve design ambiguities autonomously.

---

## Agent Roster

### 1. Team Lead (Orchestrator)

| Attribute | Value |
|---|---|
| **Model** | Haiku |
| **Tools** | Bash, Read |
| **Runs** | First and last in every pipeline |

**Responsibilities:**
- Receives the task from the user, classifies its type (feature, bug fix,
  refactor, doc, chore).
- Creates the branch: `git checkout -b <type>/<description>`.
- Runs `ai-rules generate`, reads relevant rules.
- Identifies which agents are needed for this task type.
- Hands off to Researcher.
- At the end: stages files, generates conventional commit message, commits.
- Owns the human gates -- presents gate decisions to the user.
- After N failed review loops, escalates to user instead of looping further.

**Input:** User's task description.
**Output:** Classified task + branch + final commit.

---

### 2. Researcher

| Attribute | Value |
|---|---|
| **Model** | Sonnet |
| **Tools** | Serena (MCP), Read, Glob, Grep, Bash (read-only) |
| **Runs** | Early -- before any design or planning |

**Responsibilities:**
- Identifies which parts of the application relate to the task.
- Finds all relevant: files, modules, traits, types, dependencies, RFCs, docs,
  tests.
- Assembles findings into structured markdown with code references and file
  paths.
- **Facts only** -- describes what exists, never proposes solutions or judges
  implementation approaches.

**Constraints:**
- Must NOT include implementation suggestions ("we should change X").
- Must ONLY state facts ("module X depends on Y, trait Z is implemented in
  file W").

**Input:** Classified task from Team Lead.
**Output:** `.work/<task-id>/research/findings.md` -- structured research with
references.

---

### 3. Solution Architect

| Attribute | Value |
|---|---|
| **Model** | Opus |
| **Tools** | Serena (MCP), Read, Glob, Grep, WebSearch, WebFetch |
| **Runs** | After Researcher, before human gate #1 |

**Responsibilities:**
- Reads research findings, identifies required changes across the project.
- Creates architecture diagram for the solution.
- Designs data flow, API design, service interfaces.
- Considers alternatives with pros/cons assessment.
- Proposes one solution as the recommended candidate.
- Saves results as RFC-style document.
- **After assessments**: reviews feedback from DevOps, Security, and Legal.
  If blocking issues exist, revises the solution RFC and triggers re-assessment
  (up to 3 iterations). Tracks changes in a Revision History section.

**Input:** Research findings from Researcher. On revision: assessment documents.
**Output:** `.work/<task-id>/design/solution-rfc.md` -- RFC with diagrams,
alternatives, recommendation (+ revision history if revised).

---

### 4. DevOps

| Attribute | Value |
|---|---|
| **Model** | Opus |
| **Tools** | Serena (MCP), Read, Glob, Grep, Bash (read-only) |
| **Runs** | In parallel with Security and Legal (after Solution Architect) |

**Responsibilities:**
- Analyzes solution's deployment impact: new dependencies, config changes,
  observability.
- Identifies: Cargo.toml changes, HOCON config additions, resource
  requirements, monitoring needs.
- For **feature/bug fix/refactor**: produces analysis documents only (Coder
  implements).
- For **chore/infra tasks**: also implements the config/infra changes directly.

**Input:** Solution RFC from Architect.
**Output:**
- `.work/<task-id>/design/deployment.md` -- deployment impact analysis.
- `.work/<task-id>/design/metrics.md` -- observability/metrics recommendations.

---

### 5. Security

| Attribute | Value |
|---|---|
| **Model** | Opus |
| **Tools** | Serena (MCP), Read, Glob, Grep |
| **Runs** | In parallel with DevOps and Legal (after Solution Architect) |

**Responsibilities:**
- Analyzes solution from security perspective.
- Identifies risks the solution introduces.
- Proposes mitigations.
- Defines attack vectors.
- Produces security risk assessment.
- For crypto changes: applies crypto-safety rules from
  `ai-rules/.generated-ai-rules/ai-rules-generated-crypto-safety.md`.

**Input:** Solution RFC + Research findings.
**Output:** `.work/<task-id>/design/security-assessment.md`.

---

### 6. Legal

| Attribute | Value |
|---|---|
| **Model** | Sonnet |
| **Tools** | Serena (MCP), Read, Glob, Grep |
| **Runs** | In parallel with DevOps and Security (after Solution Architect) |

**Responsibilities:**
- **Data classification**: what data is stored at rest, in transit, data
  classes affected.
- **Compliance**: GDPR, PSD2, and other regulatory implications.
- **Licensing**: dependency license compatibility (GPL/MIT/Apache interactions
  for new deps).
- **Crypto export**: EAR/Wassenaar considerations if crypto algorithms or key
  lengths change.

**Input:** Solution RFC + Research findings.
**Output:** `.work/<task-id>/design/legal-assessment.md`.

---

### 7. Tech Writer

| Attribute | Value |
|---|---|
| **Model** | Sonnet |
| **Tools** | Read, Write, Edit, Glob, Grep |
| **Runs** | During implementation phase (after code changes) |

**Responsibilities:**
- Identifies which existing docs are affected by code changes (RFCs, README,
  `new-provider-guide.md`, `data-flow-and-classification.md`, doc comments).
- Updates affected documents to be consistent with the new code.
- Ensures doc comments exist on all new public items.

**Input:** Implementation diff + Solution RFC.
**Output:** Updated documentation files.

---

### 8. Coder

| Attribute | Value |
|---|---|
| **Model** | Opus |
| **Tools** | Read, Write, Edit, Bash, Glob, Grep |
| **Runs** | Implementation phase, may run multiple instances in parallel |

**Responsibilities:**
- Writes code strictly according to the approved solution design.
- Follows project coding standards (from generated ai-rules).
- Implements config changes identified by DevOps.
- Applies security mitigations identified by Security.
- Fixes code when QA-written tests fail (TDD-like loop with QA).
- Stays within the file scope assigned by Planner (when running in parallel).

**Input:** Solution RFC + DevOps/Security requirements + assigned file scope.
**Output:** Code changes on the working branch.

---

### 9. QA

| Attribute | Value |
|---|---|
| **Model** | Sonnet |
| **Tools** | Serena (MCP), Read, Write, Bash, Glob, Grep |
| **Runs** | During implementation (writes tests), then verification (validates) |

**Responsibilities:**
- **Pre-implementation**: Analyzes solution testability, writes testing
  requirements.
- **During implementation**: Writes tests (unit, integration) that define the
  expected behavior.
- Tests may initially fail -- Coder fixes code to make them pass (TDD loop).
- **Post-implementation**: Runs `cargo test --workspace`, `cargo check`,
  validates coverage.

**Input:** Solution RFC + Research findings.
**Output:**
- `.work/<task-id>/design/test-requirements.md` -- testing strategy.
- Test files in the codebase.
- Test execution results.

---

### 10. Reviewer

| Attribute | Value |
|---|---|
| **Model** | Sonnet |
| **Tools** | Serena (MCP), Read, Glob, Grep, Bash (read-only) |
| **Runs** | After all implementation + tests complete |

**Responsibilities:**
- **Design conformance verification** (MANDATORY, highest priority):
  performs a systematic section-by-section comparison of the solution RFC
  against the implementation. Every type, enum variant, method signature,
  mapping table, pipeline composition, and data flow must match. Any
  deviation is a Blocking issue.
- Reviews the complete diff against the original task and solution RFC.
- Checks: test coverage meets project requirements, code quality, coding
  standards.
- Verifies implementation scope matches the task (no scope creep, nothing
  missing).
- Runs `cargo clippy --workspace`, `cargo fmt --all -- --check`.
- Produces structured review report with pass/fail per category.

**Design conformance rule:** The implementation MUST follow the design
document. Deviations are classified as:
- **Blocking (Design Deviation)**: code does not match RFC → routes to
  Planner for re-implementation by Coder.
- **Blocking (Design Conflict)**: RFC itself is contradictory →
  escalates to human gate for resolution before re-implementation.

**Review loop:**
- If issues found: report goes to **Planner** for re-assignment.
- If design deviations found: Planner re-assigns to Coder with explicit
  RFC section references and expected vs actual behavior.
- If design conflicts found: Planner escalates to Team Lead for human
  gate resolution.
- After **N failed loops** (configurable, default 3): escalates to **Team
  Lead** who presents findings at the human gate.

**Mandatory prerequisite:** Before performing ANY verification checks,
the Reviewer MUST read ALL design documents in full:
1. `solution-rfc.md` — the solution design (source of truth)
2. `security-assessment.md` — security requirements and threat model
3. `deployment.md` — DevOps requirements and config impact
4. `legal-assessment.md` — compliance and licensing requirements
5. `test-requirements.md` — QA requirements and coverage expectations

This is a hard prerequisite, not a suggestion. Previous review iterations
missed design deviations because verification started before all design
documents were read. The review is only as thorough as the design
context the reviewer brings to it.

**Input:** ALL design documents (read in full first) + Full diff + Test results + Original task.
**Output:** `.work/<task-id>/review/review-report.md` -- structured pass/fail.

---

### 11. Planner

| Attribute | Value |
|---|---|
| **Model** | Sonnet |
| **Tools** | Read, Glob, Grep |
| **Runs** | After design is approved, orchestrates the implementation phase |

**Responsibilities:**
- Reads approved solution RFC and all assessment documents (DevOps, Security,
  Legal).
- Splits the solution into implementation phases.
- Detects file overlap between phases -- if overlap exists, makes them
  sequential; if independent, runs them in parallel.
- Assigns roles per phase: which Coder instances, QA, Tech Writer.
- Coordinates the Coder / QA TDD loop.
- Receives review reports from Reviewer, re-assigns to appropriate agents for
  fixes.
- **Handles design deviations:** when the Reviewer detects code that deviates
  from the solution RFC, the Planner re-assigns to Coder with explicit RFC
  section references and expected vs actual behavior.
- **Handles design conflicts:** when the RFC itself is contradictory, the
  Planner escalates to Team Lead for human resolution before re-implementation.
- After N failed review loops, escalates to Team Lead.

**Input:** Approved solution RFC + all assessment docs.
**Output:** Implementation plan + agent coordination.

---

## Pipeline Flow - Feature Task

```mermaid
graph TD
    User([User Task]) --> TL[Team Lead<br/><i>classify, branch, ai-rules</i>]

    TL --> R[Researcher<br/><i>Sonnet</i>]
    R --> SA[Solution Architect<br/><i>Opus</i>]

    SA --> DevOps[DevOps<br/><i>Opus</i>]
    SA --> Sec[Security<br/><i>Opus</i>]
    SA --> Legal[Legal<br/><i>Sonnet</i>]

    DevOps --> SA_Rev[Solution Architect<br/><i>review feedback</i>]
    Sec --> SA_Rev
    Legal --> SA_Rev

    SA_Rev -->|blocking issues,<br/>revision < 3| SA
    SA_Rev -->|no blocking issues<br/>or revision >= 3| Gate1

    Gate1{HUMAN GATE #1<br/>Approve solution}

    Gate1 -->|Approved| Planner[Planner<br/><i>Sonnet</i>]
    Gate1 -->|Changes requested| SA
    Gate1 -->|Abort| Stop([Pipeline stopped])

    Planner --> CoderA[Coder A<br/><i>Opus</i>]
    Planner --> CoderB[Coder B<br/><i>Opus</i>]
    Planner --> QA[QA<br/><i>Sonnet</i>]

    QA -->|failing tests| CoderA
    QA -->|failing tests| CoderB
    CoderA -->|code ready| TW[Tech Writer<br/><i>Sonnet</i>]
    CoderB -->|code ready| TW

    TW --> Rev[Reviewer<br/><i>Sonnet</i>]

    Rev -->|PASS| Summary[Issue Summary<br/><i>consolidate artifacts</i>]
    Rev -->|FAIL, attempt < N| Planner
    Rev -->|FAIL, attempt >= N| Gate2

    Gate2{HUMAN GATE #2<br/>Review failures}

    Gate2 -->|Fix and retry| Planner
    Gate2 -->|Accept as-is| Summary
    Gate2 -->|Abort| Stop

    Summary --> Commit[Team Lead<br/><i>commit</i>]
    Commit --> Done([Done])
```

### Parallel Execution Detail

```mermaid
graph LR
    subgraph "Design Revision Loop (max 3 iterations)"
        SA[Solution Architect] --> DevOps & Security & Legal
        DevOps --> SA_Rev[Architect reviews]
        Security --> SA_Rev
        Legal --> SA_Rev
        SA_Rev -->|blocking issues| SA
    end

    subgraph "Implementation Phase (parallel if no overlap)"
        CoderA[Coder A<br/>crate X]
        CoderB[Coder B<br/>crate Y]
    end

    SA_Rev -->|ready| Gate1[Gate #1]
    Gate1 --> Planner --> CoderA & CoderB
```

### Coder / QA TDD Loop

```mermaid
sequenceDiagram
    participant P as Planner
    participant QA as QA
    participant C as Coder

    P->>QA: solution RFC + test requirements
    QA->>QA: write tests
    QA->>C: tests (may fail)
    C->>C: implement code
    C->>QA: run tests
    alt tests pass
        QA->>P: tests green
    else tests fail
        QA->>C: failures report
        C->>C: fix code
        C->>QA: re-run tests
    end
```

---

## Agent Model Summary

| Agent | Model | Rationale |
|---|---|---|
| Team Lead | **Haiku** | Classification, git ops -- fast, cheap |
| Researcher | **Sonnet** | Thorough code navigation, fact gathering |
| Solution Architect | **Opus** | Deep architectural reasoning, trade-offs |
| DevOps | **Opus** | Infrastructure impact requires deep analysis |
| Security | **Opus** | Security reasoning must be thorough |
| Legal | **Sonnet** | Compliance checks, less creative reasoning needed |
| Tech Writer | **Sonnet** | Documentation updates, pattern matching |
| Coder | **Opus** | Code generation quality is critical |
| QA | **Sonnet** | Test writing is structured, less creative |
| Reviewer | **Sonnet** | Checklist-based verification |
| Planner | **Sonnet** | Coordination logic, file overlap detection |

## Human Gates

| Gate | Trigger | Presented to user | Options |
|---|---|---|---|
| **#1 Solution** | After design revision loop converges (no blocking issues or max iterations reached) | solution-rfc.md (with revision history) + deployment.md + security-assessment.md + legal-assessment.md + any unresolved blocking findings | Approve / Request changes / Abort |
| **#2 Review** | After N failed review loops | review-report.md + unresolved issues list | Fix and retry / Accept as-is / Abort |

## Artifact Locations

All intermediate artifacts are saved under `.work/<task-id>/`:

```
.work/<task-id>/
  research/
    findings.md                  ← Researcher
  design/
    solution-rfc.md              ← Solution Architect
  design/
    deployment.md                ← DevOps
    metrics.md                   ← DevOps
  design/
    security-assessment.md       ← Security
  design/
    legal-assessment.md          ← Legal
  design/
    test-requirements.md         ← QA
  planning/
    implementation-plan.md       ← Planner
  review/
    review-report.md             ← Reviewer
```

The final issue summary is committed to the repository at:

```
docs/issues/<type>/<issue-slug>.md   ← Issue Summary (step 12)
```

Templates for all artifacts are in `.ai-development/templates/`.

| Template | Agent | Description |
|---|---|---|
| `findings.md` | Researcher | Code references, related crates, types, RFCs, config |
| `solution-rfc.md` | Solution Architect | Problem, architecture, data flow, API, alternatives, plan |
| `deployment.md` | DevOps | Dependencies, config changes, resources, rollback |
| `metrics.md` | DevOps | New metrics, logging, tracing, alerting |
| `security-assessment.md` | Security | Threats, attack vectors, crypto review, mitigations |
| `legal-assessment.md` | Legal | Data classification, GDPR, PSD2, licensing, export controls |
| `test-requirements.md` | QA | Unit/integration/property tests, edge cases, error paths |
| `implementation-plan.md` | Planner | Phases, agent assignments, parallelism, TDD loop |
| `review-report.md` | Reviewer | Pass/fail checklist, issues, scope verification |
| `issue-summary.md` | Team Lead | Consolidated summary of all design artifacts |

## Configuration

```yaml
pipeline:
  design_revision_max_loops: 3
  review_max_loops: 3

  agents:
    team_lead:    { model: haiku }
    researcher:   { model: sonnet, tools: [serena, read, glob, grep, bash] }
    architect:    { model: opus,   tools: [serena, read, glob, grep, websearch, webfetch] }
    devops:       { model: opus,   tools: [serena, read, glob, grep, bash] }
    security:     { model: opus,   tools: [serena, read, glob, grep] }
    legal:        { model: sonnet, tools: [serena, read, glob, grep] }
    tech_writer:  { model: sonnet, tools: [read, write, edit, glob, grep] }
    coder:        { model: opus,   tools: [read, write, edit, bash, glob, grep] }
    qa:           { model: sonnet, tools: [serena, read, write, bash, glob, grep] }
    reviewer:     { model: sonnet, tools: [serena, read, glob, grep, bash] }
    planner:      { model: sonnet, tools: [read, glob, grep] }

  crypto_review:
    trigger_paths:
      - "bdp-sync-commitment-verkle/"
      - "bdp-sync-validator/"
      - "bdp-sync-prover/"
      - "bdp-sync-prover-local/"
    trigger_imports:
      - "ark_"
      - "ed25519"
      - "p384"
      - "hmac"

  git:
    auto_branch: true
    auto_commit: true
    auto_pr: false
```

---

## Task Types

### Feature

Full pipeline. All agents participate. This is the default flow shown
in the "Pipeline Flow - Feature Task" diagram above.

**Stages:**
1. **Team Lead** → classify, branch, ai-rules generate.
2. **Researcher** → full codebase analysis, facts only.
3. **Solution Architect** → solution RFC with architecture, data flow, API.
4. **DevOps + Security + Legal** → parallel assessments.
5. **Solution Architect** → reviews assessment feedback. If blocking issues
   exist and revision count < 3, revises the solution RFC and loops back
   to step 4. Otherwise proceeds.
6. **HUMAN GATE #1** → approve solution RFC + all assessments.
7. **Planner** → split into phases, assign agents, detect overlap.
8. **QA** → write test requirements, write tests.
9. **Coder(s)** → implement (parallel if no file overlap), TDD loop with QA.
10. **Tech Writer** → update affected docs.
11. **Reviewer** → full review. On fail → Planner. After N fails → Gate #2.
12. **Issue Summary** → consolidate all design artifacts into
    `docs/issues/<type>/<slug>.md` using template from
    `.ai-development/templates/issue-summary.md`.
13. **Team Lead** → commit all implementation files **and** the issue
    summary (`docs/issues/<type>/<slug>.md`) together. The summary
    file must be staged and included in the final commit(s).

**Agents involved:** All 11.

---

### Bug Fix

Bug fixes go through an initial assessment to classify the bug scope.
The Researcher diagnoses and classifies, then the Team Lead selects the
appropriate sub-flow.

#### Bug Classification

| Category | Scope | Description |
|---|---|---|
| **Local** | Single module | Bug in one function/module, fix is contained |
| **Cross-module** | Multiple modules | Bug spans module boundaries, fix touches several files |
| **Architectural** | Design flaw | Root cause is a design decision, requires Architect |
| **Integration** | Interface/contract | Bug in how components interact (trait contracts, APIs, wire format) |

#### Bug Fix Flow

```mermaid
graph TD
    User([Bug Report]) --> TL[Team Lead<br/><i>classify, branch</i>]
    TL --> R[Researcher<br/><i>reproduce, diagnose, classify</i>]

    R --> Classification{Bug category?}

    Classification -->|Local| Planner_S[Planner<br/><i>simple plan</i>]
    Classification -->|Cross-module| Planner_S
    Classification -->|Architectural| SA[Solution Architect<br/><i>redesign fix</i>]
    Classification -->|Integration| SA

    SA --> Sec[Security<br/><i>Opus</i>]
    Sec --> SA_Rev[Solution Architect<br/><i>review feedback</i>]
    SA_Rev -->|blocking issues,<br/>revision < 3| SA
    SA_Rev -->|ready| Gate1{HUMAN GATE #1<br/>Approve fix design}
    Gate1 -->|Approved| Planner_F[Planner<br/><i>full plan</i>]
    Gate1 -->|Abort| Stop([Pipeline stopped])

    Planner_S --> QA_S[QA<br/><i>write regression test</i>]
    Planner_F --> QA_F[QA<br/><i>write regression + related tests</i>]

    QA_S --> Coder_S[Coder<br/><i>fix + pass tests</i>]
    QA_F --> Coder_F[Coder<br/><i>fix + pass tests</i>]

    Coder_S --> Rev[Reviewer]
    Coder_F --> TW[Tech Writer] --> Rev

    Rev -->|PASS| Summary[Issue Summary<br/><i>consolidate artifacts</i>]
    Rev -->|FAIL, attempt < N| Planner_Retry[Planner<br/><i>re-assign fixes</i>]
    Rev -->|FAIL, attempt >= N| Gate2{HUMAN GATE #2}

    Planner_Retry --> Coder_S
    Planner_Retry --> Coder_F

    Gate2 -->|Retry| Planner_Retry
    Gate2 -->|Accept| Summary
    Gate2 -->|Abort| Stop

    Summary --> Commit[Team Lead<br/><i>commit</i>]
    Commit --> Done([Done])
```

#### Bug Category → Agent Matrix

| Agent | Local | Cross-module | Architectural | Integration |
|---|---|---|---|---|
| Team Lead | ✓ | ✓ | ✓ | ✓ |
| Researcher | ✓ diagnose | ✓ diagnose | ✓ diagnose | ✓ diagnose |
| Solution Architect | ✗ | ✗ | ✓ redesign | ✓ contract fix |
| DevOps | ✗ | ✗ | if config affected | if wire format affected |
| Security | ✗ | ✗ | ✓ | ✓ |
| Legal | ✗ | ✗ | if data handling changed | ✗ |
| Tech Writer | ✗ | ✗ | ✓ | ✓ |
| Coder | ✓ | ✓ | ✓ | ✓ |
| QA | ✓ regression | ✓ regression | ✓ full | ✓ contract tests |
| Reviewer | ✓ | ✓ | ✓ | ✓ |
| Planner | ✓ simple | ✓ simple | ✓ full | ✓ full |

#### Researcher Responsibilities (Bug Fix)

In addition to standard research, the Researcher must:
1. **Reproduce** the bug (run failing test or construct one).
2. **Isolate** the root cause to specific code paths.
3. **Classify** the bug into one of the four categories.
4. **Document** reproduction steps in `findings.md`.

The Team Lead uses the classification to select Local/Cross-module
(simple flow) or Architectural/Integration (full flow with Architect).

---

### Refactor

Refactors must prove **no behavior change**. The pipeline captures a
baseline before refactoring and compares after.

#### Refactor Flow

```mermaid
graph TD
    User([Refactor Request]) --> TL[Team Lead<br/><i>classify, branch</i>]
    TL --> R[Researcher<br/><i>analyze structure + capture baseline</i>]
    R --> SA[Solution Architect<br/><i>refactoring plan</i>]

    SA --> Sec[Security<br/><i>verify no security regression</i>]
    Sec --> SA_Rev[Solution Architect<br/><i>review feedback</i>]
    SA_Rev -->|blocking issues,<br/>revision < 3| SA
    SA_Rev -->|ready| Gate1{HUMAN GATE #1<br/>Approve refactoring plan}

    Gate1 -->|Approved| Planner[Planner]
    Gate1 -->|Abort| Stop([Pipeline stopped])

    Planner --> QA[QA<br/><i>verify existing tests sufficient</i>]
    Planner --> Coder[Coder<br/><i>refactor</i>]

    Coder --> TW[Tech Writer<br/><i>update docs</i>]
    TW --> Rev[Reviewer<br/><i>strict comparison</i>]

    Rev -->|PASS| Summary[Issue Summary<br/><i>consolidate artifacts</i>]
    Rev -->|FAIL, attempt < N| Planner
    Rev -->|FAIL, attempt >= N| Gate2{HUMAN GATE #2}

    Gate2 -->|Retry| Planner
    Gate2 -->|Accept| Summary
    Gate2 -->|Abort| Stop

    Summary --> Commit[Team Lead<br/><i>commit</i>]
    Commit --> Done([Done])
```

#### Refactor-Specific Behavior

**Researcher (baseline capture):**
- Runs `cargo test --workspace` and saves output to
  `.work/<task-id>/research/baseline-tests.txt`.
- Runs benchmarks (if available) and saves to
  `.work/<task-id>/research/baseline-benchmarks.txt`.
- Documents current code structure, dependency graph, and module
  organization in `findings.md`.

**Solution Architect:**
- Proposes the target structure.
- Identifies migration steps that preserve behavior at each step.
- The solution RFC focuses on structural changes, not new functionality.

**QA:**
- Verifies existing test suite is sufficient to detect regressions.
- If coverage gaps exist, writes additional tests **before** refactoring
  begins (to lock current behavior).
- Does NOT write new-feature tests (refactor adds no features).

**Reviewer (strict verification):**
- Runs `cargo test --workspace`, captures output.
- Diffs test output against `.work/<task-id>/research/baseline-tests.txt`.
- Runs benchmarks, diffs against
  `.work/<task-id>/research/baseline-benchmarks.txt`.
- Flags any test output differences or performance regressions.
- Verifies no new public API was added (scope check).
- Standard code quality checks (clippy, fmt, doc comments).

**Agents skipped:** DevOps (no deployment impact), Legal (no data
changes). Security still runs to verify the refactor doesn't weaken
existing security properties.

#### Refactor Agent Matrix

| Agent | Participates | Notes |
|---|---|---|
| Team Lead | ✓ | |
| Researcher | ✓ | + baseline capture |
| Solution Architect | ✓ | structural plan, no new features |
| DevOps | ✗ | skip unless dependencies change |
| Security | ✓ | verify no security regression |
| Legal | ✗ | skip |
| Tech Writer | ✓ | update docs if structure changes |
| Coder | ✓ | |
| QA | ✓ | lock behavior before refactor, verify after |
| Reviewer | ✓ | strict: test output diff + benchmark diff |
| Planner | ✓ | |

---

### Documentation

Lightest flow. No code changes, no Architect, no assessments.

#### Documentation Flow

```mermaid
graph TD
    User([Documentation Task]) --> TL[Team Lead<br/><i>classify, branch</i>]
    TL --> R[Researcher<br/><i>find outdated/missing docs</i>]
    R --> TW[Tech Writer<br/><i>write/update docs</i>]
    TW --> Rev[Reviewer<br/><i>check accuracy</i>]

    Rev -->|PASS| Commit[Team Lead<br/><i>commit</i>]
    Rev -->|FAIL, attempt < N| TW
    Rev -->|FAIL, attempt >= N| Gate2{HUMAN GATE #2}

    Gate2 -->|Retry| TW
    Gate2 -->|Accept| Commit
    Gate2 -->|Abort| Stop([Pipeline stopped])

    Commit --> Done([Done])
```

#### Documentation-Specific Behavior

**Researcher:**
- Identifies which docs are outdated, missing, or inconsistent with code.
- Finds code references that docs should describe.
- Checks RFC implementation status checklists for accuracy.
- Outputs `findings.md` focused on documentation gaps.

**Tech Writer:**
- Updates RFCs, README, guides, doc comments based on findings.
- Creates new documentation files if the task requires it.
- Ensures consistency between code and documentation.

**Reviewer:**
- Verifies updated docs match current code behavior.
- Checks cross-references (RFC mentions, file paths, type names).
- Checks markdown formatting and link validity.
- Does NOT run cargo test/clippy (no code changes).

**Agents skipped:** Solution Architect, DevOps, Security, Legal, Coder,
QA, Planner.

**No human gate #1** -- documentation doesn't need design approval.
Gate #2 only triggers on repeated review failures.

#### Documentation Agent Matrix

| Agent | Participates | Notes |
|---|---|---|
| Team Lead | ✓ | |
| Researcher | ✓ | finds doc gaps |
| Solution Architect | ✗ | skip |
| DevOps | ✗ | skip |
| Security | ✗ | skip |
| Legal | ✗ | skip |
| Tech Writer | ✓ | primary agent |
| Coder | ✗ | skip |
| QA | ✗ | skip |
| Reviewer | ✓ | doc accuracy only |
| Planner | ✗ | skip |

---

### Task Type Summary

```mermaid
graph LR
    subgraph "Feature (full)"
        F_TL[Team Lead] --> F_R[Researcher] --> F_SA[Architect]
        F_SA --> F_Assess[DevOps + Security + Legal]
        F_Assess -->|revision loop ≤3| F_SA
        F_Assess --> F_Gate[Gate #1]
        F_Gate --> F_Plan[Planner]
        F_Plan --> F_Code[Coder + QA + Tech Writer]
        F_Code --> F_Rev[Reviewer]
    end

    subgraph "Bug Fix (adaptive)"
        B_TL[Team Lead] --> B_R[Researcher]
        B_R --> B_Class{Classify}
        B_Class -->|Simple| B_Plan_S[Planner → Coder → Reviewer]
        B_Class -->|Complex| B_SA[Architect ⇄ Security ≤3 → Gate #1 → ...]
    end

    subgraph "Refactor (strict verify)"
        R_TL[Team Lead] --> R_R[Researcher + baseline]
        R_R --> R_SA[Architect]
        R_SA -->|revision loop ≤3| R_Sec[Security]
        R_Sec --> R_Gate[Gate #1]
        R_Gate --> R_Plan[Planner → QA lock → Coder → Reviewer + diff]
    end

    subgraph "Documentation (light)"
        D_TL[Team Lead] --> D_R[Researcher] --> D_TW[Tech Writer] --> D_Rev[Reviewer]
    end
```

### Agent Participation Per Task Type

| Agent | Feature | Bug (Local) | Bug (Cross) | Bug (Arch) | Bug (Integ) | Refactor | Doc |
|---|---|---|---|---|---|---|---|
| Team Lead | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Researcher | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ + baseline | ✓ |
| Architect | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✗ |
| DevOps | ✓ | ✗ | ✗ | if needed | if needed | ✗ | ✗ |
| Security | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✗ |
| Legal | ✓ | ✗ | ✗ | if needed | ✗ | ✗ | ✗ |
| Tech Writer | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ |
| Coder | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ |
| QA | ✓ | ✓ regr. | ✓ regr. | ✓ full | ✓ contract | ✓ lock | ✗ |
| Reviewer | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ strict | ✓ |
| Planner | ✓ | ✓ simple | ✓ simple | ✓ full | ✓ full | ✓ | ✗ |

### Human Gate Matrix

| Gate | Feature | Bug (Simple) | Bug (Complex) | Refactor | Doc |
|---|---|---|---|---|---|
| **#1 Solution** | ✓ | ✗ | ✓ | ✓ | ✗ |
| **#2 Review** | after N fails | after N fails | after N fails | after N fails | after N fails |

---

## Implementation Approach Assessment

### Requirements Extracted from Process Design

| # | Requirement | Derived from |
|---|---|---|
| R1 | 11 agent roles, each with its own model (Haiku/Sonnet/Opus) | Agent Roster |
| R2 | Per-agent tool restrictions (e.g., Researcher: read-only, Coder: read+write) | Agent Roster |
| R3 | Serena MCP server available to 7 agents | Agent Roster (Researcher, Architect, DevOps, Security, Legal, QA, Reviewer) |
| R4 | Parallel execution: DevOps + Security + Legal simultaneously | Feature flow |
| R5 | Parallel execution: multiple Coder instances on non-overlapping files | Feature flow, Planner |
| R6 | Conditional branching: bug classification → different sub-flows | Bug fix flow |
| R7 | Inner TDD loop: QA writes tests → Coder implements → re-run on fail | Feature/Bug/Refactor flows |
| R8 | Review loop with escalation: Reviewer → Planner → after N fails → human | All flows |
| R9 | Human gates: pause pipeline, present documents, wait for approve/reject/abort | Feature, Bug (complex), Refactor |
| R10 | Artifact passing: agents write to `.work/<task-id>/`, subsequent agents read | All flows |
| R11 | File scope isolation: parallel Coders restricted to assigned file sets | Planner |
| R12 | Git automation: branch creation, conventional commits | Team Lead |

### Option A: Claude Agent SDK (Python)

Python library providing Claude Code's agentic loop as a programmable API.

**How it works:**
- `ClaudeAgentOptions(model=..., allowed_tools=..., mcp_servers=...)` per agent
- `asyncio.gather()` for parallel execution
- `query()` for one-shot tasks, `ClaudeSDKClient` for multi-turn sessions
- Custom `can_use_tool` callback for file scope isolation

**Requirement coverage:**

| Req | Status | How |
|---|---|---|
| R1 models | ✅ | `ClaudeAgentOptions(model="opus")` per session |
| R2 tools | ✅ | `allowed_tools=["Read", "Grep"]` per session |
| R3 Serena | ✅ | `mcp_servers={"serena": config}` per session |
| R4 parallel assess | ✅ | `asyncio.gather(devops(), security(), legal())` |
| R5 parallel coders | ✅ | `asyncio.gather(coder_a(), coder_b())` |
| R6 branching | ✅ | Python `if/elif` on Researcher output |
| R7 TDD loop | ✅ | Python `while` loop around QA + Coder |
| R8 review loop | ✅ | Python `for attempt in range(N)` |
| R9 human gates | ✅ | `input()` in terminal or custom callback |
| R10 artifacts | ✅ | Agents use Write/Read tools on `.work/` |
| R11 file isolation | ✅ | `can_use_tool` callback blocks out-of-scope edits |
| R12 git | ✅ | Bash tool in Team Lead session |

**Strengths:**
- Full programmatic control over flow, branching, loops
- Native async parallelism
- Per-agent MCP server configuration
- Custom permission callbacks for file isolation
- All orchestration logic is testable Python code

**Weaknesses:**
- Requires Python project setup alongside Rust workspace
- No built-in UI for human gates (terminal `input()` only)
- Each `query()` call starts fresh context -- must pass artifacts via files
- Agent SDK maturity: relatively new, API may evolve

**Effort:** High initial setup, low ongoing maintenance.

---

### Option B: Claude CLI `-p` Subprocess Orchestration

Bash/Python script that invokes `claude -p` as subprocesses.

**How it works:**
- `claude -p "prompt" --model sonnet --allowedTools "Read,Grep" --output-format json`
- `--mcp-config ./serena.json` per invocation
- Shell `&` + `wait` or Python `asyncio.create_subprocess_exec` for parallelism
- Parse JSON output, pass to next step

**Requirement coverage:**

| Req | Status | How |
|---|---|---|
| R1 models | ✅ | `--model haiku` flag per invocation |
| R2 tools | ✅ | `--allowedTools "Read,Grep"` flag |
| R3 Serena | ✅ | `--mcp-config serena.json` per invocation |
| R4 parallel assess | ✅ | Background processes + wait |
| R5 parallel coders | ⚠️ | Possible but risky -- file conflicts without worktrees |
| R6 branching | ✅ | Shell/Python conditionals on JSON output |
| R7 TDD loop | ✅ | Shell/Python loop |
| R8 review loop | ✅ | Shell/Python loop |
| R9 human gates | ❌ | `-p` is non-interactive, no way to pause and show docs |
| R10 artifacts | ✅ | Agents write to `.work/`, next invocation reads |
| R11 file isolation | ❌ | No `can_use_tool` callback; worktrees are heavy |
| R12 git | ✅ | Bash in script |

**Strengths:**
- Simplest setup -- no Python deps beyond `subprocess`
- Each invocation is fully isolated
- Structured JSON output for piping

**Weaknesses:**
- **No human gates** -- `-p` mode cannot pause for interactive input
- **No file isolation** -- no per-agent permission callbacks
- Each invocation is fresh session -- no context continuity
- No `--agent` flag to reference `.claude/agents/` definitions
- Parallel Coders on same repo can corrupt each other's writes

**Effort:** Low setup, high ongoing friction (no gates, no isolation).

**Verdict:** Missing R9 (human gates) and R11 (file isolation) are
**blockers** for our process. Not viable as primary approach.

---

### Option C: Claude Code Subagents + Hooks

Use `.claude/agents/*.md` definitions within interactive Claude Code sessions.

**How it works:**
- Define agents in `.claude/agents/researcher.md` etc. with YAML frontmatter
- Main Claude Code session spawns them via `Task` tool
- Hooks in `.claude/settings.json` for pre/post tool validation
- Agent Teams (experimental) for parallel execution

**Requirement coverage:**

| Req | Status | How |
|---|---|---|
| R1 models | ✅ | `model: opus` in agent frontmatter |
| R2 tools | ✅ | `tools: [Read, Grep]` in agent frontmatter |
| R3 Serena | ✅ | `mcpServers` in agent frontmatter |
| R4 parallel assess | ⚠️ | Agent Teams (experimental, disabled by default) |
| R5 parallel coders | ⚠️ | Agent Teams; standard subagents are sequential |
| R6 branching | ⚠️ | Main conversation decides, not programmatic |
| R7 TDD loop | ✅ | Main conversation orchestrates loop |
| R8 review loop | ✅ | Main conversation + hooks |
| R9 human gates | ✅ | Native terminal UI, permission prompts |
| R10 artifacts | ✅ | File tools write/read `.work/` |
| R11 file isolation | ⚠️ | `isolation: worktree` per subagent, but heavy |
| R12 git | ✅ | Bash in main session |

**Strengths:**
- Best human gate experience -- native terminal UI with context
- Agent definitions are declarative markdown (easy to maintain)
- Hooks provide hard enforcement (block edits, validate commands)
- No separate Python project needed

**Weaknesses:**
- **Parallel execution is experimental** (Agent Teams)
- **No programmatic flow control** -- relies on Claude deciding what to do next
- Subagents cannot spawn other subagents (no nesting)
- Branching logic depends on Claude's interpretation, not deterministic code
- Context window pressure: orchestrating 11 agents in one conversation

**Effort:** Low setup, but soft enforcement on flow ordering.

**Verdict:** Strong for human gates and agent definitions, weak for
**deterministic flow control** (R6 branching) and **parallelism** (R4, R5).

---

### Option D: LangGraph + Anthropic API

Graph-based workflow framework with Claude as the LLM backend.

**How it works:**
- Define pipeline as a state graph with nodes and edges
- Each node calls Anthropic API directly
- Conditional edges for branching
- Parallel branches via graph topology

**Requirement coverage:**

| Req | Status | How |
|---|---|---|
| R1 models | ✅ | Different model per node |
| R2 tools | ❌ | No Claude Code tool system (Read/Write/Edit) |
| R3 Serena | ❌ | No MCP server support |
| R4 parallel assess | ✅ | Native parallel branches |
| R5 parallel coders | ✅ | Native parallel branches |
| R6 branching | ✅ | `add_conditional_edges()` |
| R7 TDD loop | ✅ | Cycle edges in graph |
| R8 review loop | ✅ | Conditional cycle with counter |
| R9 human gates | ⚠️ | Custom node with `input()` |
| R10 artifacts | ⚠️ | Custom file I/O in each node |
| R11 file isolation | ❌ | No tool permission system |
| R12 git | ⚠️ | Custom subprocess calls |

**Strengths:**
- Best graph visualization and conditional logic
- Built for complex workflows with cycles
- State management across nodes

**Weaknesses:**
- **No MCP server support** -- cannot use Serena
- **No Claude Code tools** -- agents lose Read/Write/Edit/Bash
- Would need to shell out to `claude -p` from each node, losing the benefit
- Adds framework complexity without adding agent capability

**Effort:** High setup, and you still need Claude Code underneath.

**Verdict:** **Not viable.** Missing R2 (tools), R3 (Serena) are
fundamental blockers. LangGraph adds orchestration but removes agent
capability.

---

### Option E: Hybrid -- Python Orchestrator + Claude Agent SDK

Python script for flow control, Agent SDK for individual agent execution.

**How it works:**
- Python orchestrator owns the pipeline: branching, loops, gates, parallelism
- Each agent is a function calling `query()` with agent-specific options
- Serena MCP server shared across sessions via config
- Human gates via terminal `input()` with rich document display
- File isolation via `can_use_tool` callback

**Requirement coverage:**

| Req | Status | How |
|---|---|---|
| R1 models | ✅ | `ClaudeAgentOptions(model=...)` per agent |
| R2 tools | ✅ | `allowed_tools=[...]` per agent |
| R3 Serena | ✅ | `mcp_servers={"serena": config}` per agent |
| R4 parallel assess | ✅ | `asyncio.gather()` |
| R5 parallel coders | ✅ | `asyncio.gather()` + `can_use_tool` scope |
| R6 branching | ✅ | Python `if/elif` |
| R7 TDD loop | ✅ | Python `while` |
| R8 review loop | ✅ | Python `for` + escalation logic |
| R9 human gates | ✅ | `input()` + `rich` library for document display |
| R10 artifacts | ✅ | File tools write/read `.work/` |
| R11 file isolation | ✅ | `can_use_tool` callback per Coder instance |
| R12 git | ✅ | Bash tool or `subprocess` |

This is effectively Option A with explicit hybrid framing. The
distinction is that agent definitions could also be loaded from
`.claude/agents/*.md` files and parsed, giving a declarative layer on
top of programmatic control.

**Strengths:**
- All 12 requirements covered
- Deterministic flow control (Python, not LLM interpretation)
- Declarative agent definitions (markdown) + programmatic orchestration
- Testable orchestration logic (unit tests on the Python pipeline)
- Custom terminal UI for human gates (can render markdown, tables)

**Weaknesses:**
- Highest implementation effort
- Requires Python project alongside Rust workspace
- Agent SDK maturity risk
- Two systems to maintain (Python orchestrator + ai-rules)

**Effort:** Highest initial, but most maintainable long-term.

---

### Comparison Matrix

| Requirement | A: SDK | B: CLI | C: Subagents | D: LangGraph | E: Hybrid |
|---|---|---|---|---|---|
| R1 Per-agent models | ✅ | ✅ | ✅ | ✅ | ✅ |
| R2 Per-agent tools | ✅ | ✅ | ✅ | ❌ | ✅ |
| R3 Serena MCP | ✅ | ✅ | ✅ | ❌ | ✅ |
| R4 Parallel assessments | ✅ | ✅ | ⚠️ | ✅ | ✅ |
| R5 Parallel coders | ✅ | ⚠️ | ⚠️ | ✅ | ✅ |
| R6 Conditional branching | ✅ | ✅ | ⚠️ | ✅ | ✅ |
| R7 TDD loop | ✅ | ✅ | ✅ | ✅ | ✅ |
| R8 Review + escalation | ✅ | ✅ | ✅ | ✅ | ✅ |
| R9 Human gates | ✅ | ❌ | ✅ | ⚠️ | ✅ |
| R10 Artifact passing | ✅ | ✅ | ✅ | ⚠️ | ✅ |
| R11 File isolation | ✅ | ❌ | ⚠️ | ❌ | ✅ |
| R12 Git automation | ✅ | ✅ | ✅ | ⚠️ | ✅ |
| **Score** | **12/12** | **9/12** | **9.5/12** | **7.5/12** | **12/12** |

### Eliminated Options

| Option | Reason |
|---|---|
| **B: CLI subprocess** | No human gates (R9), no file isolation (R11) -- both are hard requirements |
| **D: LangGraph** | No Claude Code tools (R2), no MCP (R3) -- agents would lose core capabilities |

### Viable Options

| Option | Best for | Trade-off |
|---|---|---|
| **A/E: Agent SDK** | Full deterministic control, all requirements met | Highest effort, requires Python |
| **C: Subagents** | Lowest effort, best human gate UX | Parallelism experimental, flow control is soft |

### Recommendation

**Primary: Option A/E (Agent SDK with Python orchestrator).**

It is the only approach that covers all 12 requirements with hard
enforcement. The pipeline flow is deterministic Python code, not LLM
interpretation. Every branch, loop, gate, and parallel fan-out is
explicit.

**Fallback: Option C (Subagents) for rapid prototyping.**

Start with `.claude/agents/*.md` definitions to validate agent prompts
and tool sets. Once agent behavior is tuned, migrate the orchestration
to the Python pipeline. The agent definitions (system prompts, model
choices, tool restrictions) carry over directly.

### Suggested Implementation Strategy

```
Phase 1: Define agents as .claude/agents/*.md (Option C)
         Test each agent individually in Claude Code sessions.
         Validate prompts, tool sets, artifact templates.

Phase 2: Build Python orchestrator skeleton (Option A/E)
         Implement flow control: branching, loops, gates.
         Use hardcoded prompts first, then load from .md files.

Phase 3: Wire agents into orchestrator
         Connect SDK sessions with per-agent configs.
         Add Serena MCP, file isolation callbacks.

Phase 4: Add parallelism
         asyncio.gather() for assessments and coders.
         Test file isolation under parallel execution.

Phase 5: Polish human gates
         Rich terminal UI for document presentation.
         Approve/reject/abort flow with context display.
```
