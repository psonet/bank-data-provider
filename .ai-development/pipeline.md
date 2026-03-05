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
| **Tools** | Serena (MCP), Read, Glob, Grep, Bash (read-only), WebSearch, WebFetch |
| **Runs** | Early -- before any design or planning |

**Responsibilities:**
- **Codebase research**: identifies which parts of the application relate to the
  task. Finds all relevant: files, modules, traits, types, dependencies, RFCs,
  docs, tests.
- **External research**: fetches API documentation, integration guides, library
  docs, protocol specifications, and other external references relevant to the
  task. Required when the task involves a new provider integration, new
  dependency, or protocol/standard. Optional but encouraged for crypto
  primitives, gRPC patterns, and third-party formats.
- Assembles findings into structured markdown with code references, file paths,
  and external source URLs.
- Cross-references external documentation against codebase implementation to
  note gaps and discrepancies.
- **Facts only** -- describes what exists, never proposes solutions or judges
  implementation approaches.

**Constraints:**
- Must NOT include implementation suggestions ("we should change X").
- Must ONLY state facts ("module X depends on Y, trait Z is implemented in
  file W", "Plaid's /transactions/sync returns added/modified/removed arrays").
- External facts must cite the source URL and access date.
- Must NOT copy large blocks of API documentation verbatim -- summarize and
  reference.

**Input:** Classified task from Team Lead.
**Output:**
- `.work/<type>/<slug>/research/findings.md` -- codebase research with code
  references.
- `.work/<type>/<slug>/research/external-research.md` -- external research with API
  models, auth flows, data schemas, rate limits, and source URLs. Only produced
  when the task involves external APIs, libraries, or standards.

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

**Input:** Research findings from Researcher (codebase findings + external
research if produced). On revision: assessment documents.
**Output:** `.work/<type>/<slug>/design/solution-rfc.md` -- RFC with diagrams,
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
- `.work/<type>/<slug>/design/deployment.md` -- deployment impact analysis.
- `.work/<type>/<slug>/design/metrics.md` -- observability/metrics recommendations.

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
**Output:** `.work/<type>/<slug>/design/security-assessment.md`.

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
**Output:** `.work/<type>/<slug>/design/legal-assessment.md`.

---

### 7. Tech Writer

| Attribute | Value |
|---|---|
| **Model** | Sonnet |
| **Tools** | Read, Write, Edit, Glob, Grep |
| **Runs** | During implementation phase (after code changes) AND after final review PASS |

**Responsibilities:**
- Identifies which existing docs are affected by code changes (RFCs, README,
  `new-provider-guide.md`, `data-flow-and-classification.md`, doc comments).
- Updates affected documents to be consistent with the new code.
- Ensures doc comments exist on all new public items.
- **Issue Summary (post-review PASS):** After the Reviewer produces a
  PASS verdict, the Tech Writer generates the issue summary at
  `docs/issues/<type>/<slug>.md` using the template at
  `.ai-development/templates/issue-summary.md`. This is the final
  documentation step before commit.

**Input:** Implementation diff + Solution RFC + all design assessments +
final review report.
**Output:** Updated documentation files + `docs/issues/<type>/<slug>.md`.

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
- `.work/<type>/<slug>/design/test-requirements.md` -- testing strategy.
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

**Review-after-fix rule (MANDATORY):** After the Planner re-assigns
fixes and the Coder/QA resolve all blocking issues, the Reviewer
**MUST be re-invoked** for a fresh review attempt. The pipeline MUST
NOT proceed to the Issue Summary step (or any subsequent step) while
the latest review report has a FAIL verdict. Each fix cycle produces a
new review attempt (incrementing the attempt counter). Only a PASS
verdict unlocks the Issue Summary and commit steps.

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
**Output:** `.work/<type>/<slug>/review/review-report.md` -- structured pass/fail.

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

    TL --> R[Researcher<br/><i>Sonnet — code + external</i>]
    R --> SA[Solution Architect<br/><i>Opus</i>]

    SA --> DevOps[DevOps<br/><i>Sonnet</i>]
    SA --> Sec[Security<br/><i>Sonnet</i>]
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
| Researcher | **Sonnet** | Thorough code navigation, fact gathering, external API/library research |
| Solution Architect | **Opus** | Deep architectural reasoning, trade-off analysis |
| DevOps | **Sonnet** | Checklist-based deployment analysis |
| Security | **Sonnet** | Structured methodology with confidence thresholds reduces need for raw reasoning |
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

All intermediate artifacts are saved under `.work/<type>/<slug>/`:

```
.work/<type>/<slug>/
  issue.md                       ← Team Lead (issue definition + acceptance criteria)
  research/
    findings.md                  ← Researcher (codebase)
    external-research.md         ← Researcher (external APIs, libs, standards)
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
docs/issues/<type>/<issue-slug>.md   ← Issue Summary (step 13)
```

**`.work/` is gitignored.** Intermediate design artifacts are NOT
committed. The issue summary at `docs/issues/<type>/<slug>.md` is the
sole committed record of the design process. It MUST be self-contained
— all relevant design decisions, assessment findings, and review
results are summarized inline. The issue summary MUST NOT contain
links or references to `.work/` paths.

Templates for all artifacts are in `.ai-development/templates/`.

| Template | Agent | Description |
|---|---|---|
| `findings.md` | Researcher | Code references, related crates, types, RFCs, config |
| `external-research.md` | Researcher | API docs, auth flows, data models, rate limits, source URLs |
| `solution-rfc.md` | Solution Architect | Problem, architecture, data flow, API, alternatives, plan |
| `deployment.md` | DevOps | Dependencies, config changes, resources, rollback |
| `metrics.md` | DevOps | New metrics, logging, tracing, alerting |
| `security-assessment.md` | Security | Threats, attack vectors, crypto review, mitigations |
| `legal-assessment.md` | Legal | Data classification, GDPR, PSD2, licensing, export controls |
| `test-requirements.md` | QA | Unit/integration/property tests, edge cases, error paths |
| `implementation-plan.md` | Planner | Phases, agent assignments, parallelism, TDD loop |
| `review-report.md` | Reviewer | Pass/fail checklist, issues, scope verification |
| `issue-summary.md` | Team Lead | Consolidated summary of all design artifacts |

### Artifact Production Matrix

| Artifact | Feature | Bug (Simple) | Bug (Complex) | Refactor | Doc |
|---|---|---|---|---|---|
| `issue.md` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `research/findings.md` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `research/external-research.md` | if needed | if needed | if needed | — | — |
| `research/baseline-tests.md` | — | — | — | ✓ | — |
| `research/baseline-benchmarks.md` | — | — | — | if available | — |
| `design/solution-rfc.md` | ✓ | — | ✓ | ✓ | — |
| `design/deployment.md` | ✓ | — | if needed | — | — |
| `design/metrics.md` | ✓ | — | if needed | — | — |
| `design/security-assessment.md` | ✓ | — | ✓ | ✓ | — |
| `design/legal-assessment.md` | ✓ | — | if needed | — | — |
| `design/test-requirements.md` | ✓ | ✓ | ✓ | ✓ | — |
| `planning/implementation-plan.md` | ✓ | ✓ | ✓ | ✓ | — |
| `review/review-report.md` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `docs/issues/<type>/<slug>.md` | ✓ | ✓ | ✓ | ✓ | — |

- **✓** = always produced.
- **if needed** = produced only when the agent participates (see Agent Participation Matrix).
- **—** = never produced for this task type.

## Configuration

```yaml
pipeline:
  design_revision_max_loops: 3
  review_max_loops: 3

  agents:
    team_lead:    { model: haiku,  tools: [bash, read, write, task, askuserquestion] }
    researcher:   { model: sonnet, tools: [read, write, glob, grep, bash, websearch, webfetch, askuserquestion, mcp__serena] }
    architect:    { model: opus,   tools: [read, write, glob, grep, bash, websearch, webfetch, mcp__serena] }
    devops:       { model: sonnet, tools: [read, write, glob, grep, bash, mcp__serena] }
    security:     { model: sonnet, tools: [read, write, glob, grep, bash, mcp__serena] }
    legal:        { model: sonnet, tools: [read, write, glob, grep, bash, mcp__serena] }
    tech_writer:  { model: sonnet, tools: [read, write, edit, glob, grep, bash, mcp__serena] }
    coder:        { model: opus,   tools: [read, write, edit, bash, glob, grep, mcp__serena] }
    qa:           { model: sonnet, tools: [read, write, bash, glob, grep, mcp__serena] }
    reviewer:     { model: sonnet, tools: [read, write, glob, grep, bash, mcp__serena] }
    planner:      { model: sonnet, tools: [read, write, glob, grep, bash, mcp__serena] }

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

#### Feature Stages

| # | Agent | Action | Artifact(s) produced |
|---|---|---|---|
| 1 | **Team Lead** | classify, branch, ai-rules generate | `.work/<type>/<slug>/` directory |
| 2 | **Team Lead** | write issue definition with acceptance criteria, ask user for confirmation | `issue.md` |
| 3 | **Researcher** | codebase analysis + external research | `research/findings.md`, `research/external-research.md` _(if needed)_ |
| 4 | **Solution Architect** | solution RFC with architecture, data flow, API | `design/solution-rfc.md` |
| 5 | **DevOps + Security + Legal** | parallel assessments | `design/deployment.md`, `design/metrics.md`, `design/security-assessment.md`, `design/legal-assessment.md` |
| 6 | **Solution Architect** | review assessment feedback; revise if blocking (≤ 3 loops) | `design/solution-rfc.md` _(updated)_ |
| 7 | **HUMAN GATE #1** | approve solution RFC + all assessments | — |
| 8 | **Planner** | split into phases, assign agents, detect overlap | `planning/implementation-plan.md` |
| 9 | **QA** | write test requirements, write tests | `design/test-requirements.md`, test source files |
| 10 | **Coder(s)** | implement (parallel if no file overlap), TDD loop with QA | code changes |
| 11 | **Tech Writer** | update affected docs | doc file changes |
| 12 | **Reviewer** | full review; on FAIL → Planner (step 12a); after N fails → Gate #2 | `review/review-report.md` |
| 12a | _Review-fix loop:_ **Planner** re-assigns fixes to **Coder/QA**, then **Reviewer** re-runs (back to step 12). This loop repeats until PASS or N failures. | — |
| 13 | **Tech Writer** | generate issue summary from template (ONLY after Reviewer PASS) | `docs/issues/<type>/<slug>.md` |
| 14 | **Team Lead** | commit all files including issue summary | git commit |

**Step 12 → 13 gate:** The pipeline MUST NOT proceed from step 12 to
step 13 unless the latest `review/review-report.md` has verdict PASS.
A FAIL verdict always routes back through step 12a.

**Step 13 rules:** The issue summary MUST be self-contained. It
summarizes all design decisions, security/legal/devops assessments,
test coverage, and review results inline. It MUST NOT contain links
or references to `.work/` directory artifacts because `.work/` is
gitignored. The issue summary is the only committed record of the
design process.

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

    SA --> Sec[Security<br/><i>Sonnet</i>]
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

#### Bug Fix Stages (Simple — Local / Cross-module)

| # | Agent | Action | Artifact(s) produced |
|---|---|---|---|
| 1 | **Team Lead** | classify, branch, ai-rules generate | `.work/<type>/<slug>/` directory |
| 2 | **Team Lead** | write issue definition with acceptance criteria, ask user for confirmation | `issue.md` |
| 3 | **Researcher** | diagnose, reproduce, classify bug category | `research/findings.md` |
| 4 | **Planner** | simple single-phase plan | `planning/implementation-plan.md` |
| 5 | **QA** | write regression test | `design/test-requirements.md`, test source files |
| 6 | **Coder** | fix code, TDD loop with QA | code changes |
| 7 | **Reviewer** | review; on FAIL → Planner (step 7a); after N fails → Gate #2 | `review/review-report.md` |
| 7a | _Review-fix loop:_ **Planner** re-assigns fixes, then **Reviewer** re-runs (back to step 7). Repeats until PASS or N failures. | — |
| 8 | **Tech Writer** | generate issue summary from template (ONLY after Reviewer PASS) | `docs/issues/<type>/<slug>.md` |
| 9 | **Team Lead** | commit all files including issue summary | git commit |

**Agents involved:** Team Lead, Researcher, Planner, QA, Coder, Reviewer, Tech Writer.

#### Bug Fix Stages (Complex — Architectural / Integration)

| # | Agent | Action | Artifact(s) produced |
|---|---|---|---|
| 1 | **Team Lead** | classify, branch, ai-rules generate | `.work/<type>/<slug>/` directory |
| 2 | **Team Lead** | write issue definition with acceptance criteria, ask user for confirmation | `issue.md` |
| 3 | **Researcher** | diagnose, reproduce, classify bug category | `research/findings.md`, `research/external-research.md` _(if needed)_ |
| 4 | **Solution Architect** | design fix in solution RFC | `design/solution-rfc.md` |
| 5 | **Security** _(+ DevOps/Legal if needed)_ | assessment(s) | `design/security-assessment.md`, `design/deployment.md` _(if needed)_, `design/legal-assessment.md` _(if needed)_ |
| 6 | **Solution Architect** | review assessment feedback; revise if blocking (≤ 3 loops) | `design/solution-rfc.md` _(updated)_ |
| 7 | **HUMAN GATE #1** | approve fix design | — |
| 8 | **Planner** | full plan, assign agents, detect overlap | `planning/implementation-plan.md` |
| 9 | **QA** | write regression + related tests | `design/test-requirements.md`, test source files |
| 10 | **Coder** | fix code, TDD loop with QA | code changes |
| 11 | **Tech Writer** | update affected docs | doc file changes |
| 12 | **Reviewer** | full review; on FAIL → Planner (step 12a); after N fails → Gate #2 | `review/review-report.md` |
| 12a | _Review-fix loop:_ **Planner** re-assigns fixes, then **Reviewer** re-runs (back to step 12). Repeats until PASS or N failures. | — |
| 13 | **Tech Writer** | generate issue summary from template (ONLY after Reviewer PASS) | `docs/issues/<type>/<slug>.md` |
| 14 | **Team Lead** | commit all files including issue summary | git commit |

**Agents involved:** All except those marked "✗" in the agent matrix below.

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

#### Refactor Stages

| # | Agent | Action | Artifact(s) produced |
|---|---|---|---|
| 1 | **Team Lead** | classify, branch, ai-rules generate | `.work/<type>/<slug>/` directory |
| 2 | **Team Lead** | write issue definition with acceptance criteria, ask user for confirmation | `issue.md` |
| 3 | **Researcher** | analyze current structure, capture baseline tests + benchmarks | `research/findings.md`, `research/baseline-tests.md`, `research/baseline-benchmarks.md` |
| 4 | **Solution Architect** | refactoring plan (structural changes only, no new features) | `design/solution-rfc.md` |
| 5 | **Security** | verify no security regression | `design/security-assessment.md` |
| 6 | **Solution Architect** | review assessment feedback; revise RFC if blocking issues (up to 3 loops back to step 4) | `design/solution-rfc.md` _(revised)_ |
| 7 | **HUMAN GATE #1** | approve refactoring plan | — |
| 8 | **Planner** | split into phases, assign agents, detect overlap | `planning/implementation-plan.md` |
| 9 | **QA** | verify existing tests sufficient, write locking tests if gaps | `design/test-requirements.md`, test files |
| 10 | **Coder** | refactor code, TDD loop with QA | source files |
| 11 | **Tech Writer** | update affected docs | doc files |
| 12 | **Reviewer** | strict review with baseline test/benchmark diff. On FAIL → Planner (step 12a). After N fails → Gate #2 | `review/review-report.md` |
| 12a | _Review-fix loop:_ **Planner** re-assigns fixes, then **Reviewer** re-runs (back to step 12). Repeats until PASS or N failures. | — |
| 13 | **Tech Writer** | generate issue summary from template (ONLY after Reviewer PASS) | `docs/issues/<type>/<slug>.md` |
| 14 | **Team Lead** | commit all files including issue summary | git commit |

**Agents involved:** Team Lead, Researcher, Solution Architect, Security,
Planner, QA, Coder, Tech Writer, Reviewer. DevOps only if dependencies
change. Legal skipped.

#### Refactor-Specific Behavior

**Researcher (baseline capture):**
- Runs `cargo test --workspace` and saves output to
  `.work/<type>/<slug>/research/baseline-tests.md`.
- Runs benchmarks (if available) and saves to
  `.work/<type>/<slug>/research/baseline-benchmarks.md`.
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
- Diffs test output against `.work/<type>/<slug>/research/baseline-tests.md`.
- Runs benchmarks, diffs against
  `.work/<type>/<slug>/research/baseline-benchmarks.md`.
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

#### Documentation Stages

| # | Agent | Action | Artifact(s) produced |
|---|---|---|---|
| 1 | **Team Lead** | classify, branch, ai-rules generate | `.work/<type>/<slug>/` directory |
| 2 | **Team Lead** | write issue definition with acceptance criteria, ask user for confirmation | `issue.md` |
| 3 | **Researcher** | find outdated/missing docs, check RFC implementation status checklists | `research/findings.md` |
| 4 | **Tech Writer** | write/update docs based on findings | doc files |
| 5 | **Reviewer** | check accuracy. On fail → Tech Writer. After N fails → Gate #2 | `review/review-report.md` |
| 6 | **Team Lead** | commit | git commit |

**Agents involved:** Team Lead, Researcher, Tech Writer, Reviewer.

**No Issue Summary** — documentation changes are lightweight and do not
require design artifact consolidation.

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

