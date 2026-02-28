# AI Development Pipeline

Execute the multi-agent development pipeline for this task:

**Task:** $ARGUMENTS

## Instructions

Read the full pipeline specification at `.ai-development/pipeline.md` and
the agent templates at `.ai-development/templates/`. Then follow the protocol below.

## Pipeline Protocol

### Step 1: Team Lead — Classify and Initialize

Launch the `team-lead` agent to:
1. Classify the task type (feature, fix, refactor, doc, chore).
2. Create a branch: `git checkout -b <type>/<description>`.
3. Run `ai-rules generate` and read the generated rules.
4. Create the work directory: `.work/<task-id>/research/`, `design/`,
   `planning/`, `review/`.
5. Determine which agents are needed (see agent matrix in `.ai-development/pipeline.md`).

### Step 2: Researcher — Analyze Codebase

Launch the `researcher` agent. It produces `.work/<task-id>/research/findings.md`
containing code references, affected crates, types, and dependencies.
Facts only — no suggestions.

### Step 3: Solution Architect — Design Solution

Launch the `solution-architect` agent. It reads findings and produces
`.work/<task-id>/design/solution-rfc.md` (RFC-style with architecture
diagrams, data flow, API design, alternatives).

### Step 4: Parallel Assessments

Launch these three agents **in parallel** (use multiple Task tool calls
in a single message):
- `security` agent → `.work/<task-id>/design/security-assessment.md`
- `devops` agent → `.work/<task-id>/design/deployment.md` + `metrics.md`
- `legal` agent → `.work/<task-id>/design/legal-assessment.md`

### Step 5: Design Revision Loop (max 3 iterations)

If any assessment has **Blocking** findings:
1. Launch `solution-architect` again with the blocking feedback.
2. It revises the RFC (adds Revision History section).
3. Re-run the affected assessments (step 4).
4. Repeat up to 3 times.

### Step 6: Human Gate #1 — Solution Approval

Present all design documents to the user. Ask:
**"Approve / Request changes / Abort"**

- **Approve** → proceed to step 7.
- **Request changes** → go to step 3 with user feedback.
- **Abort** → stop pipeline.

### Step 7: Planner — Implementation Plan

Launch the `planner` agent. It reads the approved RFC + all assessments
and produces `.work/<task-id>/implementation-plan.md` with phases, file
assignments, and parallelism.

### Step 8: Implementation (TDD Loop)

For each phase from the plan:
1. Launch `qa` agent to write test requirements and tests.
2. Launch `coder` agent to implement the code.
3. Run `cargo test --workspace`, `cargo check --workspace`.
4. If tests fail → Coder fixes → re-run. Loop until green.
5. Multiple Coder instances can run in parallel on non-overlapping file sets.

### Step 9: Tech Writer — Documentation

Launch the `tech-writer` agent to update affected documentation
(RFCs, README, guides, doc comments).

### Step 10: Reviewer — Final Review

Launch the `reviewer` agent. It checks the full diff against the RFC:
code quality, test coverage, scope compliance, security requirements.
Produces `.work/<task-id>/review/review-report.md`.

- **PASS** → proceed to step 11.
- **FAIL** (attempt < 3) → go to step 7 (Planner re-assigns fixes).
- **FAIL** (attempt >= 3) → Human Gate #2.

### Step 11: Human Gate #2 (if needed)

Present review report to user. Ask:
**"Fix and retry / Accept as-is / Abort"**

### Step 12: Issue Summary — Consolidate Artifacts

After the review passes (or is accepted as-is), generate an issue summary
document that consolidates all design artifacts into a single reference:

1. Read all design documents: solution RFC, security assessment, deployment
   analysis, legal assessment, metrics, implementation plan, review report.
2. Write a summary to `docs/issues/<type>/<issue-slug>.md` using the
   template from `.ai-development/templates/issue-summary.md`.
3. The summary must include: overview, architecture diagram (Mermaid),
   key design decisions, affected files, security findings, DevOps impact,
   legal notes, test coverage, review verdict, and open items.

### Step 13: Team Lead — Commit

Launch the `team-lead` agent to:
1. Run `cargo fmt --all`.
2. Stage changed files (exclude `.work/`, `.env`, secrets).
3. Create a conventional commit referencing the RFC.

## Task Type Shortcuts

| Type | Skip |
|------|------|
| **doc** | Steps 3-7, 8 (use Tech Writer directly after Researcher) |
| **fix** (local) | Steps 3-6 (Planner after Researcher, no Architect) |
| **chore** | Steps 4-6 (no parallel assessments, no gate #1) |

## Artifact Template Locations

All templates are in `.ai-development/templates/`:
- `findings.md`, `solution-rfc.md`, `deployment.md`, `metrics.md`
- `security-assessment.md`, `legal-assessment.md`, `test-requirements.md`
- `implementation-plan.md`, `review-report.md`, `issue-summary.md`
