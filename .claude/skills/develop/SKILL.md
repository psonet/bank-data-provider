---
name: develop
description: >
  Run the full AI development pipeline for a task. Classifies,
  researches, designs, implements, reviews, and commits.
disable-model-invocation: true
argument-hint: "<task description>"
---

# AI Development Pipeline

Execute the multi-agent development pipeline for:

**Task:** $ARGUMENTS

## How to run

1. Read the pipeline specification: `.ai-development/pipeline.md`
2. Read the artifact templates: `.ai-development/templates/`
3. Spawn the **team-lead** agent via the `Task` tool with the task
   description above.

The team-lead orchestrates the entire pipeline:
- Classifies the task type and creates the branch
- Writes `issue.md` with acceptance criteria and asks user to confirm
- Spawns all required agents in sequence (with parallel execution
  where the pipeline allows)
- Manages human gates for solution approval and review escalation
- Produces the final commit

**Do not duplicate the team-lead's logic here.** Delegate fully.
