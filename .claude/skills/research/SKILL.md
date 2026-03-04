---
name: research
description: >
  Investigate a codebase area or topic without making changes.
  Produces a findings document with code references.
disable-model-invocation: true
argument-hint: "<area or question to investigate>"
---

# Standalone Research

Investigate the following without making any code changes:

**Topic:** $ARGUMENTS

## How to run

1. Spawn the **researcher** agent via the `Task` tool with the topic above.
2. The researcher will:
   - Ask you for any existing references or prior knowledge
   - Analyze the codebase for related code, types, traits, and dependencies
   - Search external sources if the topic involves APIs, libraries, or standards
3. Output is returned directly — no `.work/` directory or branch needed.

This is a standalone operation outside the full development pipeline.
