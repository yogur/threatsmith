## Project Overview

ThreatSmith is a plugin for Claude Code and Codex that serves threat modeling skills. There is no
runtime code. The repository contains plugin manifests, the skills, and documentation.

```
.claude-plugin/plugin.json, marketplace.json      Claude Code plugin and marketplace
.codex-plugin/plugin.json, plugin.json (root)     Codex plugin (root copy mirrors .codex-plugin)
.agents/plugins/marketplace.json                  Codex marketplace
skills/<name>/SKILL.md                            Skill entry point: frontmatter + overview
skills/<name>/references/NN-<stage>.md            One guide per methodology stage, read when reached
skills/visualize/references/*.md                  Model interpretation and report design
skills/<name>/agents/openai.yaml                  Codex display metadata
docs/future-ideas.md                              Parked ideas and the longer-term vision
```

Use `4qf-stride` (Four Question Framework + STRIDE) or `pasta` (PASTA) to create a model.
Use `visualize` to turn an existing model into an interactive offline HTML report.

## Writing Skills

- **Guide, don't script.** Describe what a strong result covers and why it matters, and leave the
  agent room to tailor the process to the system. Avoid mandatory step lists, all-caps MUST/NEVER,
  and rigid templates. Suggested deliverable shapes are fine when framed as suggestions.
- **Explain the why.** A reason generalizes better than a rule.
- **Descriptions carry triggering.** All "when to use" information goes in the frontmatter
  `description`, which should be a little pushy, name near-miss cases it is not for, and point to
  the sibling skill where they overlap.
- **Self-contained skills.** Each skill ships its own references. Content shared between the skills
  (scope and sources, subagents, deliverable conventions, OWASP list names) is duplicated on
  purpose. When changing it in one skill, change the other to match.
- **Engine-neutral.** Skills run in both Claude Code and Codex. Refer to "subagents" generically
  rather than to a specific tool name.
- **Progressive disclosure.** Keep `SKILL.md` short. Stage detail lives in `references/` and is read
  when the agent reaches that stage.
- **Stable outputs.** Deliverable file names, the provenance header, and ID prefixes (`T-`, `M-`,
  `V-`, `AS-`, `C-`) support `visualize` and future change review and incremental updates.
  Change them deliberately.
- **Separate reporting.** The methodology skills stop at per-stage deliverables. Keep HTML
  generation in `visualize`, which summarizes and presents a model without adding facts to it, and
  leave the source Markdown unchanged.
- **OWASP lists.** List names only, with edition years. Verify them against OWASP's own pages, not
  from memory, because agents often remember older editions. When OWASP publishes a new edition,
  update both skills. The editions below were last checked on 2026-12-19:
  - Top 10:2025: top10.owasp.org/2025
  - API Security Top 10 2023: owasp.org/www-project-api-security
  - LLM Top 10 2026: genai.owasp.org/top-10-for-llm-applications-2026
  - Agentic Top 10 2026: genai.owasp.org/top-10-for-agentic-applications-2026
  - Mobile Top 10 2024: owasp.org/www-project-mobile-top-10

## Versioning

Bump `version` in `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, and the root
`plugin.json` together.

## Validation

```bash
uv run --with pyyaml python <skill-creator>/scripts/quick_validate.py skills/<skill-name>
```

Test skill changes by running them against a real repository and reading the deliverables. Keep
test workspaces outside the repository, or in a `*-workspace/` directory, which is ignored by git.
