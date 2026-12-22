# Future ideas

These are ideas kept for later. They are not commitments. They are gathered from the earlier
product requirements documents (v0.2, v0.3, and the unfinished v0.4 skills branch) and from the
2026 revival as a skills-only plugin.

## Skills

- **Visual identity for `visualize`.** Compare reports from real assessments before settling on a
  color palette, typography, component shapes, connector styles, icons, illustrations, branding
  and light or dark themes. Check which choices help reviewers recognize flows and controls
  across systems. Consider distilling a useful report into a sanitized example for the skill.
- **Search and filtering in `visualize`.** The report relies on links, anchors and the browser's
  own find for now. Add in-page search and filters if readers need them, for example to list
  every uncovered threat or accepted risk in a large model.
- **Written report consolidation.** Explore a standalone narrative report with an executive
  summary, key findings and a roadmap for readers who need a document alongside the interactive
  HTML report.
- **Threat-model-aware change review.** Review a diff or pull request against an existing threat
  model. It would report threats the model does not yet cover, required mitigations the change
  skips, and existing controls the change weakens, each tied to both the code and the model. It
  should work on any threat model written in markdown, hand-written ones included. This idea came
  from the shelved `secure` skill. Its "plan" mode was dropped, because a pointer to `threatmodel/`
  in `AGENTS.md` or `CLAUDE.md` gives any planning agent the same context.
- **Incremental updates.** Use the commits recorded in each deliverable's provenance header to
  find what changed since the model was made, and refresh only the affected stages. This pairs
  naturally with change review; both compare a change to an existing model.
- **Threat model diff.** Compare two versions of a model and summarize what changed: new threats,
  closed ones, and shifts in risk.
- **More methodologies.** LINDDUN for privacy threats, and MAESTRO for AI and agentic systems,
  possibly drawing on MITRE ATLAS.
- **Reference coverage.** The skills currently name the OWASP Top 10 lists as reminders and let the
  agent judge which apply. If coverage proves unreliable, bring back checklists the agent must work
  through.

## Automation

- **Auto-PR.** Commit `threatmodel/`, push a branch, and open a pull request when a model is done.
- **CI/CD.** A GitHub Action or GitLab template that runs the skills headlessly, on pull requests
  or on a schedule.
- **Batch mode.** Model many independent repositories with configurable parallelism. Modeling one
  system that spans several repositories is already handled inside the skills.
- **Custom scanners.** A way to plug organization-specific scanners into the vulnerability
  analysis.

## Vision

An agentic, web-based threat modeling tool with these skills at its core. It would add a harness
for running models, persistent and versioned models, collaborative review of each stage,
dashboards across systems, and the change-review loop wired into development workflows.
