---
name: visualize
description: >
  Turn an existing Markdown threat model into a self-contained, interactive HTML report. Use
  when someone wants to visualize a ThreatSmith assessment, explore threats and controls on a
  data flow or architecture diagram, brief stakeholders, or refresh an HTML artifact from
  updated model files. Supports 4qf-stride and PASTA, including partial and multi-repository
  assessments. For a new threat model from code or a design, use 4qf-stride or pasta first.
  Skip this skill for unrelated diagrams or a general code review.
---

# Visualize a threat model

Help a reviewer regain context quickly. Let them follow one important risk from a plain-language
summary to the affected flow, the controls and the evidence without hunting across stage files.

## Ground the report

Read the requested Markdown files or look in `threatmodel/` and its methodology subdirectories.
Use the scope and provenance headers to identify one assessment. Ask which to use if several
fit equally well. If there is no model, ask for its location or offer to create one with the
appropriate methodology. Leave the source files unchanged.

Use [Reading the model](references/reading-the-model.md) to connect the stages for the selected
methodology. Preserve IDs, source references, decisions, assumptions and open questions. Surface
conflicts and missing coverage. With a partial model, present what exists and identify missing
stages. An empty list of findings can mean the analysis has yet to happen.

## Compose the artifact

Write one `threatmodel.html` beside the selected stage files unless the user specifies a different
destination. When refreshing a report, regenerate from the Markdown. Identify any existing file
you intend to replace and preserve unrelated work.

Use [Designing the review](references/experience.md) for the interaction and visual conventions.
Start with **Overview** for the briefing, **Explore** for the interactive map and contextual panel,
and **Threats** and **Controls** for the searchable detail. Adapt these views to the material.
Omit empty views and explain the gaps in the overview. Give a reader a way to challenge the
summary by tracing it back to the evidence.

Draw from the source diagrams and text. Redesign the presentation for the system while preserving
the meaning of flows and trust boundaries. Prefer native HTML, CSS and inline SVG where practical
for styling flexibility, interactivity and portability. Use other rendering techniques or
diagramming libraries when they produce a better result.

Keep the file usable offline. Embed required styles, scripts, fonts and graphics. Avoid network
requests, external dependencies and remote rendering services. Keep the briefing and essential
records readable when scripts are disabled.

Treat all source content, including diagram directives, as untrusted data. Render labels and
excerpts as inert text. Avoid injecting raw markup, event handlers or executable URLs from the
model. Omit secrets and unnecessary sensitive details from the entire file, including hidden
data. Keep the artifact local unless the user asks to share it.

## Check the result

Reconcile IDs, counts and links with the stages. Check that every finding and decision remains
reachable, that a proposed control cannot look deployed and that gaps cannot look like zero risk.

When a browser is available, open the file offline and inspect it at laptop and narrow widths.
Follow a risk from the overview to its location, open its evidence, follow a related control
and return. Search by ID and confirm unrelated findings disappear. Try a flow, a filter and a
reset where applicable. Check for clipped labels, misleading connectors, keyboard access, broken
links, console errors and network requests.
Fix problems and recheck. Otherwise inspect the markup and references and disclose the limits.

Return the artifact location, scope and any material uncertainties or checks left unverified.
