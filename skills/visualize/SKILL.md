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

Help people understand, explore and explain a system's security architecture without piecing it
together from several files. Someone seeing the system for the first time and someone switching
between teams should both be able to find their bearings quickly.

Give product stakeholders and engineering managers a concise account of business impact and
priorities. Help software and product engineers locate the flows they own and the work proposed
there. Let security engineers inspect trust changes, challenge assumptions and trace conclusions
to evidence. Connect these perspectives in one artifact so people can use it together.

Present the existing assessment faithfully. Leave new threat discovery, risk scoring and
verification against the live system to a separate assessment.

## Read the existing model

Read the requested Markdown files or look in `threatmodel/` and its methodology subdirectories.
Use the scope and provenance headers to identify one assessment. Ask which to use if several
fit equally well. If there is no model, ask for its location or offer to create one with the
appropriate methodology. Leave the source files unchanged.

Use [Reading the model](references/reading-the-model.md) to connect the stages for the selected
methodology. Preserve IDs, source references, decisions, assumptions and open questions. Surface
conflicts and missing coverage. With a partial model, present what exists and identify missing
stages. An empty list of findings can mean the analysis has yet to happen.

## Design for progressive disclosure

Read [Designing the interactive report](references/experience.md) before composing the page.
Use four familiar views to reveal three levels of detail. Keep the path between levels visible.

- **System level · Overview.** Give a 30-second briefing. Show what the system does, what it
  protects, where the main risks arise, and which actions or unanswered questions matter most.
  Link each priority to the affected area or finding.
- **Element level · Explore.** Build an interactive architecture or data flow diagram beside a
  persistent details panel. Stack them on narrow screens. Selecting a component, connection or
  trust boundary updates the panel with its security properties, threats and controls. Place
  markers where risks and protections apply. Selecting a threat or control in the panel
  highlights its affected paths on the diagram. Keep the map in place while the reader explores.
  Use hover only for optional previews.
- **Finding level · Threats and Controls.** Provide searchable, filterable records. Expand a
  record to show the scenario or protection, impact, evidence, uncertainties and decisions.
  Link threats to controls and back. Let readers open a record from the panel, locate it on the
  map from either list, and return to their previous selection and filters.

Keep these interactions consistent while tailoring the visual design to the system. Use linked
sections or separate views as space warrants. Omit views that lack source material and explain
the gaps in Overview. When the source cannot support a diagram, show the documented relationships
as a linked list and say what information is missing.

## Build a portable artifact

Write one `threatmodel.html` beside the selected stage files unless the user specifies a different
destination. When refreshing a report, regenerate from the Markdown. Identify any existing file
you intend to replace and preserve unrelated work.

Design the diagrams with the same care as the rest of the page. Make trust crossings, direction
and labels easy to follow at a glance. Split crowded maps by workflow while keeping names and
navigation consistent. Preserve the meaning of the original diagrams and text. Prefer native
HTML, CSS and inline SVG where practical for styling flexibility, interactivity and portability.
Use other rendering techniques or diagramming libraries when they produce a better result.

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

When a browser is available, open the file offline at laptop and narrow widths. Follow a
priority into Explore. Select a flow and check that its panel, map highlight and linked records
agree. Open a threat, follow a control, then go back and check that the original context returns.
Search by ID, try a link to a filtered-out record and reset the view. Check keyboard access,
readability, connector placement, console errors and network requests. Fix problems and recheck.
Otherwise inspect the markup and references and disclose the limits.

Return the artifact location, scope and any material uncertainties or checks left unverified.
