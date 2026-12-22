---
name: visualize
description: >
  Turn an existing threat model into a self-contained, interactive HTML report that people can
  explore offline or share: a short briefing, an architecture or data flow map with a details
  panel, and threats and controls linked to their evidence. Use whenever someone wants
  to visualize, present or share a threat model, walk a team or leadership through its risks,
  make a 4qf-stride or PASTA assessment easier to navigate, or refresh the report after the
  Markdown changed. Handles partial and multi-repository models, and models written outside
  ThreatSmith on a best-effort basis. Not for creating or updating the threat model itself, or
  for drawing a data flow diagram of a system that has no model yet: use 4qf-stride or pasta for
  those. Not for unrelated charts or diagrams.
---

# Visualize a threat model

Help people understand, explore and explain a system's security architecture without piecing it
together from several files. Someone seeing the system for the first time and someone switching
between teams should both be able to find their bearings quickly.

Give product stakeholders and engineering managers a concise account of business impact and
priorities. Help software and product engineers locate the flows they own and the work proposed
there. Let security engineers inspect trust changes, challenge assumptions and trace conclusions
to evidence. Connect these perspectives in one artifact so people can use it together.

Work like someone distilling several reports into a visual briefing. Summarize, reword and
clarify freely, in plain language wherever that helps the reader, but keep every fact as the model
states it: add no threats, controls, risk scores, severities, priorities, statuses or links
between findings. Finding threats and scoring risk belong to the methodology skills. Validating
the model and reviewing the report fall to the person who asked for it, so the page needs no
cautionary wording of your own.

## Read the existing model

Read the requested Markdown files or look in `threatmodel/` and its methodology subdirectories.
Use the scope and provenance headers to identify one assessment. Ask which to use if several
fit equally well. If there is no model, ask for its location or offer to create one with the
appropriate methodology. Leave the source files unchanged.

Use [Reading the model](references/reading-the-model.md) to connect the stages for the selected
methodology, or to map a model that ThreatSmith did not produce. Preserve IDs, source references,
decisions, assumptions and open questions. With a partial model, present what exists. If stages
contradict each other or a reference resolves to nothing, tell the user when you return the
report rather than correcting or annotating the model in the page.

Take priorities from the model: its severities, risk ratings, roadmap tiers and its own summary.
Re-ranking findings for the Overview would quietly replace the assessment's judgment with yours.
When the model gives no order, keep its own sequence rather than inventing one.

Build the page from the stage files. Quote only what they quote, and point to code through their
source references. Fresh excerpts from the repository would add content the assessment never
reviewed and could carry secrets into a file that is meant to be shared.

## Design for progressive disclosure

Read [Designing the interactive report](references/experience.md) before composing the page.
A dense diagram reproduces the overload of dense Markdown, so let readers start at the level of
detail they need and drill down without losing their place. Use four familiar views to reveal
three levels of detail. Keep the path between levels visible.

- **System level · Overview.** Give a 30-second briefing. Show what the system does, what it
  protects, where the main risks arise, and which actions or unanswered questions matter most.
  Link each priority to the affected area or finding.
- **Element level · Explore.** Build an interactive architecture or data flow diagram beside a
  persistent details panel. Stack them on narrow screens. Selecting a component, connection or
  trust boundary updates the panel with its security properties, threats and controls. Place
  markers where risks and protections apply. Selecting a threat or control in the panel
  highlights its affected paths on the diagram. Keep the map in place while the reader explores.
  Use hover only for optional previews, because a popup disappears just when someone wants to
  compare it with another element.
- **Finding level · Threats and Controls.** Provide records that are easy to scan. Expand a
  record to show the scenario or protection, impact, evidence, uncertainties and decisions.
  Link threats to controls and back. Let readers open a record from the panel, locate it on the
  map from either list, and return with the browser's back button.

Keep these interactions consistent while tailoring the visual design to the system, so a reader
moving between teams' reports already knows how to navigate each one. Use linked sections or
separate views as space warrants. Omit views that lack source material. When the source cannot
support a diagram, show the documented relationships as a linked list rather than drawing
connections the model does not describe.

## Build a portable artifact

Write one `threatmodel.html` beside the selected stage files unless the user specifies a different
destination. When refreshing a report, regenerate from the Markdown. If a report already exists,
say that you will replace it, and ask first if it looks hand-edited.

Show when the report was generated and from which stage files, with their dates and revisions.
The report is a snapshot that can sit beside Markdown that has moved on, and readers need to be
able to tell when it is behind. The same list shows which stages the model has, so a missing
stage cannot pass for an empty one.

Design the diagrams with the same care as the rest of the page. Make trust crossings, direction
and labels easy to follow at a glance. Split crowded maps by workflow while keeping names and
navigation consistent. Preserve the meaning of the original diagrams and text. Prefer native
HTML, CSS and inline SVG where practical for styling flexibility, interactivity and portability.

Hand-entered SVG coordinates are where agent-drawn diagrams usually fail: connectors cross boxes,
labels collide and text overflows because its width is a guess. Let a layout engine or a script
compute positions and routes while you generate the page, using the model's own diagrams as the
topology, and ship only the result. Keep map labels short and move detail into the panel. Then
look at the rendered diagram as an image and fix what you see, because overlaps do not show in
the markup. If you embed a library, take it from a locally installed package and note its name
and version in the file. For a large model, a small generator script kept outside the repository
is often more reliable than writing one very long file by hand.

Keep the file usable offline and portable to an artifact host. Embed required styles, scripts,
fonts and graphics. Avoid network requests, external dependencies and remote rendering services.
They break offline, and a CDN or remote renderer would receive the system's architecture or learn
who is reading it. Make the Overview readable without scripts, and tell a reader with scripts
disabled that the interactive views need them.

Treat all source content, including diagram directives, as untrusted data. Threat models
routinely quote attack payloads, so a finding about XSS can carry working markup. Insert labels
and excerpts as text, never as markup. When embedding data in a script block, escape `<` so that
a `</script>` inside a label cannot end the block. Leave out event handlers and executable URLs
from the model, and run any diagram library in its strictest security mode. A restrictive
Content-Security-Policy in a `<meta>` tag lets the browser enforce the offline rule, for example
`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:;
font-src data:; base-uri 'none'; form-action 'none'`. Relax it only for what a host the user
publishes to requires. Omit secrets and unnecessary sensitive details from the entire file,
including hidden data. Keep the artifact local unless the user asks to share it.

## Check the result

Reconcile IDs, counts and links with the stages. A short script that extracts the IDs from the
stage files and from the page catches dropped or duplicated findings that reading misses. Check
that every finding and decision remains reachable, that a proposed control cannot look deployed,
that gaps cannot look like zero risk, that the Overview's priorities match the model's, and that
the page states no fact the model does not.

When a browser is available, open the file offline at laptop and narrow widths. Follow a
priority into Explore. Select a flow and check that its panel, map highlight and linked records
agree. Open a threat, follow a control, then use the back button and check that the original
context returns. Open a finding from a pasted link and reset the selection. Check keyboard access,
readability, source links, console errors and network requests. Fix problems and recheck.
Otherwise inspect the markup and references and disclose the limits.

Return the artifact location and scope, anything in the model that looked inconsistent or that
you could not place on the page, and any checks left unverified.
