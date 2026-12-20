# Designing the review

Keep the main navigation and selection behavior familiar across systems. Adapt the composition
and diagram type to what the reader needs to understand. For a small model, linked sections on
one page can do the work of separate views.

## Overview

Open with what the system does, who uses it, what matters most and what is in scope. Lead with
the decision and its conditions if the model gives one. Explain the most important risks in
plain language, the next actions and the questions that could change the assessment. Include
model provenance and call out material gaps. Link directly to the relevant diagram or finding.

Use a compact architecture sketch when it helps orient someone new. Keep counts secondary and
make their units clear. Avoid an overall score invented from finding counts.

## Explore

Give the diagram and a persistent details panel room side by side. Stack them on small screens.
Show a useful default view before the first click. Start with the main actors, services, data
stores and trust crossings. Label arrows with what moves and in which direction. Make cross-repo
connections clear. A repository boundary alone says nothing about trust.

- Select a component to see its role, data, authority, repository and related findings.
- Select a flow or boundary to see what crosses it, whose identity or privileges apply, what
  checks are documented and where coverage is uncertain. Make thin arrows easy to select.
- Select a threat or control to highlight its documented relationships on the map. Keep the
  layout stable, dim unrelated detail and provide an obvious way to clear the selection.
- Let the reader open the full record and return without losing their place. Support keyboard
  and touch. Reserve hover for optional previews.

Place a risk or control marker at the point it applies. If a finding has no defensible location,
keep it in the list with an explanation. For dense systems, split the map into focused diagrams
by workflow or subsystem. Use a shared overview and consistent names to connect them. Offer
separate threat and control overlays if simultaneous markers obscure the flows.

## Threats and Controls

Provide searchable, filterable lists or tables. Show the ID, plain-language title and the few
fields that help triage. Offer filters supported by the data, such as severity, component,
coverage or priority. Match related records by their documented links. Sharing a severity or
priority does not make two findings related. Include a clear way to reset filters. A link from
another view should reveal its target even when a filter would hide it.

Expand a threat into its scenario, impact, evidence, uncertainty, decision and related controls.
Keep documented PASTA scenarios and findings accessible from here. Expand a control or proposed
change into what it protects, where it applies, related threats, priority, effort and verification
guidance when known. Support navigation in both directions, including back to the map.

## Visual craft

Design diagrams as part of the page. Use deliberate spacing, aligned labels, clear grouping and
carefully routed connectors. Use the same type hierarchy and selection treatment throughout.
Keep surfaces quiet so risk indicators stand out. Pair severity colors with text or symbols.
Give selection a distinct treatment so clicking an element never changes its apparent severity.
Keep long explanations in the panel where they can wrap. Simplify a crowded view before shrinking
the type or requiring constant zooming.
