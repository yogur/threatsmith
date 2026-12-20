# Designing the interactive report

Give the reader two ways in. Someone new to the system can start with its architecture. Someone
investigating a specific finding can search for its ID and jump directly to the affected flow.
Both paths should lead to the same evidence and decisions.

## Overview

Aim for a first screen a stakeholder can explain to a colleague after 30 seconds. Name the system,
its users, the operation or data at stake and the scope. Summarize the most important consequences
in everyday language. Pair each with its cause, the proposed response and a link to inspect it.
If the assessment answers a decision question, include its conditions. Highlight unresolved
questions that could change that decision.

Use a small architecture sketch to orient readers when it adds clarity. Put the model date and
scope in sight and keep per-repository revisions and sources one action away. Keep counts secondary,
label what they count and avoid creating a score from finding totals.

## Explore

Give the diagram most of the width and keep a persistent contextual panel beside it. Let long
details scroll without pushing the diagram out of view. On narrow screens, stack the two, make
the selected item obvious in the panel heading and provide a short way back to the map.

### Choose the diagram for the question

| Reader's question | Useful representation |
|---|---|
| Which systems and actors interact? | Architecture overview grouped by subsystem or trust zone |
| Where does sensitive data go? | Data flow diagram tracing a labeled path from entry to storage or exit |
| Whose authority applies at each step? | Sequence diagram of a specific authentication or delegation flow |
| Where does a control apply across several paths? | Flow comparison or compact coverage matrix linked to the map |
| Which prerequisites does a PASTA scenario depend on? | Focused attack tree preserving the documented AND/OR relationships |

Start with the simplest map that explains the system. Include actors, services, stores and trust
crossings relevant to that view. Label connections with direction and what moves. Show significant
cross-repository flows explicitly. A repository boundary alone says nothing about trust. Split a
dense system into focused diagrams by workflow or subsystem, connected by a shared overview and
consistent names. Give each additional diagram a distinct question to answer.

### Coordinate the diagram and panel

Put the most useful facts and links at the top of the panel. Expand longer explanations and
source references on demand. Adapt these contents to the available evidence.

| Selection | What the panel shows |
|---|---|
| None | Purpose of this view, legend, significant risks and suggested starting points |
| Component | Role, technology, repository, data, authority, associated threats and controls |
| Connection | Caller and destination, protocol, payload, identity, authentication, authorization and trust transition |
| Trust boundary | Crossing flows, enforcement points, documented checks and gaps |
| Threat | ID, scenario, severity or risk, impact, affected elements, evidence and linked responses |
| Control or mitigation | Current or proposed status, where it applies, effectiveness, limits and threats addressed |

Make components, connections and trust boundaries selectable by click, touch and keyboard. Give
thin arrows a generous hit area. Persist the selection after pointer exit. Opening a linked item
in the panel should update both the panel and the map. Keep positions fixed, highlight the
documented relationships and dim unrelated detail without hiding the surrounding system.
Provide a clear selection reset. Keep essential information available without hover or popups.

Place threat and control markers on the specific paths, boundaries or components they affect.
Let readers switch overlays if showing both at once would obscure the diagram. Keep findings
with uncertain locations in the list and explain the uncertainty.

For example, suppose a service supports interactive and scheduled exports. Only the interactive
path has a documented tenant check. Mark the check on that path. Selecting the scheduled flow
should reveal that coverage is unknown, with a link to the relevant open question. Selecting the
check from Controls should highlight only the interactive path. This distinction would disappear
if the entire service were marked protected.

## Threats and Controls

Make lists or tables easy to scan. Lead with ID, plain-language title, affected area and the
status or priority that helps the reader decide what to open. Support search by ID and text,
filters appropriate to the model and a visible reset. Distinguish an empty search result from
missing analysis. Relate records by documented links, even when many findings share a severity.

- **Threats.** Expand into scenario, impact, evidence, uncertainty, existing coverage, decision
  and proposed actions. Keep supporting vulnerabilities and documented PASTA scenarios accessible.
- **Controls.** Distinguish existing protections from proposed changes. Show scope, effectiveness,
  gaps, related threats and, where documented, priority, effort and how to verify the change.
  Keep accepted, transferred and eliminated risks visible with the original rationale.

Open the exact record from a diagram marker or panel link, expanding it and bringing it into view
even if filters would hide it. Preserve the previous view, filters, selection and scroll position
for the return trip. From a record with a known location, offer a direct route back to that spot
on the map. A reader should never have to search again to resume the same investigation.

## Visual quality

Make the diagram feel like part of the interface. Align labels, group related elements with
spacing, route connectors around text and give arrowheads unambiguous destinations. Keep long
explanations in the panel. Maintain legible type at normal laptop size. Simplify the view before
asking readers to zoom.

Use a consistent hierarchy for headings, labels and supporting evidence. Keep backgrounds quiet
and reserve emphasis for information that matters. Pair severity colors with words or symbols.
Use a separate selection cue so selecting a component cannot make it look more dangerous.
Distinguish proposed, implemented and unknown coverage wherever they appear, including the legend.
