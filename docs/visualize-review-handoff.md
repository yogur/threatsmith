# ThreatSmith `visualize` — design discussion and review handoff

> Temporary context for the agent reviewing `feat/visualize`. Safe to delete before merging.
> No skill depends on this file. It records the discussion through [04aac22](https://github.com/yogur/threatsmith/commit/04aac225a127429203f40cb4cc91ec9d7ff971cf).

**Review question.** If a capable coding agent reads only the shipped skill and its references,
will it produce an interactive threat model that helps someone understand an unfamiliar system
quickly and still check every important claim? Look for places where the intent below is clearer
than the instructions the agent will actually receive.

For a review independent of this discussion, generate a report in a fresh context using only
the skill and a model. Then use this document to evaluate the result. The
[implementation diff](https://github.com/yogur/threatsmith/compare/48c0c1b1071d05c559bdb8ff5daab10e88db09fe...04aac225a127429203f40cb4cc91ec9d7ff971cf)
excludes this handoff.

## Why this came up

A lead security engineer switches between teams whose agents and software factories can change
thousands of lines a day across several repositories. A single product action might start in one
repository, cross a queue and finish in another under a different identity. Finding out which
control applies can require reading an architecture diagram, a threat description, a mitigation
table and a validation note in separate files. Tomorrow the engineer may have to reconstruct
that same context for a different team.

ThreatSmith evolved from a LangGraph-based tool through a CLI orchestrating coding agents into
a skills-only plugin for Claude Code and Codex. The current methodologies already produce
substantial Markdown assessments. They give agents durable context next to the code. The human
bottleneck is connecting the pieces quickly enough to reason about them and explain them to others.

The working hypothesis is that readers can absorb a complex assessment faster if they can start
at the right level of detail and follow relationships without losing their place. We have yet to
measure that on a real assessment.

### Who is reading what?

The first draft opened with “Help a reviewer regain context quickly.” That wording made a
security review sound like the only reason to open the file. The intended audience is broader.

| Reader | Question the same artifact should help them answer |
|---|---|
| Security lead switching teams | What does this system do, where does trust change, and which assumptions should I challenge? |
| Security engineer | What evidence supports this threat, and does the documented protection cover the affected path? |
| Software or product engineer | What does my feature touch, what could go wrong, and where would the proposed change go? |
| Product stakeholder or engineering manager | What could happen to users or the business, which decisions matter and what remains uncertain? |

Here, **the reviewer agent evaluates the skill**. Readers of its output explore an existing
assessment. The agent generating the HTML has no mandate to discover new threats, rescore risk,
verify a live system or issue a release verdict.

## How the interaction design evolved

The seed idea was an executive summary above architecture and data flow diagrams, with colored
threats and controls, hover previews and links into tables below. That solved navigation in one
direction. Two concerns shaped the design. A dense diagram can reproduce the overload of dense
Markdown, and a popup disappears precisely when someone wants to compare it with another element.

We considered a linear report, a free-form architecture explorer and a guided walkthrough.
We kept the briefing and the explorer. People who want to form their own view can start with
the architecture. Someone following up on a finding can search by ID and work backwards.
Neither route should require a tour or a different report for each audience.

### Four views, three levels of detail

| Level | View | Expected experience |
|---|---|---|
| System | **Overview** | In about 30 seconds, understand purpose, scope, important assets, consequences, actions and unresolved questions. Follow a priority straight to its evidence or location. |
| Element | **Explore** | Select a component, connection or trust boundary on a stable map. Inspect its properties, risks and controls in a persistent adjacent panel. |
| Finding | **Threats** | Search and filter by useful dimensions. Expand the exact record for scenario, impact, status, evidence, uncertainty and linked responses. |
| Finding | **Controls** | See which protections exist, where coverage stops, what is proposed, which threats a change addresses and what decisions were taken. |

These can be sections or separate views. Small or partial models should stay small. Explain missing
analysis. When a map would require invented relationships, use the supported links that remain.

**The map and panel work together.** With nothing selected, orient the reader with a legend and
starting points. A component reveals its role, authority, data and repository. A connection
reveals what moves, the caller's identity and the checks on that hop. A boundary reveals crossings
and enforcement points. Selecting a threat or control in the panel highlights its documented
locations. Keep positions stable, dim unrelated detail and make reset obvious. Stack the panel
on narrow screens. Support touch and keyboard, with hover reserved for optional previews.

For example, imagine a tenant check documented only for interactive exports. Scheduled exports
use the same service. A green service box would imply more coverage than the evidence supports.
Select the scheduled flow and the panel should say that coverage is unknown. Follow the check
from Controls and only the interactive path should light up. Open a finding hidden by a filter,
then go back. The prior selection, filters and scroll position should still be there.

The diagrams deserve the same design attention as the rest of the page. Use clear hierarchy,
legible labels, deliberate spacing, recognizable trust crossings and unambiguous arrowheads.
Give selection a different visual treatment from severity. Split dense maps by workflow or
subsystem and offer separate overlays when markers collide. A sequence diagram may explain
delegation better than another architecture overview. Each extra diagram should answer a question.

## Technical decisions and alternatives

**The agent authors one self-contained HTML file.** The skill describes a recognizable experience
and gives the agent freedom to compose it for the system. We accepted some variation between runs.
An early draft took that freedom too far by leaving progressive disclosure mostly implicit in a
reference. The follow-up moved the core interactions into `SKILL.md` and expanded the guide.
The agent can choose the visual style. The skill still sets expectations for usability and polish.

| Option discussed | Decision and reasoning |
|---|---|
| Convert Markdown mechanically with a fixed parser | Set aside. The methodologies allow narrative, tables and different groupings. A parser would depend on incidental formatting. |
| Have an agent extract a mandatory graph schema for a reusable renderer | Initially favored for consistency. Set aside because it would introduce a second representation and a rendering product to maintain. Agents may still use structured data internally. |
| Ask for bespoke HTML with no interaction guidance | Set aside. Switching teams is already expensive. Readers should recognize how to navigate and inspect evidence across reports. |
| Preserve the source Mermaid diagrams verbatim | Use their architecture and flow semantics as evidence. Redraw or split them when that communicates the system better. |
| Prescribe Mermaid.js or ELK.js | Leave both optional and unnamed in the skill. Default Mermaid styling was a concern. ELK.js calculates layout and has no inherent visual style. Reconsider layout tooling if real runs repeatedly produce overlapping nodes or poor routing. |
| Prefer native HTML, CSS and inline SVG | Adopted as a soft preference. HTML cards and SVG connectors can share event handling and selection state. Inline SVG also supports individually interactive groups and paths. A generation-time layout tool can compute positions without shipping in the final file. |

React Flow's Turbo Flow example, LikeC4 and Ilograph came up as visual inspiration. None became
a dependency. Standalone HTML lets people open a local file or use a compatible artifact host.
ChatGPT and Claude were possible sharing destinations. The skill neither publishes the file nor
guarantees identical behavior in their sandboxes.

## What the branch implements

This repository ships **instructions, references and display metadata**. An agent generates the
HTML when the skill runs. There is no bundled application, template, renderer or sample report.

| File | Role |
|---|---|
| [SKILL.md](../skills/visualize/SKILL.md) | Trigger, audience, model selection, progressive disclosure, output, safety and verification |
| [Reading the model](../skills/visualize/references/reading-the-model.md) | Cross-stage mapping, evidence, uncertainty and methodology-specific distinctions |
| [Designing the interactive report](../skills/visualize/references/experience.md) | Diagram choices, six panel states, navigation, filtering, return behavior and visual quality |
| [Codex metadata](../skills/visualize/agents/openai.yaml) | Display name and invocation prompt |
| [README](../README.md), [contributor guidance](../CLAUDE.md) and [future ideas](future-ideas.md) | Usage, separation from the methodology skills and parked design decisions |

Invoke `/threatsmith:visualize` in Claude Code or `$visualize` in Codex. Start from one existing
assessment, usually under `threatmodel/`. Write `threatmodel.html` beside its stages by default.
Regenerate from Markdown on demand. Leave the original files intact. Neither methodology changed.

### Where a polished report could mislead

- **4QF + STRIDE.** Follow the four stages from system model to threats, mitigations and
  validation. A potential High threat can be partially covered. Acceptance is a decision.
  A proposed `M-` item does not establish deployment. A sufficient model can still describe
  serious unresolved risks.
- **PASTA.** Follow the seven stages from objectives and scope through decomposition, threats,
  vulnerabilities, scenarios and business risk. Keep ruled-out hypotheses distinct from open
  findings. Keep CVSS with `V-`, business risk with `AS-` and proposed changes with `C-`.
  Preserve AND/OR prerequisites. Label projected residual risk as projected.
- **Across both.** Count repeated summaries and details once. Preserve original IDs, repository
  revisions, source locations, design assumptions and open questions. Two services called API
  need not be the same component. Report conflicting or ambiguous links instead of guessing.
- **Sharing.** Treat labels, excerpts and diagram directives as untrusted data. Render them
  inertly. Exclude secrets even from hidden data. Keep the file offline with embedded assets
  and no background requests. Essential records and the briefing should survive disabled scripts.
  A file can meet all these conditions and still contain sensitive architecture details.

## What we declined or deferred

| Idea | Disposition |
|---|---|
| 3D, game-like scenes and simulation | Outside this workflow. Extra navigation would compete with reading and comparing evidence. |
| Universal security score calculated from finding totals | Rejected. The source model cannot justify that precision. Preserve its own ratings and rationales. |
| Historical views, model diffs, version tracking and incremental refresh | Deferred. Existing provenance stays visible. Asking an agent to regenerate the snapshot is adequate for now. |
| Dedicated Scenarios view and guided playback | Deferred. Preserve documented scenarios and useful attack trees within the current experience. |
| Interactive what-if controls and dynamic risk recalculation | Deferred. Showing an assessment's documented projection is useful. Simulating arbitrary combinations would require additional analysis. |
| Dedicated model-quality workspace, coverage metrics and assumption dependency exploration | Deferred. Keep known gaps, evidence and uncertainties near the claims they affect. |
| Full layer selector for data, trust, identity, evidence and ownership | Optional ideas for later. Threat and control markers, flow selection and readable overlays address the immediate need. |
| Fixed palette, typography, component shapes, connector styles, icons, illustrations, branding and themes | Compare real runs first. Keep navigation and security meanings familiar in the meantime. |
| Example HTML, scripts and reusable assets | Wait for real assessments. Distill a good sanitized example or automate a recurring mechanical problem once there is evidence for it. |

We left release planning open. Try useful variations on demand before expanding the skill.
The broader product ideas remain in [future ideas](future-ideas.md).

## Evidence so far and next review

The skill validator passed for all three skills. Static checks covered the eleven stage references,
four views and six panel states. Two iterations used a small synthetic, partial STRIDE assessment
about document previews. It included two input paths, uncertain control coverage, one proposed
mitigation, one accepted risk, a missing validation stage and markup in a source label.

The first run exposed a filter that grouped records by severity. The guidance now calls for
documented relationships. The later sample included a responsive panel, linked records, filters
and return navigation. Static checks covered links, IDs, source pointers, script syntax and inert
handling of the test markup. The sample stayed outside the repository.

**Still unverified.** No usable local browser was available for those runs. Layout, interaction
behavior, keyboard access and network isolation need runtime checks. Real multi-repository
models, a full PASTA report, host compatibility and actual time saved remain untested.

### Suggested checks for the reviewer agent

1. Generate a report from a representative assessment without feeding this handoff to the
   generating agent. Check whether the shipped instructions alone produce the intended experience.
2. Try both entry points. Start with the briefing and trace a risk to evidence. Then search for
   a control and locate the exact protected flows. Try two unrelated findings of equal severity.
3. Exercise partial and conflicting evidence. Try a design-only control, a ruled-out PASTA threat,
   repeated service names across repositories and a missing stage. Watch for false confidence.
4. Open the file offline at laptop and phone widths. Follow a link through a restrictive filter
   and return. Check keyboard selection, diagram readability, script-disabled content, console
   errors, outbound requests and safe treatment of source text.
5. As an informal usability test, give someone unfamiliar with the system five minutes to explain
   its purpose, sensitive flows, trust changes, top risks, current protections, next actions and
   open questions. Ask where they found the evidence. The five-minute target is a hypothesis.

Report findings by impact with the relevant skill file, a concrete example and the smallest useful
change. Distinguish gaps in the instructions from a single agent's rendering mistake. Flag anything
that systematically misrepresents the assessment, loses the reader's place or exposes sensitive
information. Keep deferred features separate from defects in the agreed scope.
