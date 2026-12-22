# Reading the model

Read the stage files together. Follow the IDs through the prose, tables and diagrams. A summary
row and its expanded description are usually the same finding. Count it once. Link across files
by ID within the selected model, and use names and context for unnumbered components and flows.
Keep ambiguous matches visible as unresolved references. Two repositories can both have an
"API" and two assessments can both have a `T-01`.

## Four Question Framework + STRIDE

- Use `01-system-model.md` for scope, actors, components, assets, entry points (`EP-`), trust
  boundaries (`TB-`) and labeled flows. Carry over which parts were inferred.
- Place each `T-` from `02-threat-identification.md` on the affected component, flow or boundary.
  Keep severity, rationale and confirmed/potential status separate. A potential High deserves
  attention even when its evidence needs checking.
- Follow the threat-to-mitigation map in `03-mitigations.md`. Show existing coverage (covered,
  partially covered or uncovered), the decision (mitigate, eliminate, transfer or accept), and
  any proposed `M-` work with its priority separately. One change may address several threats.
- Use `04-validation.md` for gaps in the assessment, corrections and open questions. Show each
  validation finding on the records it names as well as among the gaps. Otherwise a threat
  marked covered still looks covered after validation questioned its control. A verdict of
  "sufficient" assesses the model's quality. It says nothing by itself about release readiness.

## PASTA

- Recover business priorities and data sensitivity from `01-objectives.md`. Use
  `02-technical-scope.md` and `03-application-decomposition.md` for scope, use cases, actors,
  entry points, trust boundaries and sensitive data paths.
- Follow each `T-` in `04-threat-analysis.md` to its outcome in `05-vulnerability-analysis.md`.
  Distinguish confirmed vulnerabilities, design weaknesses and threats ruled out with reasons.
  Keep a ruled-out threat discoverable without counting it as an open vulnerability.
- Use `06-attack-modeling.md` for documented scenarios (`AS-`), prerequisites and supporting
  findings (`V-`). Preserve alternatives and required combinations when simplifying a tree.
- Take business impact, likelihood, risk, decisions and countermeasures (`C-`) with their
  roadmap tiers from `07-risk-and-impact-analysis.md`. Keep CVSS attached to the vulnerability
  and business risk attached to the scenario. Keep residual risk tied to the proposed work it
  assumes, so it cannot read as the current state.

## Models from other sources

A model written by hand or produced by another tool rarely has the same stages or IDs. Map what
fits the same concepts: scope, components and flows, trust boundaries, threats, controls,
decisions and open questions. Keep the source's own identifiers, or refer to records by section
and title when it has none. Invented IDs that look like ThreatSmith's would seem authoritative
and match nothing in tickets or the source. Tell the user what you could not map.

## Evidence and gaps

Keep source pointers near the claims they support. Include the stage and finding ID, plus
repository and file location, design section or attributed statement when available. Carry
through scope, dates, revisions and local-change warnings from the headers. Tell the user about
inconsistent revisions or conflicting conclusions.

Link code references to the repository's remote at the revision the model records. The link
then keeps working when the report is published as an artifact or sent to another team, and the
lines match what the assessment saw. Derive the web address from each repository's git remote,
removing any credentials embedded in it, and open source links in a new tab with
`rel="noopener noreferrer"`. Keep the header's note about uncommitted changes beside the links it
affects. Where the remote or revision is unknown, keep a readable text pointer and mention it to
the user. Local paths break as soon as the file leaves the checkout.

Distinguish deployed behavior, implementation evidence, design commitments and proposals. Carry
the distinction into the overview, diagram and individual records. For example, if a team accepts
a risk for a pilot and proposes a fix before wider rollout, show the acceptance, its limits and
the proposed work together. Neither decision establishes that the control is in place.
