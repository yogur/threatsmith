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
  any proposed `M-` work separately. One change may address several threats.
- Use `04-validation.md` for gaps in the assessment, corrections and open questions. A verdict of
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
- Take business impact, likelihood, risk, decisions and prioritized countermeasures (`C-`) from
  `07-risk-and-impact-analysis.md`. Keep CVSS attached to the vulnerability and business risk
  attached to the scenario. Label residual risk after proposed work as projected.

## Evidence and gaps

Keep source pointers near the claims they support. Include the stage and finding ID, plus
repository and file location, design section or attributed statement when available. Use readable
references that still make sense offline. Carry through scope, dates, revisions and local-change
warnings from the headers. Flag inconsistent revisions or conflicting conclusions where they matter.

Distinguish deployed behavior, implementation evidence, design commitments and proposals. Carry
the distinction into the overview, diagram and individual records. For example, if a team accepts
a risk for a pilot and proposes a fix before wider rollout, show the acceptance, its limits and
the proposed work together. Neither decision establishes that the control is in place.
