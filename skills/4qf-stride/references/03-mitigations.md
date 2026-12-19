# 3. What are we going to do about it? — Mitigations

Decide on a response to each threat and turn those decisions into work an engineering team can pick
up. Read `01-system-model.md` and `02-threat-identification.md` first. Every threat from question 2
should end up with a decision. A threat that silently drops out is the most common way a threat
model fails.

## Deciding per threat

There are four honest responses to a threat:

- **Mitigate** it with controls.
- **Eliminate** it by removing the feature, endpoint, or data that creates it.
- **Transfer** it to someone better placed to handle it, such as a platform team or a provider.
- **Accept** it, with a reason.

Mitigation is the most common response but not the only one. Removing an unused admin endpoint
often beats hardening it.

## Existing controls

Before recommending anything, look at what is already in place: authentication and authorization,
input validation, encryption, logging and monitoring, rate limiting, dependency management, and
secrets handling. For each control, ask whether it covers every path to the asset it protects, and
whether it can be bypassed. A control that exists on one route but not on a parallel one is a
partial control. Classify each threat as **covered**, **partially covered**, or **uncovered**.

When modeling a design that is not built yet, the controls the design commits to play this role.
The recommendations then become design requirements rather than fixes.

## Recommendations

For each gap, write a mitigation (`M-01`, ...) specific enough to become a ticket:

- What to change and where: the file, function, configuration, or design element.
- Whether it prevents, detects, or helps recover. Defense in depth usually combines more than one.
- Effort: **Low** (configuration or a small change, hours), **Medium** (a new component or a
  meaningful refactor, days), or **High** (an architectural change, weeks).
- Priority from severity and effort: **P0** (fix now), **P1** (soon), **P2** (next cycle), or **P3**
  (backlog). Flag quick wins, meaning low effort with a high reduction in risk.
- Which threats it addresses. One mitigation often covers several threats, and that is worth
  noting.

Be realistic about effort. Underestimating architectural changes undermines trust in the whole
roadmap.
## Residual and accepted risk

After the recommended mitigations, say what risk remains and why. For each accepted risk, record the
rationale, any compensating controls, the conditions that should trigger a second look, and an owner
if one is known. Acceptance should always be explicit and written down.

## The deliverable

Write `03-mitigations.md`. A useful shape:

1. A summary: how many threats are covered, partially covered, or uncovered, and the top
   priorities.
2. The existing controls and how effective they are.
3. A threat-to-mitigation map showing each threat's status and mitigation IDs.
4. The recommendations, sorted P0 to P3.
5. The residual and accepted risks.
