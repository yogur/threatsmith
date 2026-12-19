# 4. Did we do a good job? — Validation

Find out where the model is wrong or incomplete. This stage earns its place by finding real gaps. If
it only restates the earlier stages, it adds nothing. Read all three earlier deliverables, then
check them against the system itself.

A reviewer who did not build the model sees more. If subagents are available, have a fresh one
critique the model against the code or design. Give it the deliverables and the source, not your
own conclusions about them.

## What to check

- **System coverage.** Is there anything in the code or design that the model leaves out? Look for
  entry points, data stores, integrations, background jobs, admin paths, and the CI/CD pipeline.
  Compare the routes, consumers, and outbound clients actually present against the system model.
- **Threat coverage.** Was STRIDE applied to every element and every flow that crosses a trust
  boundary? A small matrix of components or flows against the six categories makes holes obvious.
  Re-check the OWASP lists from question 2 that apply, and confirm that each category with no
  finding genuinely does not apply.
- **Mitigation quality.** Do the high-severity threats have specific mitigations that would
  actually stop the attack described? Is any threat marked covered while relying on a weak or
  partial control? Are the effort estimates believable?
- **Evidence.** Spot-check cited locations, such as `file:line` references and design sections. Do
  they say what the model claims? Unsupported claims erode trust in the rest of the model.
- **Assumptions.** Which assumptions carry the most weight, and who could confirm them?

## Closing the loop

When validation finds a small gap, such as a missed endpoint or a threat without a mitigation, fix
it in the earlier deliverable, note the revision in that file's header, and record the fix here. Larger gaps belong in the findings, with a
recommendation. Either way, the reader should come away knowing what changed and what is still
open.

Finish with when to revisit the model. Typical triggers are new entry points or integrations,
changes to authentication or authorization, new kinds of sensitive data, new AI capabilities, and
security incidents. Add a review cadence suited to how fast the system changes.

## The deliverable

Write `04-validation.md`. A useful shape:

1. An overall verdict: sufficient, needs minor work, or significant gaps.
2. Findings by severity, each with a recommendation.
3. What was fixed in earlier deliverables.
4. A short recap of the accepted risks.
5. The open questions.
6. The triggers and cadence for revisiting the model.
