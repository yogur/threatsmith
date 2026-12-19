# Stage 1 — Define objectives

Establish the business lens that every later stage uses. PASTA ranks risk by what an incident would
cost the business, so this stage decides what counts as costly. A gap here skews every priority
that follows.

## What to establish

- **Business objectives.** What the system does, for whom, and why it exists. Which business
  processes depend on it, and which of those are least tolerant of disruption.
- **Security, compliance, and legal requirements.** The regulations the data and industry bring in
  (GDPR, HIPAA, PCI DSS, SOX, and similar), the standards the organization follows (SOC 2, ISO
  27001), contractual obligations, data residency and retention, and breach-notification duties.
  Only list requirements that plausibly apply, with the reason.
- **Data sensitivity.** An inventory of the data the system handles, stores, or passes on: personal
  data, financial data, health data, credentials and secrets, proprietary information, and
  behavioral or location data. Classify each type (for example public, internal, confidential,
  restricted) and note where it comes from and where it goes. Later stages map onto this
  classification rather than inventing their own, so make it the reference.
- **Business impact.** What happens if the system is breached, corrupted, or unavailable. Consider
  financial exposure, regulatory consequences, operational disruption and recovery, and reputation.
  Note recovery expectations where they are known.
- **Operational context.** The teams and processes that run the system: deployment, on-call,
  monitoring, and incident response. Weak operations amplify every risk.

If the user supplied objectives or a risk appetite, start from them, but still check them against
what you find and note any mismatch.

## Finding it

In code, look at README and docs, data models and migrations (field names such as `ssn`, `token`,
and `card` are telling), configuration schemas, integrations with payment, identity, or analytics
providers, and any compliance or license documents. In design material, look for goals, user
stories, and non-functional requirements. Much of this stage is really known by people, so this is
where a few questions to the user pay off most.

## The deliverable

Write `01-objectives.md` with sections for business objectives, requirements, data sensitivity
(ideally a table), business impact, and operational context, followed by the assumptions and open
questions. A strong version makes it obvious which data and which operations the rest of the
assessment should protect first.
