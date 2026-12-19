# 2. What can go wrong? — Threat identification

Find the threats that matter for this system, using STRIDE to avoid blind spots. Read
`01-system-model.md` first and build a coverage list from it: components, entry points, and the
flows that cross trust boundaries.

## Applying STRIDE

STRIDE can be applied to each element of the model, or to each interaction between elements. Most
real threats sit on flows that cross a trust boundary, so asking the six questions of those flows
is usually more productive than working through every component and category mechanically. Use the
component view to check that nothing was skipped.

- **Spoofing.** Can someone or something claim to be another user, service, or webhook sender? Look
  at authentication, token and signature validation, and service-to-service identity, including
  from inside the network.
- **Tampering.** Can data be changed without detection, in transit, at rest, or as it crosses a
  boundary? Look for client-controlled values the server trusts, missing integrity checks, and
  writable configuration or build artifacts.
- **Repudiation.** Can a security-relevant action happen without an attributable, tamper-resistant
  record?
- **Information disclosure.** Can data leak through responses, errors, logs, caches, timing, overly
  broad queries, or weak tenant isolation? Trace each sensitive data type from question 1.
- **Denial of service.** Can resources be exhausted? Look for unbounded inputs, expensive
  operations without limits, fragile upstream dependencies, and cost exhaustion such as LLM token
  spend.
- **Elevation of privilege.** Can someone do more than they are allowed to? Look for missing or
  inconsistent authorization, object references without ownership checks, role confusion,
  injection leading to code execution, and confused deputies, including agents acting with a
  user's privileges.

STRIDE is a completeness lens, not the whole answer. Business-logic abuse, supply-chain
compromise, privacy harms, and AI-specific threats such as prompt injection or excessive agency fit
it awkwardly. Name these for what they are, and map them to a STRIDE category only where that
helps.

## Coverage reminders

These OWASP lists help notice gaps. They are not a template, and mapping each threat to a category
is optional. Use the lists that match the traits recorded in question 1. It is also useful to note
which categories do not apply, because question 4 checks coverage.

These editions may be newer than the ones you remember, and IDs shift between editions. When you
cite a category, give its name and edition, for example "Excessive Agency (LLM Top 10 2026)", and
not a bare ID.

- **OWASP Top 10:2025** (web applications; access control, supply chain, and injection apply well
  beyond the web): A01 Broken Access Control,
  A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures,
  A05 Injection, A06 Insecure Design, A07 Authentication Failures, A08 Software or Data Integrity
  Failures, A09 Security Logging and Alerting Failures, A10 Mishandling of Exceptional Conditions.
- **OWASP API Security Top 10:2023** (if the system exposes APIs): API1 Broken Object Level
  Authorization, API2 Broken Authentication, API3 Broken Object Property Level Authorization, API4
  Unrestricted Resource Consumption, API5 Broken Function Level Authorization, API6 Unrestricted
  Access to Sensitive Business Flows, API7 Server Side Request Forgery, API8 Security
  Misconfiguration, API9 Improper Inventory Management, API10 Unsafe Consumption of APIs.
- **OWASP Top 10 for LLM Applications 2026** (if it integrates LLMs): LLM01 Prompt Injection,
  LLM02 Sensitive Information Disclosure, LLM03 Excessive Agency, LLM04 Supply Chain, LLM05 Data
  and Model Poisoning, LLM06 Unbounded Consumption, LLM07 Misinformation, LLM08 Hidden Context
  Exposure, LLM09 Vector and Embedding Weaknesses, LLM10 Improper Output Handling.
- **OWASP Top 10 for Agentic Applications 2026** (if it runs autonomous agents with tools, memory,
  or other agents): ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and
  Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI05 Unexpected Code Execution (RCE),
  ASI06 Memory & Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading
  Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents.
- **OWASP Mobile Top 10:2024** (if it has a mobile client): M1 Improper Credential Usage, M2
  Inadequate Supply Chain Security, M3 Insecure Authentication/Authorization, M4 Insufficient
  Input/Output Validation, M5 Insecure Communication, M6 Inadequate Privacy Controls, M7
  Insufficient Binary Protections, M8 Security Misconfiguration, M9 Insecure Data Storage, M10
  Insufficient Cryptography.

## Scanners

When modeling from code, security scanners that are already installed (for example Semgrep, Trivy
or OSV-Scanner, and Gitleaks) can provide useful evidence. Check what is available and ask before
installing anything. Treat findings as evidence for or against threats, not as threats themselves,
and set aside the false positives. Configuration and ignore files inside the repository, such as
`.semgrepignore`, `.gitleaks.toml`, or `.trivyignore`, can silence findings. Note any you find, and
consider a run that does not use them. Run secret scanners with redaction on, so that secret values
do not end up in your context or the deliverable.

## Describing each threat

Give each threat what a reader needs in order to judge and act on it:

- An ID and a short title.
- Its STRIDE category, or another label where STRIDE does not fit.
- The affected component, flow, or trust boundary, using names from the system model.
- A concrete scenario: who the attacker is, what they do, and what they gain, with evidence.
- Whether it is **confirmed** (seen in the code or design) or **potential** (plausible but not
  verified).
- A severity (Critical, High, Medium, or Low) with a one-line rationale covering likelihood and
  impact.

Be specific. "`GET /api/users/:id` in `handlers/users.py:45` returns any user's record without an
ownership check" is actionable; "the API may have authorization issues" is not. Leave out generic
threats that do not apply to this system, because padding hides the real ones. Every component in
the system model should appear in at least one threat, or carry a short note on why nothing
significant was found.

## The deliverable

Write `02-threat-identification.md`, organized by component, by trust boundary, or by STRIDE
category, whichever reads most clearly for this system. A summary table at the top (ID, title,
component, category, severity, status) helps readers find the important threats quickly.
