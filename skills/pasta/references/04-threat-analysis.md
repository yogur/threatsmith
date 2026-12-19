# Stage 4 — Analyze threats

Identify the threats this system realistically faces: who would attack it, what they would go
after, and how. Read stages 1 to 3 first. Use the decomposition as a coverage list (components,
entry points, and trust-boundary crossings), the stage 1 classifications to judge impact, and the
stage 2 stack to judge which attack patterns apply.

## Threat actors

Start from the adversary, because likelihood depends on who is motivated and able. Consider the
relevant classes: opportunistic attackers running automated scans, motivated external attackers
after this system's data or money, malicious or careless insiders, compromised third parties and
dependencies, and, where the stakes warrant it, well-resourced attackers. For each class, consider
what it wants from this system and which entry points it can reach.

## Finding threats

- **STRIDE as a completeness lens.** Ask the six questions (spoofing, tampering, repudiation,
  information disclosure, denial of service, elevation of privilege) of each component, and
  especially of each flow that crosses a trust boundary. That is where most real threats sit.
- **Scenarios.** Sketch the important threats as short scenarios: what the attacker wants, the
  entry point they use, what they do, and what they gain. Give each a probability (High, Medium, or
  Low) based on motivation, complexity, preconditions, and how detectable it is. Prioritize
  scenarios against the most valuable assets and those that chain smaller weaknesses together. Keep
  them brief and attach them to their threats. Stage 6 develops the important ones into full attack
  scenarios (`AS-01`, ...), once stage 5 has shown what actually holds.
- **Threat intelligence.** Consider what attacks this kind of system actually sees. That includes
  known failure modes of the frameworks and libraries in use, vulnerability classes (CWE) the stack
  is prone to, incidents in the same domain, and supply-chain attacks on similar ecosystems. This
  grounds the analysis in what happens in practice, not only in what is possible.
- **Beyond STRIDE.** Business-logic abuse, privacy harms, and AI-specific threats such as prompt
  injection and excessive agency fit STRIDE awkwardly. Name them for what they are.

## Coverage reminders

These OWASP lists help notice gaps. They are not a template. Use the lists that match the traits
recorded in stage 3, and note which categories do not apply.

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

## Describing each threat

For each threat, give an ID (`T-01`) and a title. Record the affected components and entry points,
using names from stage 3, and the STRIDE category or other label. Describe the scenario with its
evidence, and give its probability with a rationale and the impact on confidentiality, integrity,
and availability. Mark it **confirmed** if a vulnerable pattern was seen, or **potential** if stage
5 still needs to test it. Specific beats generic: name the endpoint, the file, and the missing
check. Every component from stage 3 should appear in at least one threat, or carry a short note on
why nothing significant applies.

## The deliverable

Write `04-threat-analysis.md` with the threat actors, a summary table of threats, the threats
themselves, the main scenarios, the threat-intelligence context, and the coverage notes. Stage 5
treats each threat here as a hypothesis to test, so make each one testable.
