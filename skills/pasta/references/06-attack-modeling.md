# Stage 6 — Model attacks

Show how an attacker would actually get from an entry point to a goal, using the threats from stage
4 and the vulnerabilities from stage 5. This bridges "what could go wrong" and "how it would really
happen", and gives stage 7 a realistic basis for likelihood. Read stages 1 to 5 first. The
significant threats are the goals to model, and the confirmed vulnerabilities are the building
blocks.

## Attack surface

For each component with confirmed vulnerabilities or significant threats, look at its entry points
from the attacker's side. Ask who can reach each one, what it accepts, what trust it assumes, and
what lies behind it. Compare the surface today with the surface after the stage 5 remediations. The
difference shows which paths the fixes close and what remains, which feeds stage 7's cost-benefit
reasoning. Note structural reductions too, such as an endpoint that could be removed or an
interface placed behind a new boundary.

## Attack trees

Build an attack tree for each major attacker goal, such as "exfiltrate customer PII" or "gain
admin access". Keep one tree per goal rather than one giant diagram. The root is the goal, with
sub-goals and techniques below it, OR branches for alternatives, and AND branches where every child
is required. Show the controls the attacker has to get past, and the prerequisites on the edges.
Use Mermaid `flowchart TD`, with descriptive labels on the nodes. Quote labels that contain
punctuation such as parentheses, because unquoted punctuation breaks Mermaid parsing.

```mermaid
flowchart TD
    G["Goal: read another tenant's invoices"] --> O{OR}
    O --> A1["IDOR on GET /invoices/:id - V-03"]
    O --> A2["Steal a session token"]
    A2 --> AND1{AND}
    AND1 --> S1["Stored XSS in invoice notes - V-05"]
    AND1 --> S2["Session cookie lacks HttpOnly - V-07"]
    S1 -.->|"must bypass"| C1["Control: CSP forbids inline script"]
```

Where it helps communicate with defenders, map techniques to MITRE ATT&CK, CAPEC attack patterns,
or MITRE ATLAS for AI systems. Not every application-specific step has a good mapping, so do not
force one.

## Attack paths

For the important paths, trace the full chain:

- The technique, described concretely.
- The stage 5 finding it relies on, by ID and location.
- The exploit step by step: the input, how it moves through the system, where the weakness
  triggers, and what the attacker gains for the next step.
- The prerequisites.
- Whether each control on the path blocks the attack or can be bypassed.

Chained paths deserve extra care, because their impact often exceeds any single finding. Without
code, model the paths the design permits and mark the steps as projected rather than validated.

## Feasibility and impact

For each major scenario, assess feasibility: the skill and tooling it needs, the time it takes, and
the chance of detection, given what monitoring actually exists. Describe the technical impact on
confidentiality, integrity, and availability, using the stage 1 classifications. Then write a
short plain-language narrative that a non-specialist manager could follow. When a tree has several
paths, identify the easiest one, the most damaging one, and the one most likely to succeed.

## The deliverable

Write `06-attack-modeling.md` with the attack surface analysis, the attack trees, the attack paths,
and the feasibility and impact of each scenario (`AS-01`, ...). Every significant stage 4 threat
should appear in a tree, and every significant confirmed vulnerability from stage 5 should appear in
at least one path. Grouped hygiene findings do not need trees. A vulnerability that fits no path may
matter less than its score suggests, so say so.
