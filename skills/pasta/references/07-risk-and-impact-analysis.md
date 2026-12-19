# Stage 7 — Analyze risk and impact

Turn the attack scenarios into business risk and a remediation roadmap that a team can execute. This
is where PASTA pays off: priorities are set by what an incident would cost and how likely it is, not
by technical severity alone. Read stages 1 to 6 first. Stage 1 supplies the business terms, stage 5
the scored evidence, and stage 6 the scenarios and their feasibility.

## Risk per scenario

For each stage 6 scenario:

- **Business impact.** Rate it on a scale such as Critical, High, Medium, and Low, in stage 1
  terms: what data is exposed and how much of it, the regulatory consequences, operational
  disruption and recovery time, the financial exposure (order of magnitude is enough), and the
  blast radius across systems and users.
- **Likelihood.** Combine stage 6 feasibility and the stage 5 scores into a rating such as Almost
  certain, Likely, Possible, Unlikely, or Rare.
- **Risk rating.** Combine impact and likelihood in a matrix. Show the matrix you used, so the
  ratings can be checked and argued with.

## Countermeasures

For each vulnerability and attack path, identify countermeasures (`C-01`, ...):

- **Preventive:** a code fix, an architectural change, hardening, or a dependency update.
- **Detective:** logging, alerts, or anomaly detection on the paths stage 6 showed are currently
  unmonitored.
- **Corrective:** incident response, recovery, or circuit breakers.
- **Compensating:** interim protection such as WAF rules, rate limits, or access restrictions while
  the real fix lands.

For each countermeasure, record what it addresses (vulnerability IDs and attack paths), the
specific change and where it goes, its effort, and any dependencies on other work. Without code,
countermeasures become design requirements for the build.

## Residual risk, cost, and benefit

After the countermeasures, rate each scenario again. Some fixes eliminate a weakness, while others
only make it harder to exploit. Show the reduction, for example from Critical to Low. Then weigh
each countermeasure's effectiveness against its cost:

- **Effectiveness:** how much risk it removes, how many paths it closes, and whether it lasts.
- **Cost:** implementation effort, operating cost, and the risk of the fix breaking something.

Call out cross-cutting benefits. Hardening a shared auth library, or adding monitoring that catches
several paths, is worth more than its single finding suggests. For risk that is accepted rather
than reduced, record why, who should own the decision, and what should trigger a second look.

## Roadmap

Group the countermeasures into tiers:

- **P0 (immediate):** high risk with a cheap fix, anything actively exploitable, and compliance
  gaps.
- **P1 (short term):** high risk needing moderate effort, and fixes that close many paths.
- **P2 (medium term):** architectural changes and defense in depth.
- **P3 (long term):** low risk, diminishing returns, and work that depends on wider platform
  changes.

Order each tier so that dependencies come first. Each item should convert directly into a ticket,
with its countermeasure, the findings it resolves, the expected risk reduction, its effort, and how
to verify it is done.

## The deliverable

Write `07-risk-and-impact-analysis.md`. Open it with a short summary of the overall risk posture and
the P0 items. If the user asked a decision question, such as whether to adopt or ship something,
answer it there along with its conditions. Then cover the risk assessment of each scenario, the
countermeasures, the residual risk with the cost-benefit analysis, the accepted risks, and the
roadmap. Every stage 6 scenario should have a risk rating. Every confirmed stage 5 vulnerability
should have a countermeasure or an explicit acceptance. Be specific: "Parameterize the `user_id`
query in `api/users.py:34` (C-04, resolves V-02). Risk drops from Critical to Low. About 2 hours.
It also protects `admin/reports.py:112`, which uses the same query builder." beats "fix SQL
injection".
