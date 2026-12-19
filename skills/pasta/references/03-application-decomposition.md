# Stage 3 — Decompose the application

Break the system into the structural elements later stages work against: use cases, actors, entry
points, assets, data flows, and trust boundaries. Stage 4 looks for threats across this map, stage
5 searches its entry points for weaknesses, and stage 6 models attacks along its paths. Anything
left off the map is invisible to all three. Read `01-objectives.md` and `02-technical-scope.md`
first.

## What to establish

- **Use cases and abuse cases.** The core and security-critical use cases (sign-in, payments,
  data export, admin actions, secret handling), mapped to the code that implements them. For each
  significant one, write at least one abuse case: how it could be misused by manipulating input,
  skipping steps, replaying requests, or racing them.
- **Actors and trust levels.** Human actors, external systems, and internal workers or scheduled
  jobs. Give each a trust level, from untrusted and public, through authenticated and internal, to
  privileged. Note which entry points each actor can reach, and through which authentication.
  Include implicit roles that the code grants without naming them.
- **Entry points (`EP-01`, ...).** For each one, record the protocol, the authentication and
  authorization it requires, the expected caller, the data it accepts, and the data it returns.
  Cover APIs and web routes, webhooks, queue consumers, CLIs and admin scripts, scheduled jobs, file
  ingestion, and debug and metrics endpoints. For systems with AI components, also include:
  - prompts, retrieved content, and tool inputs;
  - the configuration and instruction files that agent tooling loads automatically: agent settings,
    hooks, MCP server configs, and `AGENTS.md` or `CLAUDE.md` files. Note which of these the
    content an agent reads can influence.
- **Assets and data inventory.** Data stores, services, secrets, and infrastructure, each with its
  access controls and what its failure would cost. For each data type, record its stage 1
  classification, where it originates, where it is stored, where it goes, and who can read it.
  Watch for aggregation, where harmless pieces become sensitive together.
- **Data flows and trust boundaries.** See below.
- **Traits that shape later analysis.** Record whether the system exposes APIs, integrates LLMs,
  runs autonomous agents with tools or memory, has a mobile client, or is multi-tenant. Stage 4
  decides which checklists apply based on these.

## Diagrams and boundaries

Draw Mermaid data flow diagrams with trust zones as subgraphs and flows labeled with the data they
carry and its classification. Two diagrams usually earn their place: an architecture overview with
trust boundaries, and the path of the most sensitive data from ingestion to storage and back out.
Add others, such as an authentication or payment flow, when they clarify something. Quote labels
that contain punctuation such as parentheses, because unquoted punctuation breaks Mermaid parsing.

Alongside the diagrams, list the trust boundaries (`TB-01`, ...) in writing. Include the gap between
the content an agent reads and the actions it can take. For each one, record what crosses it,
in which direction, and which controls sit on it (authentication, validation, encryption, rate
limits). Diagrams show shape; the list is what later stages check against.

## The deliverable

Write `03-application-decomposition.md` with use and abuse cases, actors, entry points, the asset
and data inventory, and the diagrams with the trust boundary list. A strong decomposition gives
every entry point a trust level and an authentication requirement, and maps every data type to its
stage 1 classification.
