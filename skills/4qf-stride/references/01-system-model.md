# 1. What are we working on? — System model

Map the system well enough that the next question can find threats in it. What matters is
coverage: components, the data moving between them, and where trust changes. Anything left off this
map becomes a blind spot in every later stage, so a complete map is worth more than deep detail on
any one part.

## What to capture

Cover what is relevant to this system, at a depth that matches it:

- **Purpose and context.** What it does and for whom, the operations the business depends on, and
  what would hurt most if it went wrong: data exposure, money, availability, safety, or trust.
- **Components and technology.** Services, frontends, workers, data stores, queues, caches, and
  third-party services. Note languages, frameworks, and versions where they matter for security.
- **Actors and assets.** Roles and privilege levels (anonymous, user, admin, support staff, service
  accounts, CI), data classified by sensitivity, secrets and keys, and the infrastructure itself.
- **Entry points.** Every way in: HTTP, GraphQL, and gRPC endpoints; webhooks; queue consumers;
  CLIs; file uploads and imports; admin, debug, and health endpoints; scheduled jobs. For systems
  with AI components, also include:
  - prompts, retrieved content, and tool inputs;
  - the configuration and instruction files that agent tooling loads automatically: agent settings,
    hooks, MCP server configs, and `AGENTS.md` or `CLAUDE.md` files. Note which of these the
    content an agent reads can influence.
- **Data flows.** Where data enters, how it is transformed, where it is stored, and where it leaves.
  Trace sensitive data end to end.
- **Trust boundaries.** The places where trust changes: network edges, the step from anonymous to
  authenticated, role changes, service-to-service hops, data leaving for third parties, tenant
  separation, and the gap between the content an agent reads and the actions it can take.
- **Deployment and operations.** Runtime, network exposure, secrets management, environments, the
  permissions and sandboxing that agents and automation run with, and the CI/CD pipeline, which is
  part of the attack surface.
- **Traits that shape later analysis.** Record whether the system exposes APIs, integrates LLMs,
  runs autonomous agents with tools or memory, has a mobile client, or is multi-tenant. Question 2
  decides which checklists apply based on these.

## Finding it

In code, the docs, manifests, and deployment configuration usually give the overall shape quickly.
Then routes, middleware, and auth show the entry points and controls, data models show what is
stored, and outbound clients show integrations. Infrastructure-as-code and CI configuration fill in
deployment.

From design material, separate what the design commits to from what is still open. Open decisions
often matter most for security, because they can still be made safely.

Across several repositories, treat each one as a group of components. The connections between them
(APIs, queues, shared databases, shared credentials) are the most important things to capture,
because they are invisible from inside any single repository.

## Diagrams

Draw at least one data flow diagram in Mermaid, with trust boundaries as subgraphs and flows
labeled with what they carry. Add more when they clarify something, such as deployment topology, an
authentication flow, or the path of the most sensitive data.

```mermaid
flowchart LR
    subgraph Internet
        User[Browser]
    end
    subgraph "App tier"
        API[API server]
        Worker[Job worker]
    end
    subgraph "Data tier"
        DB[(Postgres)]
        Q[[Job queue]]
    end
    Pay[Payment provider]
    User -->|"HTTPS, session cookie"| API
    API -->|"orders, PII"| DB
    API -->|"enqueue receipt job"| Q
    Q --> Worker
    Worker -->|"charge request, card token"| Pay
```

Quote labels that contain punctuation such as parentheses, because unquoted punctuation breaks
Mermaid parsing.

## The deliverable

Write `01-system-model.md` with a section for each area above that applies, the diagrams, and the
assumptions and open questions. A strong system model lists every external entry point and every
flow that crosses a trust boundary, backs its claims with evidence, and marks what is inferred
rather than confirmed.
