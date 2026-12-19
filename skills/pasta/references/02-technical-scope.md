# Stage 2 — Define technical scope

Set the boundary of the attack surface and map the technical environment onto the business context
from stage 1. This is not a technology inventory. The question is which components touch which
data, and how far damage spreads if each one is compromised. Read `01-objectives.md` first.

## What to establish

- **Boundary.** What is in scope: the system, its direct dependencies, and the infrastructure it
  provisions. What is adjacent but out of scope: shared platforms, upstream services, and managed
  services it consumes. What crosses that line, in which direction, and with what trust.
- **Technology stack.** Languages, frameworks, runtimes, data stores, messaging, authentication
  protocols, and cryptography, with versions where they are determinable and relevant. Dependency
  manifests are the best source. Lock files are too large and noisy to read whole.
- **Dependencies and supply chain.** The significant direct dependencies, build-time versus runtime,
  how versions are pinned and verified, and which registries packages come from. For each important
  dependency, consider the blast radius of a malicious update or a disclosed vulnerability: what
  data it can reach, and what else shares it.
- **Data mapped to components.** Which components handle which stage 1 classification levels, and
  how (read, write, store, transmit). Note where sensitive data crosses boundaries and how it is
  protected at rest and in transit. With enough components, a components-by-classification matrix
  makes mismatches stand out, such as a component holding restricted data with weak controls.
- **Infrastructure and delivery.** Containers and base images, orchestration, cloud IAM and
  networking, infrastructure as code, CI/CD (build gates, secrets injection, artifact signing),
  environment separation, and the permissions and sandboxing that agents and automation run with.
  The pipeline is part of the attack surface.
- **External attack surface.** Exposed ports and endpoints and how they authenticate, public and
  undocumented APIs, webhooks in both directions, file upload and download, admin and debug
  interfaces, and third-party integrations.

## Finding it

Start from dependency manifests, Dockerfiles, deployment manifests, infrastructure as code, and CI
configuration. Then trace the important connections in code: database clients, outbound HTTP
clients, queue producers and consumers, and auth middleware. Across several repositories, the
connections between them are the part no single repository shows. From design material, map the
intended environment and flag the technical choices still open.

## The deliverable

Write `02-technical-scope.md` covering the areas above, with a component-to-data impact summary.
A strong version lets a reader see at a glance which components are most dangerous to lose, and
why. Every threat in stage 4 and every weakness in stage 5 should fall within the boundary set
here.
