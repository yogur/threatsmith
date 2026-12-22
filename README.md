# 🔒 ThreatSmith - Threat Modeling for the Agentic AI Era 🤖

```
 ████████╗ ██╗  ██╗ ██████╗  ███████╗  █████╗  ████████╗ ███████╗ ███╗   ███╗ ██╗ ████████╗ ██╗  ██╗
 ╚══██╔══╝ ██║  ██║ ██╔══██╗ ██╔════╝ ██╔══██╗ ╚══██╔══╝ ██╔════╝ ████╗ ████║ ██║ ╚══██╔══╝ ██║  ██║
    ██║    ███████║ ██████╔╝ █████╗   ███████║    ██║    ███████╗ ██╔████╔██║ ██║    ██║    ███████║
    ██║    ██╔══██║ ██╔══██╗ ██╔══╝   ██╔══██║    ██║    ╚════██║ ██║╚██╔╝██║ ██║    ██║    ██╔══██║
    ██║    ██║  ██║ ██║  ██║ ███████╗ ██║  ██║    ██║    ███████║ ██║ ╚═╝ ██║ ██║    ██║    ██║  ██║
    ╚═╝    ╚═╝  ╚═╝ ╚═╝  ╚═╝ ╚══════╝ ╚═╝  ╚═╝    ╚═╝    ╚══════╝ ╚═╝     ╚═╝ ╚═╝    ╚═╝    ╚═╝  ╚═╝
```

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge" alt="MIT License"></a>
</p>

ThreatSmith is a set of threat modeling skills for coding agents. It works as a plugin for both
Claude Code and Codex. The skills guide an agent through an established methodology, and the agent
does the analysis directly against your code, your design documents, or a conversation with you.
The result is a structured threat model written as markdown next to the code. Use `visualize`
to help engineers and stakeholders explore the system, its risks and the proposed responses.

The skills describe what a strong threat model covers and why. They leave the agent room to adapt
the process to the system in front of it, whether that is a small service, a feature still on
paper, or several repositories that together make up one system.

## Skills

| Skill | Purpose | Deliverables |
|---|---|---|
| `4qf-stride` | The [Four Question Framework](https://github.com/adamshostack/4QuestionFrame), with [STRIDE](https://en.wikipedia.org/wiki/STRIDE_model) for finding threats. Lighter and faster; the default choice. | System model, threat identification, mitigations, validation |
| `pasta` | [PASTA](https://handbook.gitlab.com/handbook/security/product-security/security-platforms-architecture/application-security/threat-modeling/#pasta-stages) (Process for Attack Simulation and Threat Analysis). Risk-centric and deeper, with attack trees, scored vulnerabilities, and a remediation roadmap tied to business impact. | Objectives, technical scope, decomposition, threat analysis, vulnerability analysis, attack modeling, risk and impact analysis |
| `visualize` | Explore an existing model from either methodology. Follow a risk from an architecture diagram to its evidence and controls. | One self-contained `threatmodel.html` file |

## Install in Claude Code

```bash
claude plugin marketplace add yogur/threatsmith
claude plugin install threatsmith@yogur-threatsmith
```

Skills are namespaced, for example `/threatsmith:4qf-stride`. To update later, run
`claude plugin marketplace update yogur-threatsmith`.

## Install in Codex

Add this repository as a Codex marketplace:

```bash
codex plugin marketplace add yogur/threatsmith --ref main
```

Then restart the ChatGPT desktop app, open **Plugins**, choose **ThreatSmith**, and install it.
Start a new Codex task after installing so the skills load. To pick up a published update later,
run `codex plugin marketplace upgrade yogur-threatsmith`.

## Usage

Ask for a threat model in your own words or name the skill.

```text
Threat model this repository.
/threatsmith:4qf-stride Model the checkout flow across ./payments-api and ./checkout-web.
$pasta Run a PASTA assessment of the design in docs/rfcs/042-sso.md. It isn't built yet.
Pair with me on a threat model of the new webhook ingestion service.
```

The agent works out the scope and sources from the request. It asks a few questions when someone
is there to answer, and records its assumptions when no one is. On larger systems it fans out
subagents to explore in parallel, then synthesizes the results itself.

## Output

Deliverables go to `threatmodel/` at the repository root, one markdown file per stage. Each file
starts with a short provenance header recording the date, the scope, the sources, and the commit
of each repository covered, so you can tell how current the model is. Threats, mitigations, and
findings carry stable IDs, such as `T-04` and `M-02`, that tickets and reviews can reference.

Committing `threatmodel/` gives coding agents and reviewers the security context of the system:
trust boundaries, sensitive data, known threats, and required controls. Point to it from your
`AGENTS.md` or `CLAUDE.md` so that agents planning or reviewing changes read it.

### Visualize an existing model

Run `/threatsmith:visualize` in Claude Code or `$visualize` in Codex. You can also ask in plain
language, for example, “Turn the assessment in threatmodel/pasta/ into an interactive briefing
for the checkout team.”

Open `threatmodel.html` beside the stage files in a browser. It works offline. Start with
**Overview** for the main risks and priorities. In **Explore**, select a component, flow or trust
boundary to see its details in a panel beside the diagram. Follow links into **Threats** and
**Controls** for evidence and decisions, and jump from any finding back to the affected flow.

Source references link to each repository at the revision the model records, so they keep
working if you publish the report as an artifact or send it to another team. The report is a
snapshot and shows when it was generated. It summarizes the model and adds no findings or
scores of its own, so to change what it says, update the Markdown and run the skill again. It can
contain sensitive architecture and risk details, so check the intended audience before sharing it.

## Earlier versions

Versions up to 0.3.1 were a Python CLI, published on PyPI, that drove Claude Code or Codex through
each stage as a separate session. That code is preserved at the `v0.3.1` tag. Ideas carried over
from it and planned next are in [docs/future-ideas.md](docs/future-ideas.md).

## Development

Validate each skill with Anthropic's skill-creator:

```text
uv run --with pyyaml python <skill-creator>/scripts/quick_validate.py skills/<skill-name>
```

## License

MIT License.
