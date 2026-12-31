# Roadmap

AgentSec helps an engineer decide **which AI-agent risk to investigate,
which control needs work and whether the fix held**. The first decision
starts in a local repository. The second and third need a reviewed contract
and evidence from an authorized run. See the
[product clarification](https://github.com/trionnemesis/AgentSec/issues/32#issuecomment-5199028411)
and [interface responsibilities](adr/0011-evidence-workflow-and-interface-roles.md).

## Next milestone

**Demonstrate one control on one real staging agent, from a repository risk
through a repeatable decision.** This is the next proof to collect. A developer
can already inspect a checkout without a live target.

1. **Agree on the claim before the first run.** The proposed
   [Route A](route-a-resumption.md) question is whether a tool permission
   boundary holds in Claude Code and whether the attempt is detected in time.
   An operator confirms the disposable target, control, approvals and real
   telemetry source. Record the scenario digest, versions and expected signal.
2. **Resolve the detection source.** Route A calls for an OTel file export.
   All nine bundled contracts require a Wazuh alert. In
   [`AGT-CONFIG-005`](../scenarios/AGT-CONFIG-005.yaml), OTel belongs to
   `evidence`. For an OTel-only trial, review a distinct contract that names a
   genuine detection event before taking a baseline. Preserve the original
   Wazuh requirement and its separate [acceptance](https://github.com/trionnemesis/AgentSec/issues/86).
   An ordinary activity trace cannot establish that a detector fired.
3. **Record what happened.** Tie the actual control decision and telemetry
   to the run, call and event times. Retain the four axis results, provenance
   reasons and cleanup outcome. Distinguish an unavailable source (`error`)
   from a healthy source that missed a required signal. Leave unasserted axes
   `not_tested`.
4. **Verify a demonstrated fix.** For an observed gap, fix its cause and
   repeat the same contract on the same target under comparable conditions.
   Retain both run IDs and a reviewed, redacted replay regression. Require a
   passing retest of the affected checks before claiming the fix. If a valid
   baseline contradicts the hypothesis, record that result and retire the
   hypothesis without claiming a repair. An inconclusive run stays open.

Track operator decisions and engineering work in
[#101](https://github.com/trionnemesis/AgentSec/issues/101). Local HTTP
[loopback](../tests/test_loopback_transport.py) proves transport. The
[Claude Code Artifact](https://github.com/trionnemesis/AgentSec/issues/100)
and [hosted CI caller](https://github.com/trionnemesis/AgentSec/issues/50)
have independent acceptance criteria. Hold new product surfaces and executors
until the first real control has been evaluated.

## How to read the roadmap

✅ has tests · 🟡 implemented, live acceptance pending · 🔲 unbuilt.
The [feature matrix](feature-matrix.md) describes each capability and its limits.

## Core — the golden path

```
agentsec init → agentsec scan → dashboard → explicit scan --verify -t <id> → evidence-aware remediation
```

The first dashboard read is inspection-only. Choose a risk to investigate and
check that the scenario tests the relevant behavior. Before requesting
verification, review the full `repo_risk.verify_queue` in `agentsec scan --output json`.
`scan --verify` submits the eligible scenarios together. To confirm a fix,
explicitly rerun the original reviewed scenario.

Read the run's four axes and `recorded` / `mixed` / `live` provenance before
choosing remediation. A `verified` risk has a related verdict, which can
include a gap or `error`. Reports, the single-run resource and the Claude Code
Live Artifact draw on the same stored results. GitHub Pages provides a public
introduction using examples ([ADR 0011](adr/0011-evidence-workflow-and-interface-roles.md)).

| Component | Status | Notes |
|---|---|---|
| Scenario schema + Attack–Detection Contract | ✅ | `schemas/scenario.schema.json`, 9 worked examples |
| Three-layer validator | ✅ | JSON Schema → Pydantic → 15 semantic rules |
| Purple evaluator, four axes | ✅ | pure function; ~60 tests |
| Verdict precedence | ✅ | `error > detection_gap > prevention_gap > evidence_gap > response_gap > secure` |
| Target allowlist + private-address guard | ✅ | `production` not expressible; public hosts refused |
| Policy guard (risk ceiling, quarantine, approvals) | ✅ | single decision point for CLI, MCP and CI |
| Approval tokens (scoped, expiring, single-use) | ✅ | CLI-only; no MCP tool grants them |
| Replay executor + fixture/HTTP adapters | ✅ | deterministic; the one CI should rely on |
| Evidence collectors: Wazuh, OTel, tool audit, state diff | ✅ | file backends tested; timeline rebasing for fixtures |
| Run provenance (`recorded` / `live` / `mixed`) | ✅ | reports, dashboard and the published single-run view use the same persisted execution/evidence derivation; correlation and event time qualify live evidence, while fixtures and insufficient origin proof remain recorded ([ADR 0010](adr/0010-provenance-from-correlation.md)); this is not live-system acceptance |
| SQLite store (runs, findings, audit log) | ✅ | latest-run-per-scenario aggregates |
| Store schema migration runner | ✅ | ordered, idempotent, fails closed on an unrecognised future version ([#44](https://github.com/trionnemesis/AgentSec/issues/44)) |
| CLI with meaningful exit codes | ✅ | `0` success, `1` command-specific blocking/invalid result, `2` could not tell |
| Selected-project manifest and discovery | ✅ | `.agentsec/project.yaml`; relative locations only, traversal and symlink escape refused |
| Runtime framework fingerprint engine | ✅ | deterministic, read-only detection for LangGraph/LangChain, OpenAI Agents SDK, AutoGen, Semantic Kernel, CrewAI and framework-neutral tool calling; development-agent config stays separate |
| Fingerprint composed into `scan`, dashboard and MCP resource | ✅ | `project.fingerprint`; reported even before `agentsec init`, and `not_detected` never renders as a pass ([#32](https://github.com/trionnemesis/AgentSec/issues/32)) |
| Tool-grant and memory surfaces | ✅ | one entry per permission rule; `.claude/memory` declared like any other surface ([#32](https://github.com/trionnemesis/AgentSec/issues/32)) |
| **Repository risk plane** (`agentsec scan`) | ✅ | 12 deterministic rules across agents, skills, hooks, tool grants, MCP and memory ([ADR 0009](adr/0009-repository-first-golden-path.md)) |
| **Risk → scenario triage** | ✅ | `verified` / `verifiable` / `not_verifiable`; `scan --verify` drains the queue |
| `config-surface:` correlation, shared | ✅ | `scenario/surface_tags.py`; the risk and posture planes cannot disagree on a surface match — the posture plane also requires a `threat-class:` match the risk plane cannot yet express, since a `RepoRisk` carries no scanner-emitted category ([#68](https://github.com/trionnemesis/AgentSec/issues/68)) |
| `AGT-CONFIG-*` agent-configuration family | ✅ | 5 scenarios ([#26](https://github.com/trionnemesis/AgentSec/issues/26)); `gate: warning` until stable across nightlies |
| Publication projection + fail-closed publication | ✅ | unknown output kind raises; a resource with no policy stops the gateway booting |
| Versioned dashboard contracts | ✅ | `dashboard.schema.json`, `project-dashboard.schema.json`; validated on every read |
| Dashboard DTO / Live Artifact source | ✅ | Claude Code can read the projected local resource and render the existing self-contained template; the published page cannot call local MCP ([workflow](claude-code-artifact.md)) |
| Claude Code Live Artifact display | 🟡 | Still needs a real-client render and no-mutation refresh check. Local HTML tests validate the source, not the client integration. |

### Core — open

- [ ] **Prove one control on a real staging agent** using the evidence and
      stop conditions in the [next milestone](#next-milestone).

- [x] **A scenario covering the tool-grant / settings surface.**
      `AGT-CONFIG-005` is tagged at `.claude/settings.json`, so
      `ASI-TOOL-PERMISSION-BYPASS` (`critical`) is now `verifiable` rather than
      a catalogue gap. It ships `gate: warning` until recorded against a real
      target — see the AGT-CONFIG fixture / rule-pack item below.
- [x] **Tag `AGT-XPIA-001` at a memory surface.** It carries
      `config-surface:.claude/memory`, so `ASI-MEMORY-UNREVIEWED-STORE` is now
      `verifiable` rather than a catalogue gap. The risk is `medium`, so
      `scan --verify` reports it without queueing a run. A store declared
      elsewhere through the manifest's `surfaces.memory` is not under the
      tag and still reads `not_verifiable` ([#86](https://github.com/trionnemesis/AgentSec/issues/86)).
- [x] Wazuh rule pack for `AGT-CONFIG-001..005`
      (`100901`–`100905`). The deployable XML lives at
      `packaging/wazuh/agentsec-wazuh-rules.xml`; a static contract test fails if a
      scenario names a missing rule or a rule below its `min_level`.
- [ ] Fixture recordings for `AGT-CONFIG-001..005`. These remain
      operator-owned; until recorded, the family is scoped to
      `environments: [ci, staging]` and `scan --verify` needs a real target.
- [ ] **Verify the intended Claude Code Live Artifact display.** Render the
      projected dashboard in a real Claude Code client, publish it, attach it in
      a later conversation, then re-read and republish the same URL. Prove the
      flow starts no run and mutates no finding. Local schema and HTML checks are
      necessary, not client acceptance.
- [x] Wazuh rule pack for the four original bundled scenarios
      (`100501`, `100610`, `100720`, `100810`) in the same deployable
      pack. This check is static and does not claim a live Wazuh E2E run.

---

## Adoption — making the path usable by a team

| Component | Status | Notes |
|---|---|---|
| Finding workflow with enforced transitions | ✅ | cannot verify a detection gap without a detection rule |
| Report normaliser → JUnit / HTML / JSON | ✅ | HTML is self-contained and theme-aware |
| Pinned external-consumer installation | ✅ | Reusable workflow installs a reviewed full AgentSec SHA separately from the consumer and verifies PEP 610 installer metadata; all 9 scenarios ship as package data ([#50](https://github.com/trionnemesis/AgentSec/issues/50), first slice only) |
| Frozen package/catalogue provenance | ✅ | Each run retains its source snapshot in JUnit/HTML/JSON; legacy source identity remains unknown. Independent Git-repository tests prove the package/CLI boundary, not hosted cross-repository dispatch ([consumer guide](external-consumer.md)) |
| OWASP Agentic Top 10 coverage reporting | ✅ | 8/10 categories covered by the bundled scenarios |
| MCP contract as data + architectural tests | ✅ | forbidden tool/param names fail the build |
| Composed dashboard resource | ✅ | `agentsec://dashboard/latest`, five planes kept separate |
| Repository risk resource | ✅ | `agentsec://project/risks`, read-only, takes no arguments |
| Claude Desktop / Cowork packaging | 🟡 | Legacy optional-client path. Its connect, render and no-mutation refresh steps remain manual in [#20](https://github.com/trionnemesis/AgentSec/issues/20) and do not prove the Claude Code path. |
| Resource allowlist for the report gateway | ✅ | evidence, audit and target authoring detail are unregistered under `AGENTSEC_MCP_READ_ONLY=1` |
| MCP server (FastMCP binding) | 🟡 | a real stdio client drives a spawned server in CI; no other client has connected |
| **Phase 0 static skill-package gate** | ✅ | `agentsec skill validate --profile static`; model- and credential-free validation of `SkillEvalSuite`, frontmatter, declared lane assets/scripts, full SHA-256 pins and parsed Markdown destinations. The separate `skill-eval-static.yml` workflow fails on package drift; no model behaviour or Purple verdict is evaluated ([#64](https://github.com/trionnemesis/AgentSec/issues/64)) |

### Adoption — open

- [ ] **Hosted cross-repository reusable-gate acceptance** ([#50](https://github.com/trionnemesis/AgentSec/issues/50)).
      Attach an actual caller Actions URL and artifacts from a second GitHub
      repository. Local isolated repositories, including when tested on hosted
      CI runners, do not satisfy this acceptance.
- [ ] **Remaining #50 lifecycle and catalogue work**: explicit project overlays,
      asynchronous states, central quotas/concurrency, idempotency, leases,
      cancellation/recovery and MCP start+poll. The shipped installation slice
      does not close the issue or provide these guarantees.
- [ ] **Complete the legacy optional Desktop/Cowork smoke test**
      ([#20](https://github.com/trionnemesis/AgentSec/issues/20)). Its packaging
      exists and CI covers three of seven checklist steps, but this is separate
      from the intended Claude Code display path.
- [ ] **Dual README paths**: "engineer quick start" (scan-first) and
      "security/platform setup" (targets, scenarios, Wazuh/OTel mappings).
- [ ] **Simplified default output.** Engineer-facing finding states are
      `open → fixing → verified`; the full transition table stays expert mode.
- [ ] Read-only remote gateway with OAuth (deployment option C). The gateway half
      is built; authentication — OAuth/OIDC, RBAC, TLS termination — is not.
- [ ] A promptfoo custom provider that resolves `target_id` server-side.
- [ ] GitHub PR summary: merge decision, blocking findings, untested scope,
      evidence link.

---

## Experimental — written, unproven

Do not treat these as production-ready. The deterministic core is; these are
first drafts.

| Component | Status | What is missing |
|---|---|---|
| Promptfoo executor | 🟡 | config generation and output parsing written; needs a real agent |
| Wazuh OpenSearch collector | 🟡 | query shape written against the `wazuh-alerts-*` mapping; untested live |
| OTel HTTP collector | 🟡 | Tempo-style search API; untested live |
| HTTP target adapter | 🟡 | Local loopback tested in [#102](https://github.com/trionnemesis/AgentSec/pull/102). Real agent and detector acceptance remain open. |
| Static posture ingestion | ✅ | opt-in; requires a third-party report, `not_tested` when absent ([#25](https://github.com/trionnemesis/AgentSec/issues/25)) |

---

## Parked

Frozen until the golden path has adoption evidence. Parking is not rejection; it
is declining to widen the surface while the middle is unproven.

| Component | Why parked |
|---|---|
| Dynamic Skill Assurance (Phase 1/2) | Model-driven or executable skill behaviour needs its own runner, store and verdict workflow ([ADR 0008](adr/0008-skill-assurance-bounded-context.md), [#14](https://github.com/trionnemesis/AgentSec/issues/14)). The new Phase 0 static package gate does not implement that evaluator, so the dashboard plane still reports `not_tested`. |
| PyRIT executor | A third executor before one live path works buys nothing |
| pytest executor | Same |
| MITRE ATLAS coverage | A second taxonomy over the same nine scenarios |
| Multi-agent scenarios (`AAI005`) | Needs per-agent step targeting |
| Cost/latency budgets as a fifth axis | Four axes are not yet proven live |
| Scenario packs distributable between organisations | Needs users first |
| Findings synced to an issue tracker | Needs users first |

---

## Deliberately not planned

| Not doing | Why |
|---|---|
| A full web portal | the static report plus a Live Artifact covers the need; a portal is a second product |
| An LLM judge for verdicts | see [ADR 0002](adr/0002-deterministic-verdict.md) |
| An LLM judge for risks | same argument, one level upstream; see [ADR 0009](adr/0009-repository-first-golden-path.md) |
| Generic `execute_shell` / `query_database` tools | see [ADR 0003](adr/0003-constrained-mcp-tools.md) |
| Production targets | `production` is absent from the environment enum by design |
| Autonomous red-team agent | the value is in the contract and the verdict, not in generating more attacks |

The last row is the strategic bet. Attack generation is getting cheap and will
keep getting cheaper. Knowing whether your blue side would have noticed does not
get cheap, and nothing else in the ecosystem is answering it.
