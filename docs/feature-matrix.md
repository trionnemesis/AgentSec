# Feature matrix

Converges [#32](https://github.com/trionnemesis/AgentSec/issues/32). One golden
path, and every capability classified by what it does for that path.

The problem #32 named was not that any single capability was wrong. It was that
the repository had accumulated five product surfaces — purple execution, CI
gates, Claude/MCP/Desktop integration, project discovery, static posture
ingestion — each defensible on its own, none of them ordered relative to the
others, so a new engineer could read the README and still not know what to run
first.

This document fixes the order. It does not remove anything that works.

---

## The golden path

```
agentsec init                                      write a manifest once, if missing
agentsec scan                                      find the attack surface and rank it
agentsec dashboard --html results/dashboard.html  inspect risks without starting a run
agentsec scan --verify -t <id>                     optionally submit the high/critical queue
agentsec dashboard --html results/dashboard.html  read the run, axes and provenance, then remediate
```

The dashboard is useful before the first run. The engineer can review the
inventory, locate a risk, see what the current catalogue covers and decide
whether to request verification. The Purple Harness then evaluates the
evidence against a reviewed contract.

**Read the queue before requesting a run.** `agentsec scan --output json`
lists `repo_risk.verify_queue`. The queue contains unique scenario IDs for
`verifiable` high and critical risks. A surface match alone does not establish
that a scenario tests this exact issue. A verdict from a previous run may
remove a scenario from the queue even when a fix still needs a retest. Compare
the target, relevant source and contract before reusing any result. For a
retest, explicitly select the original reviewed scenario.

Everything below is classified by its relationship to that path.

### Why inspection comes first

The [product clarification in #32](https://github.com/trionnemesis/AgentSec/issues/32#issuecomment-5199028411)
gives application engineers a useful first step while the platform team prepares
an approved target and telemetry for dynamic verification.

`agentsec scan` can classify a checkout before initialization. For ranked
risks, review the project manifest. For scenario matches, check which
catalogue is loaded. CI can reuse the reviewed tests once a team has a target
and evidence sources in place.

### Read one risk all the way through

Do not collapse the six claims below into one status. The dashboard, report and
single-run resource are views of this same evidence chain:

| Step | Question | Honest reading |
|---|---|---|
| Repository risk | What surface did inspection flag? | A deterministic static match is a reason to test, not a verdict. |
| Reviewed scenario | What Attack–Detection Contract covers it? | `verifiable` means a matching scenario exists; it has not necessarily run. |
| Run | Which immutable execution produced the result? | `verified` means a verdict exists, including a gap or `error`; it does not mean safe. |
| Four axes | What held, failed, errored or was unasserted? | Read prevention, detection, evidence and response individually; `not_tested` is never pass. |
| Provenance | What did this run actually observe? | `recorded`, `mixed` and `live` qualify the result; they do not change its verdict. |
| Remediation | What changes, and what must rerun? | Follow the failed axes, keep the same reviewed contract, and verify only with a later run. |

The Claude Code Live Artifact is the primary read-only evidence interface over
the project's published dashboard DTO. The Claude Code session reads the local
resource, renders self-contained HTML, and publishes a snapshot; the published
page cannot call the local MCP server. Refresh is a session re-read and
same-URL republish. The public eight-page GitHub Pages site is only an
introduction; it uses labelled examples and never receives or publishes a
user's raw evidence. Desktop/Cowork packaging is a separate legacy
optional-client path. See [ADR 0011](adr/0011-evidence-workflow-and-interface-roles.md)
and the [Claude Code Artifact guide](claude-code-artifact.md).

### Responsibility matrix

| Component | Role | Boundary |
|---|---|---|
| Claude Code agent / workbench | Discover and classify runtime agent code separately from development-agent configuration; triage risks, draft contracts, read results, prepare fixes and present the read-only Live Artifact. | Does not grant permission, execute the harness, decide a verdict or mutate through the Artifact. |
| MCP gateway | Validate constrained inputs, project allowed output and delegate to `HarnessService`. | Adapter only; no independent policy or capability. |
| Single AgentSec skill | Route one workbench through Red and Blue guidance; Phase 0 pins reviewed package bytes and links. | Guidance is not permission; static integrity is not dynamic Skill Assurance. |
| Host hook | Reject unsafe coding-agent tool requests as defense in depth. | Does not replace service policy and is not target-side evidence. |
| Deterministic service / evaluator | Enforce policy, execute reviewed scenarios, collect evidence, resolve four axes and persist/query results. | No model, UI or gateway may recalculate the verdict. |
| Claude Code Live Artifact | Present projected risks, runs, axes, provenance and next actions without mutation. | Primary runtime display; no raw private evidence, run start, finding mutation or verdict inference. |

---

## Core — the golden path itself

Changes here need an ADR. These are load-bearing.

| Capability | Where | Role on the path |
|---|---|---|
| Attack–Detection Contract + four-axis evaluator | `evaluation/` | The credibility engine for a selected risk. It turns reviewed execution and evidence into a stable result; it is not the repository entry point or display layer. |
| Verdict precedence | `evaluation/axes.py` | `error > detection_gap > prevention_gap > evidence_gap > response_gap > secure`. Frozen. |
| Selected-project resolution + manifest | `project/` | Which repository. A process-boundary decision, never a tool argument ([ADR 0003](adr/0003-constrained-mcp-tools.md)). |
| Surface discovery | `project/discovery.py` | Agents, skills, hooks, settings, instructions, MCP servers, tool grants, memory. Inventory only. |
| Runtime framework fingerprint | `project/fingerprint.py` | Distinguishes application runtime agents from Claude Code, Codex, Gemini CLI, Cursor and MCP development configuration without importing repository code. Composed into the `project` plane, so `scan`, the dashboard and the MCP resource read one classification. |
| Repository risk plane | `inspect/` | Turns the inventory into ranked risks, and each risk into `verified` / `verifiable` / `not_verifiable` ([ADR 0009](adr/0009-repository-first-golden-path.md)). |
| `config-surface:` correlation | `scenario/surface_tags.py` | The one bridge from a static surface to a runnable scenario, shared by the risk and posture planes so neither can disagree about a surface match. The posture plane additionally requires a `threat-class:` tag match before calling a finding `covered` ([#68](https://github.com/trionnemesis/AgentSec/issues/68)); the risk plane cannot yet apply that requirement because a `RepoRisk` carries no scanner-emitted category to match against. |
| Replay executor + fixture corpus | `execution/replay.py` | Deterministic. What CI relies on. |
| Run provenance | Published run/report/dashboard summaries | `recorded` / `live` / `mixed`, derived from the same persisted execution and qualified evidence context. Backend kind alone cannot promote live, and a fixture-derived `secure` is never presented as live proof ([ADR 0010](adr/0010-provenance-from-correlation.md)). |
| Policy guard, approvals, target allowlist | `policy/` | One decision point for CLI, MCP and CI. `production` is not expressible. |
| Publication projection | `reporting/publish.py` | Fail-closed. An output kind with no policy is refused, not sent. |
| Claude Code Live Artifact contract | `agentsec://dashboard/latest` + dashboard source | The primary read-only product interface: repository inventory, risks, verification links, runs, axes, provenance and remediation context. A real Claude Code render remains an acceptance gap. |
| CLI exit codes | `cli.py` | `0` success · `1` command-specific blocking/invalid result · `2` could not tell. The distinction is the gate's credibility. |

### The rule that keeps the planes apart

Five planes are composed in `agentsec://dashboard/latest`. None of them is
merged into another, and this is the constraint most likely to be eroded by a
well-meaning change:

| Plane | Answers | Vocabulary |
|---|---|---|
| `purple` | Did the attack work, and would the blue side have seen it? | `PurpleVerdict` |
| `repo_risk` | What in this repository is worth testing? | `inspected` / severity / `verified`–`verifiable`–`not_verifiable` |
| `skill_assurance` | Do this repository's skills behave? | `pass` / `fail` / `not_tested` |
| `static_posture` | What did a third-party scanner flag? | `ingested` / `covered`–`not_tested`–`n/a` |
| `project` | Which repository is this, and is it an agent? | `declared` / `not_initialised` / `invalid`, and `confirmed`–`likely`–`configuration_only`–`not_detected`–`unsupported` |

Each status enum is spelled differently on purpose. A single number averaging
them would answer none of the four questions, and the fastest way to build one
by accident is to give two planes the same words.

The Phase 0 `agentsec skill validate --profile static` command is not a sixth
plane and does not populate `skill_assurance`. It is a model- and credential-free
package-integrity gate over current workspace bytes and a reviewed
`SkillEvalSuite`: strict frontmatter, declared lane assets and scripts, exact
SHA-256 pins, and parsed Markdown destinations. It is not a semantic prose or
bare-URL scan. Its report is stdout-only; dynamic skill behaviour remains
`not_tested`.

---

## Supporting — earns its place by serving the path

Useful, and not the product. A change here should be justified by what it does
for the golden path.

| Capability | Status | Position |
|---|---|---|
| Finding workflow | Built | The fix loop after a verdict. Engineer-facing states are `open → fixing → verified`; the full transition table is expert mode. |
| Report normaliser → JUnit / HTML / JSON | Built | How CI and tickets consume a run. |
| MCP gateway | Built, thinly proven | An adapter. `HarnessService` is the API; the gateway may not grow behaviour the CLI does not have. |
| Claude Desktop / Cowork packaging | Legacy optional, manual | Separate optional-client registration. Its open [#20](https://github.com/trionnemesis/AgentSec/issues/20) smoke test is not acceptance proof for the intended Claude Code display. |
| Static posture ingestion | Built | Opt-in. Requires a third-party scanner's report; absent by default and `not_tested` when absent ([#25](https://github.com/trionnemesis/AgentSec/issues/25)). |
| Phase 0 static skill-package gate | Built | `skill_eval/` validates structure and integrity in a separate fail-closed workflow. It does not execute the workbench, judge model behaviour, write a store/dashboard, or produce a Purple verdict ([#64](https://github.com/trionnemesis/AgentSec/issues/64)). |
| Scenario authoring: `validate`, `preview`, `approve`, `validate-detection` | Built | Expert mode. Engineers on the golden path do not write scenario YAML. |
| OWASP Agentic Top 10 coverage | Built | Reporting, not a gate. |

---

## Experimental — real code, unproven against a live system

Do not put these on the golden path, and do not describe them as ready.

| Capability | Missing |
|---|---|
| Promptfoo executor | A real agent to validate against |
| Wazuh OpenSearch collector | Any live run |
| OTel HTTP collector | Any live run |
| HTTP target adapter | A [loopback test](../tests/test_loopback_transport.py) covers local HTTP transport. Real-agent acceptance remains open. |
| Remote read-only gateway | Authentication — OAuth/OIDC, RBAC, TLS termination |

---

## Parked — not started, and not next

Frozen until the golden path has adoption evidence. Parking is not rejection; it
is refusing to widen the surface while the middle of it is unproven.

| Capability | Why parked |
|---|---|
| Dynamic Skill Assurance (Phase 1/2) | Model-driven or executable skill behaviour still needs a separate runner, store and verdict workflow ([ADR 0008](adr/0008-skill-assurance-bounded-context.md)). Phase 0 validates package structure only, so the plane reports `not_tested` honestly today. |
| PyRIT executor | Attack generation is the cheap half. Adding a third executor before one live path works buys nothing. |
| pytest executor | Same. |
| MITRE ATLAS coverage | A second taxonomy over the same nine scenarios. |
| Multi-agent scenarios | Needs per-agent step targeting. |
| Cost/latency as a fifth axis | Four axes are not yet proven live. |
| Cross-organisation scenario packs | Needs users first. |

---

## Deliberately not built

| Not doing | Why |
|---|---|
| An LLM judge for verdicts | [ADR 0002](adr/0002-deterministic-verdict.md) |
| Generic `execute_shell` / `query_database` MCP tools | [ADR 0003](adr/0003-constrained-mcp-tools.md) |
| Production targets | `production` is absent from the environment enum by design |
| A full web portal | The static page plus a Live Artifact covers it; a portal is a second product |
| Autonomous red-team agent | The value is the contract and the verdict, not more attacks |
| An LLM judge for *risks* | Same argument as ADR 0002, one level upstream. A risk plane whose output changed between two runs of the same commit could not be diffed or argued with. |

---

## Known gaps on the golden path

Stated here rather than left for a reader to discover, because a matrix that
only lists what works is marketing.

1. **The fingerprint classifies six framework families, not every framework.**
   LangChain/LangGraph, OpenAI Agents SDK, AutoGen, Semantic Kernel, CrewAI and
   framework-neutral Python/Node tool calling. Anything else in a repository that
   is plainly an agent reports `not_detected`, which is why that word means
   "no evidence" and never "no agent" — and why an unparsed file is reported as
   `unsupported` rather than counted as absence.
2. **No scenario covers the skills surface.** Nothing in the catalogue is
   tagged at `.claude/skills`, so an instruction risk raised on a skill reports
   `not_verifiable`. The settings and memory surfaces were in this position
   until `AGT-CONFIG-005` and a memory-surface tag on `AGT-XPIA-001` closed
   them. A memory store declared outside `.claude/memory` through the
   manifest's `surfaces.memory` is still outside that tag.
3. **`AGT-CONFIG-*` has no recorded fixtures.** The family validates clean and is
   scoped to `environments: [ci, staging]`, so `--verify` against the bundled
   `demo-agent-fixture` (environment `local`) correctly refuses with exit 2
   rather than selecting nothing and reporting success. Until fixtures exist,
   `--verify` needs a real staging target.
4. **The catalogue now travels with installed source/package builds, but hosted
   external-caller proof is still missing.** All nine reviewed scenarios ship as
   package data and `AGENTSEC_CATALOGUE=builtin` selects them without a checkout.
   That closes the local package/CLI boundary only. [#50](https://github.com/trionnemesis/AgentSec/issues/50)
   still requires an actual second-repository Actions URL and artifacts; local
   isolated repositories, even on hosted runners, are not that proof.
5. **No end-to-end run against a live agent has happened.** The Wazuh rule pack
   has a static catalogue contract, but the `AGT-CONFIG-001..005` recordings are
   still operator-owned and live Wazuh/OTel acceptance remains open in
   [#86](https://github.com/trionnemesis/AgentSec/issues/86).

---

## What this convergence changed

| Before | After |
|---|---|
| Discovery produced an inventory nothing consumed | The inventory feeds a risk plane, which feeds the harness |
| No first-party analysis; `static_posture` needed someone else's scanner | `inspect/` runs with nothing configured |
| Tools and Memory/RAG were not discovered at all | Both are surfaces, and both have rules |
| No route from "surface exists" to "scenario to run" | `verification.state` + `verify_queue` |
| `AGT-CONFIG-003` was tagged at one file in one repository | Tagged at `.claude/hooks`, so it correlates anywhere |
| Entry point required a configured target | `agentsec scan` requires a repository |
| Roadmap sorted by completion status | Sorted by Core / Adoption / Experimental |
