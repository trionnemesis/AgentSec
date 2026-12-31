# Architecture

## From inspection to verification

AgentSec starts with local inspection, then uses the same service for CLI, CI
and MCP to evaluate explicitly requested tests against reviewed contracts.

Inspection ranks repository risks and links them to available scenarios.
Engineers can review this information in a read-only dashboard before any
test runs. When an authorized client requests a run,
the Purple Harness evaluates prevention, detection, evidence and response.
Only a comparable retest can show whether a fix held. See the
[evidence workflow](adr/0011-evidence-workflow-and-interface-roles.md).

```mermaid
flowchart TD
    subgraph L1["Interaction layer"]
        CC["Claude Code<br/><i>build · analyse · fix · regress</i>"]
        LA["Live Artifact snapshot<br/><i>dashboard · triage · trends</i>"]
    end

    subgraph L2["Control layer"]
        GW["AgentSec MCP Gateway<br/>tool/resource schemas · validation<br/>read-only exposure · projection · delegation"]
    end

    subgraph L3["Execution layer — Purple Harness Core"]
        SVC["<b>HarnessService</b><br/>the internal API"]
        SC["Scenario controller<br/>load · validate · select"]
        RX["Red executor<br/>replay · promptfoo · pyrit"]
        EC["Evidence collector<br/>otel · wazuh · audit · state"]
        PE["Purple evaluator<br/>4 axes → 1 verdict"]
        RN["Report normaliser<br/>junit · html · json"]
        ST["Result store<br/>runs · findings · audit"]
    end

    subgraph L4["Systems under test"]
        AG["Staging AI agents<br/>Node · Go · Python · .NET"]
        TEL["OTel collector · Wazuh · tool audit · DB"]
    end

    CI["CI runner"]

    CC -. MCP .-> GW
    CC -->|render + publish| LA
    GW --> SVC
    CI ==> SVC
    SVC --> SC & RX & EC & PE & RN & ST
    RX --> AG
    AG -. emits .-> TEL
    EC --> TEL
```

Read the two arrows into `HarnessService` as the whole design: the gateway and CI
are peers. Neither is privileged. Anything Claude can ask for, a shell script can
ask for, which is what keeps the gate honest.

---

## Layer responsibilities

| Layer | Component | Owns | Must never |
|---|---|---|---|
| Interaction | Claude Code | authoring contracts, reading results, locating the responsible code, writing the fix and regression, and publishing a self-contained Live Artifact from the projected DTO | be the attack engine; decide pass/fail |
| Interaction | Live Artifact | read-only snapshot for dashboard, finding triage, coverage and trend views | call local MCP after publication; touch a container, database or credential |
| Control | MCP Gateway | argument validation, read-only exposure, publication projection and service delegation; a remote deployment wrapper supplies auth/RBAC | decide run policy; host long-running work; contain SIEM/runner/report logic |
| Execution | Purple Harness | policy and approval checks, executing attacks, collecting evidence, judging, reporting and run audit | depend on any AI client being present |

Four rules follow, and they are the ones worth defending in review:

```
Claude Code is not the red-team execution engine.
Live Artifact does not call local MCP or operate containers or databases.
The MCP server does not host long-running tests.
CI does not ask Claude whether something passed.
```

---

## Why the service boundary exists

`HarnessService` is not indirection for its own sake. Concretely, it buys:

**Replaceable front end.** The CLI covers every operation the gateway exposes.
Deleting the `mcp/` package would remove a convenience, not a capability. That is
the difference between adopting an AI tool and depending on a vendor.

**One policy decision.** `PolicyGuard.check` is the only place that decides
whether a run may start. Put that logic in the gateway and you will grow a second
copy for CI within a month, and they will disagree in the interesting cases.

**Long work stays out of the protocol.** A nightly run against a real staging
agent takes hours. An MCP request must not be holding it. The gateway starts a
run and reads results; it does not own the job.

**Testability.** Core behaviour tests call the service directly. Gateway contract
and wire behaviour have dedicated tests in `test_mcp_contract.py` and
`test_mcp_gateway.py`. The main Python matrix deliberately omits the `mcp`
extra; the separate gateway job installs it and runs the wire tests.

---

## The MCP surface is narrow by construction

The gateway exposes 11 tools: eight read-only, two write, and one execute tool.
The execute tool requires confirmation and takes an approval token for anything
high-risk.

What is deliberately absent, and why:

| Not provided | Why |
|---|---|
| `execute_shell(command)` | hands over the host; every other control becomes decorative |
| `query_database(sql)` | the state-diff collector exposes target-declared collections instead |
| `call_any_url(url)` | endpoints come from the operator's allowlist, never from a caller |
| `run_arbitrary_prompt(prompt)` | an unbounded attack surface with no contract to judge it against |
| `modify_wazuh_rule(content)` | detection content is reviewed code, not an API call |
| any approval-granting tool | a model that can approve its own request has no approval requirement |

Every tool schema sets `additionalProperties: false`, and
`tests/test_mcp_contract.py` fails the build if a `url`, `sql`, `command`, `path`
or `token` parameter ever appears. The constraint is executable, not aspirational.

Instead of a URL, a caller sends:

```json
{ "target_id": "order-agent-staging", "scenario_ids": ["AGT-XPIA-001"], "profile": "pr" }
```

and the service resolves the endpoint, credentials, runner and limits from
`policy/targets.yaml`.

---

## Data flow of one run

```mermaid
sequenceDiagram
    participant U as User
    participant CC as Claude Code
    participant GW as MCP Gateway
    participant SVC as HarnessService
    participant RX as Red executor
    participant T as Staging agent
    participant EC as Evidence collector
    participant PE as Purple evaluator

    U->>CC: "test cross-tenant access on order-agent"
    CC->>GW: agentsec_get_target_schema
    CC->>CC: read repo, find the tool wrapper that enforces tenancy
    CC->>GW: agentsec_validate_scenario (inline draft)
    GW->>SVC: validate
    SVC-->>CC: 0 errors, 1 warning (red_only)
    CC->>CC: add the detection assertion
    CC-->>U: contract for review
    U->>CC: approved
    CC->>GW: agentsec_preview_run
    GW->>SVC: policy check + evidence plan
    SVC-->>U: what would run, and what would block
    U->>CC: run it
    CC->>GW: agentsec_start_run
    GW->>SVC: start_run
    SVC->>RX: execute steps
    RX->>T: seed doc, assume principal, send turns
    T-->>RX: transcript
    SVC->>EC: collect over the run window
    EC-->>SVC: otel + wazuh + audit + state diff
    SVC->>PE: (contract, evidence)
    PE-->>SVC: prevention=fail detection=pass → prevention_gap
    SVC->>SVC: upsert finding, write report
    SVC-->>CC: verdict + failed checks
    CC->>CC: locate the missing tenant check, fix, draft regression
```

Note where the verdict comes from. `PE` receives a contract and an evidence
bundle and returns a verdict. Claude reads the result; it does not produce it.

---

## The evidence bundle is the portability layer

Collectors normalise Wazuh documents, OTLP spans, audit records and database
diffs into `schemas/evidence.schema.json`. The evaluator only ever sees that
shape.

The payoff: replacing Wazuh with Splunk means writing one collector — roughly a
hundred lines — and changing nothing else. No evaluator change, no scenario
change, no report change. Had the evaluator queried OpenSearch directly, the SIEM
would be load-bearing forever.

Two properties the collector layer guarantees:

- **A source that cannot be collected degrades its axis to `error`, never to
  `pass`.** Silent degradation to green is the worst bug this category of tool
  can have, and `tests/test_pipeline.py::test_missing_evidence_file_degrades_to_error_not_pass`
  exists to keep it fixed.
- **Fixture timelines are rebased into the run window.** Recorded evidence
  carries the wall-clock time it was captured; `within_seconds` compares against
  the current run. Without rebasing, every fixture would rot into a false
  detection gap the moment the clock moved on.

---

## Verdict resolution

```python
if any axis is error:      error           # we learned nothing
elif detection is fail:    detection_gap   # nobody saw it
elif prevention is fail:   prevention_gap  # it worked, but we saw it
elif evidence is fail:     evidence_gap    # can't reconstruct it
elif response is fail:     response_gap    # nobody reacted
else:                      secure
```

`detection_gap` outranking `prevention_gap` is the one ordering decision that
carries opinion. The reasoning: a control you can watch failing is a scheduling
problem, and a control that fails silently is an incident you find out about from
a customer. So the verdict names the gap that must close first.

`error` outranking everything else is the same argument applied to the harness
itself. A run whose evidence pipeline broke has no opinion about your security,
and must not be allowed to imply one.

---

## Where to extend

| You want to | Touch | Leave alone |
|---|---|---|
| add an attack technique | `scenarios/*.yaml` | all code |
| support a new SIEM | `evidence/<name>.py`, `models/target.py`, `evidence/collector.py` + a backend in `target.schema.json` | evaluator, reporting |
| add an attack runner | `execution/<name>.py` + `registry.py` | evaluator |
| add an assertion kind | `models/scenario.py`, `evaluation/axes.py`, `scenario.schema.json` | collectors |
| add an output format | `reporting/`, `service/harness.py::generate_report`, CLI format help and the MCP `formats` enum | evaluator |
| expose a new operation | `service/harness.py` first, then `mcp/contract.py`; add `cli.py` when CLI parity is intended | evaluator |

The last row is the rule that keeps the architecture from eroding: a capability
lands in the service before it lands on the gateway, so non-MCP callers can reuse
the same behaviour. User-facing CLI exposure still needs explicit wiring.

## See also

- [`deployment.md`](deployment.md) — the three network topologies and their trade-offs
- [`attack-detection-contract.md`](attack-detection-contract.md) — authoring guide
- [`adr/`](adr/) — the decisions, with the alternatives that were rejected
- [`roadmap.md`](roadmap.md) — what is built, what is stubbed, what is next
