# AgentSec Sigma rules

Each experimental rule is named after one bundled scenario. Its UUID identifies
the detection across edits. The description links it to the Wazuh rule ID.
These are alternative queries over the same input events. Installing them does
not add a collector or satisfy a scenario's Wazuh alert assertion.

## Event mapping

Route only AgentSec security events to product `agentsec`, service `security`.
Use the [Wazuh input contract](../wazuh/README.md) before alert enrichment.
Expose nested `agentsec.run_id` as a nonempty string and the other signals as
top-level fields. Normalize boolean signals to lowercase string values such as
`true`. If your index stores decoded alerts, map the corresponding `data.*`
paths explicitly. All fields in a selection are required. Anchored `|re`
expressions preserve the current case-sensitive Wazuh patterns. A nonempty
identifier alone cannot correlate an alert to a particular run.

The local severity mapping uses the deployed rule level, after checking the
scenario minimum. Wazuh 8 maps to medium, 10 and 12 to high, and 13 to
critical. Review any new level before extending the mapping.

## Validate and convert

Run from the repository root. Use a separate environment for
[sigma-cli](https://sigmahq.io/docs/guide/getting-started.html).

```sh
pytest -q tests/test_wazuh_rule_pack.py
pipx install sigma-cli
sigma plugin list
sigma plugin install splunk
sigma convert -t splunk --without-pipeline packaging/sigma
```

For other SIEMs, install the appropriate backend and check its target and
pipeline identifiers with `sigma list targets` and `sigma list pipelines`.
Use `sigma convert -t TARGET -p PIPELINE packaging/sigma` with site mappings.
Confirm support for regex and dotted fields. The unmapped Splunk example
starts with a wildcard search. Restrict the index and source before use.

The repository tests check the bundled YAML structure, identifiers, scenario
coverage, severity and field expressions. Conversion checks backend syntax
generation only. Neither establishes live ingestion, alert delivery, timing
or a verdict. Verify a matching event, a missing signal and an unrelated run
in the destination system before relying on a correlation result.
