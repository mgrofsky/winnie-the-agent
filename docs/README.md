# Documentation

Back to the [README](../README.md).

- [Features](features.md): everything the project adds to the DECEIVE SSH honeypot.
- [Install](install.md): the local lab walkthrough, and running without Docker.
- [Configuration](configuration.md): the sections of `SSH/config.ini`, secrets, and the SSH persona.
- [Scenarios](scenarios.md): the scenario schema, per-sensor bait, honeytokens, and adding a scenario.
- [Web deception](web-deception.md): decoy web assets, lures, and account flows, and the rules that read them.
- [Architecture](architecture.md): components, data flow, the logging contract, and budgets.
- [Data-flow diagram](diagrams/README.md): colors, trust boundaries, and numbered flows of the diagram.
- [AI lineage diagram](diagrams/ai-lineage.md): every model call, its input, checks, and where the output ends up.
- [Logs](logs.md): the event log format.
- [Operator console](console.md): the local web console, its screens and keys.
- [Actor assessment](actor-assessment.md): one assessment per source, its format, labels, confidence and evidence.
- [MITRE Engage labels](engage.md): the Engage activities the sensor carries out per record, their ATT&CK pairing, coverage, and the report.
- [Export formats and integrations](integrations.md): output files, outbound connectors, feeds, and rule sources.
- [Portable formats](portable-formats.md): Sigma rule drafts and the STIX 2.1 bundle.
- [Blocking](blocking.md): Approve and Enforce, the blocklist files, and how to pull them.
- [Response playbooks](playbooks.md): playbook format, conditions, actions, and approvals.
- [Safety design](safety-design.md): the fences that keep the sensor and the model contained.
- [Security model](security-model.md): the threat model.
- [Deployment](deployment.md): what to settle before a sensor goes on the internet.
- [Operations](operations.md): running, configuring, and maintaining a sensor.
- [Known issues](known-issues.md): current limits of the sensor.
- [Field statistics](research/README.md): what one sensor on the public internet logged.
