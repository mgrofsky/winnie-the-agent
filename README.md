# Winnie the Agent

**Adaptive honeypot and security automation**

<p align="center"><img src="docs/honeypot.svg" width="480" alt="Line drawing of a honey pot with a terminal prompt, with data lines running in and out"></p>

This project is a honeypot sensor built on [DECEIVE](https://github.com/Cisco-Talos/DECEIVE)
by Cisco Talos / Splunk (MIT license). DECEIVE is a high-interaction SSH honeypot in which a
large language model plays the part of a Linux server: there is no real system behind the
shell, only a model answering each command from a system prompt that describes the machine
it should pretend to be.

Winnie adds login traps for 11 other protocols, a model server trap, and an MCP server trap.
A scenario file gives every trap on a sensor the same fake organization. Agents triage each
session and campaign, run response playbooks, write a daily digest, and draft detections.
Enforcement waits for a person's approval.

> Winnie is used in a live production environment. Review the [deployment guidance](#deployment)
> before setting up your own instance.

<!-- field-stats:start -->
## Field statistics

One sensor on the public internet logged this over 19 days. The operator's own test traffic and
duplicate export lines are left out.

| | |
|---|---|
| Events | 760,710 |
| Connections | 259,106 |
| Source addresses | 4,255, from 950 networks in 124 countries |
| First hostile action | 16 minutes after the first event |
| Login attempts | 60,355, with 6,263 distinct usernames and 19,197 distinct passwords |
| SSH and Telnet sessions that ran commands | 4,858; 668 of them tried to download a file |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/research/charts/events-per-day-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/research/charts/events-per-day-light.svg">
  <img alt="Events per full day over 19 full days ranged from 8,442 to 112,440. SIP made 70.1% of them." src="docs/research/charts/events-per-day-light.svg">
</picture>

- A few sources make most of the traffic: the busiest 1% of addresses (43) sent 87.7% of
  events, and 86.9% of addresses appeared on one day only.
- The largest single activity by volume is toll fraud: 306,064 events, 40.3% of visitor events,
  from 98 addresses.

Figures by protocol and activity, with more charts:
[docs/research/README.md](docs/research/README.md).
<!-- field-stats:end -->

## Contents

| Section | Page |
|---|---|
| [Field statistics](#field-statistics) | [docs/research/README.md](docs/research/README.md) |
| [Features](#features) | [docs/features.md](docs/features.md) |
| [Architecture](#architecture) | [docs/architecture.md](docs/architecture.md), [docs/diagrams/README.md](docs/diagrams/README.md) |
| [Quick start (local lab)](#quick-start-local-lab) | [docs/install.md](docs/install.md) |
| [Configuration](#configuration) | [docs/configuration.md](docs/configuration.md) |
| [Scenarios](#scenarios) | [docs/scenarios.md](docs/scenarios.md) |
| [Export formats and integrations](#export-formats-and-integrations) | [docs/integrations.md](docs/integrations.md) |
| [Logs](#logs) | [docs/logs.md](docs/logs.md) |
| [Operator console](#operator-console) | [docs/console.md](docs/console.md) |
| [Detection rules](#detection-rules) | [detections/README.md](detections/README.md) |
| [Safety design](#safety-design) | [docs/safety-design.md](docs/safety-design.md) |
| [Deployment](#deployment) | [docs/deployment.md](docs/deployment.md) |
| [Known issues](#known-issues) | [docs/known-issues.md](docs/known-issues.md) |
| [Tests](#tests) | [CONTRIBUTING.md](CONTRIBUTING.md) |
| [Security](#security) | [SECURITY.md](SECURITY.md) |
| [License](#license) | [LICENSE](LICENSE) |

Every page under `docs/` is listed in [docs/README.md](docs/README.md).

## Features

- Login traps for SIP, FTP, Telnet, PostgreSQL, MySQL, MSSQL, Redis, SMTP, HTTP, HL7 v2 over MLLP, and S3.
- Model server (Ollama, vLLM, LiteLLM) and MCP server traps that record what a client asks for.
- Scenarios: one TOML file describes the whole fake target, with eight shipped, on Linux or Windows Server OS profiles.
- Web deception with decoy JavaScript bundles, source maps, runtime config, and OpenAPI documents.
- Token budgets in code for every model call, and learned replies that answer repeats without one.
- One validated triage record per SSH session or trap campaign, and a daily digest.
- Tool and behavior rules in editable data files, shown beside the judgement.
- MITRE Engage labels: the Engage activities the sensor carried out for each record, paired with its ATT&CK techniques.
- Optional source intelligence: location, network class, reverse DNS, Shodan, and threat feeds.
- Response playbooks for tarpits, per-source honeytokens, notifications, and approved blocks.
- A tuner that adds the accounts and lure files attackers go for, in a versioned overlay.
- Sigma rule drafts, STIX 2.1 bundles, blocklist files, and optional indicators to OTX.
- Optional rule matching (Sigma, YARA, STIX 2.1 and TAXII 2.1, Suricata alerts) that can trigger playbooks.
- A local operator console with a live attack map, the approval queue, and a switch for each shipped rule.

Each feature in full, with its options: [docs/features.md](docs/features.md).

## Architecture

![Data flow and trust boundaries: attackers, front-ends, captured data, agents pipeline, agent outputs, operator approval, model providers and third-party services](docs/diagrams/winnie-dataflow.png)

The front-ends write events; the agents read them. Each agents run triages new sessions and
campaigns, runs the response playbooks, writes the digest, tunes the overlay, drafts
detections and, when `[connector.s3_events]` is enabled, finally exports new log lines to
S3 for a SIEM (`python -m agents ship`). Agents never talk
to attackers, and front-ends never write anything the agents produce. Details are in
[docs/architecture.md](docs/architecture.md).

The diagram's colors, trust boundaries, and numbered flows are explained in
[docs/diagrams/README.md](docs/diagrams/README.md).

Where model input comes from and where model output ends up: [docs/diagrams/ai-lineage.md](docs/diagrams/ai-lineage.md).

## Quick start (local lab)

The lab is a demo on your own machine. Every port is bound to 127.0.0.1, it needs no
provider keys or cloud accounts, and the walkthrough in [docs/install.md](docs/install.md)
takes you from a clone to one SSH session you can see in the operator console. It needs
Docker with Compose 2.24.4 or newer. It is not a
deployment: for a sensor on the internet, read the
[isolated-host guidance](docs/operations.md#before-you-deploy) and the
[AWS deployment guide](deploy/aws/README.md).

```bash
git clone https://github.com/mgrofsky/winnie-the-agent.git
cd winnie-the-agent
cp SSH/config.ini.TEMPLATE SSH/config.ini
ssh-keygen -t rsa -b 4096 -N "" -f SSH/ssh_host_key
docker compose -p winnie-lab -f docker-compose.yml -f docker-compose.lab.yml --profile ui up -d --build
```

On Linux, give uid 10001 ownership of `SSH/config.ini` and `SSH/ssh_host_key` before the last
command. Unset any provider API key in the shell to keep the lab at zero model calls. The
walkthrough has both steps, the config edits, the lab ports, the console sign-in, and
teardown. Running without Docker is in [docs/install.md](docs/install.md#without-docker).

## Configuration

All settings live in one INI file, `SSH/config.ini`, created from
[`SSH/config.ini.TEMPLATE`](SSH/config.ini.TEMPLATE), which documents every key. Every
section after `[user_accounts]` is optional and has safe defaults.

The section table, how secrets are passed, and the SSH persona prompt are in
[docs/configuration.md](docs/configuration.md).

## Scenarios

Eight scenarios ship with the project: `sip_provider` (hosted PBX), `contact_center`,
`bank`, `healthcare`, `saas`, `api_platform`, `dev_portal` (project-workspace web app), and
`iis_intranet` (Windows Server 2022 with IIS). A scenario can name an OS profile in
`[identity] os` (`windows-server-2022`, `ubuntu-24.04`, `debian-12`), and every trap then
presents that system.
Every organisation, person, phone number, card number and domain in them is invented, and a
checker enforces that (`uv run python -m scenarios.check`). The SSH honeypot is available
in every scenario. The fake targets, the schema, per-sensor bait, and how to add a scenario
are in [docs/scenarios.md](docs/scenarios.md).

## Export formats and integrations

Everything Winnie produces for other systems is a file in a common format. Winnie writes
the files and your systems pull them. The formats are Sigma rules, a STIX 2.1 bundle,
`tracked.json`, and a blocklist file in plain, CSV, or nftables form. Outbound connectors
and feeds are all off by default.

Formats, connectors, and feeds: [docs/integrations.md](docs/integrations.md). Details of
each format: [docs/portable-formats.md](docs/portable-formats.md) and
[docs/blocking.md](docs/blocking.md).

## Logs

Every component writes one JSON object per line to the same log (`[honeypot] log_file`,
`/data/ssh_log.log` in Docker). **The log contains every username and password attackers
submit, in plain text.** Fields and message types: [docs/logs.md](docs/logs.md).

## Operator console

A local web console for the operator: pipeline health, the approval queue, triage records
with SSH transcript replay, raw activity, a live map of where attacks come from and which
service each one reached, digests, tuner state, playbooks and detections, threat feeds, and
the shipped rules. It is read-only by default, listens on 127.0.0.1:8480 only, and never
calls a model.

![The console's overview screen, shown with test data](docs/console.png)

Starting it, signing in, and reaching it on a remote host: [docs/console.md](docs/console.md).

## Detection rules

The [indicator lists](detections/indicators/) and [behavior rules](detections/behaviours/)
keep source references, matching conditions and confidence labels alongside the rules.
The [rule guide](detections/README.md) explains how to read and change them.
The published reports and source files behind the shipped rules are listed in
[Published sources](detections/README.md#published-sources). A match does not confirm a
tool, an AI agent, or the identity of the operator.

## Safety design

The traps run nothing they receive, and the front-ends do not connect out. Uploads are
quarantined and never executed. Model budgets are enforced in code, and models get no
tools, files, or network. Actions outside the honeypot wait for a person's approval, and
containers run hardened. Each fence in detail: [docs/safety-design.md](docs/safety-design.md).
The threat model is in [docs/security-model.md](docs/security-model.md).

## Deployment

Read [docs/operations.md](docs/operations.md) before deploying. For AWS,
[deploy/aws/README.md](deploy/aws/README.md) is a worked example. Run the sensor isolated,
make sure it sees real client addresses, check the legal position where you operate, and
treat captured credentials as sensitive data: [docs/deployment.md](docs/deployment.md).

## Known issues

MSSQL without TLS, the per-session fake file system, approximate token counts, image size,
invented commands, the per-host daily budget, and restarts for banner or scenario changes:
[docs/known-issues.md](docs/known-issues.md).

## Tests

```bash
uv sync
uv run pytest                        # skips the slow timing and scale tests
uv run pytest -m "(slow or not slow) and not browser"  # everything but the browser tests, as CI runs it
```

No test touches the network beyond loopback, and none calls a real model. The SSH
integration tests start the real server on a random local port and use a deterministic fake
model. See [CONTRIBUTING.md](CONTRIBUTING.md).

The security workflow adds Playwright tests of the operator console in Chromium, an OWASP
ZAP baseline and active scan of the console on loopback, Ruff's security rules and a
pip-audit of `uv.lock`; [CONTRIBUTING.md](CONTRIBUTING.md#security-checks) shows how to run
each locally.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE). This project is based on
[DECEIVE](https://github.com/Cisco-Talos/DECEIVE) by Cisco Talos / Splunk, released under the
MIT License; the original copyright notice is kept in `LICENSE`. The MITRE Engage data in
`detections/engage/matrix.json` comes from [mitre/engage](https://github.com/mitre/engage)
under the Apache License 2.0, with its license text in `detections/engage/LICENSE`.
