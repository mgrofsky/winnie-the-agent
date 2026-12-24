# MITRE Engage labels

Back to the [documentation index](README.md).

A triage record's `techniques` say what a visitor did, in MITRE ATT&CK terms. The Engage
labels say what the sensor did to the visitor, in [MITRE Engage](https://engage.mitre.org/)
terms: the engagement **goals** (Expose, Affect, Elicit, and the strategic Prepare and
Understand), the **approaches** under them (Collect, Detect, Prevent, Direct, Disrupt,
Reassure, Motivate, Plan, Analyze) and the **activities** that carry them out (Lures,
Network Monitoring, Information Manipulation, ...).

Labels are worked out when a record is read (`agents/engage.py`), from fields the record
already has, so every record has them, old or new, and nothing is added to the stored
record. They show on the record page and in the Records filter of the
[console](console.md), in one line of the daily digest, and in the `engage` report.
`[engage] enabled` turns them on or off (on by default; see
[configuration.md](configuration.md#feature-switches)). They are built from local data
files and send nothing anywhere.

## How a record gets its activities

Each sensor feature carries out one or more Engage activities
(`detections/engage/features.toml`). Code decides which features apply to a record:

| Feature | Applies to a record when |
|---|---|
| Event log | always |
| Login and command log | the record has login attempts or commands |
| SSH shell, Telnet trap, FTP trap, ... (one per trap) | the record's protocol is that trap's |
| Persona shell replies | an SSH or Telnet record with an accepted login and commands after it |
| Lure files | the HTTP trap served a planted `.env`, `/.git/config`, `/.git/HEAD` or AWS credentials file (status 200) |
| Scenario lures | a request in the record's sequence reached a scenario lure |
| Honeytokens | the record names a used honeytoken, a planted S3 key or a planted MCP secret |
| Scenario sites | the record names scenario sites |
| Acknowledge probe | replies to the source carried the acknowledge probe's note |
| Captured uploads | the source wrote a file or object |
| Rule matching | the record has Sigma, YARA, STIX or Suricata rule matches |
| Behaviour and indicator rules | the record has behaviour or indicator matches |
| Threat feeds | a feed held the source address or an upload's hash |
| MalwareBazaar lookup | MalwareBazaar knew an upload's hash |
| InternetDB lookup | the record carries Shodan InternetDB's answer |

Six features act on every visitor or on a source after triage, so they count for the
sensor's coverage and are never claimed for one record: Scenario identity, OS profile,
Response playbooks, OTX exchange, Actor assessment and STIX export.

A record's activity list holds each activity its features carry out, with the activity's
approaches and goals from the matrix and the features that carried it out.

## Pairing with ATT&CK

MITRE maps each Engage activity to the ATT&CK techniques it works against
(`attack_mapping.json` in the Engage data, kept as `activity_techniques` in
`matrix.json`). Each activity on a record lists the record's own `techniques` that MITRE
maps to it. A sub-technique pairs through its parent: a record with `T1110.001` pairs with
an activity mapped to `T1110`.

For example, a synthetic SSH campaign from `203.0.113.7` that guessed passwords
(`T1110`) and then ran `uname -a` (`T1082`) gets:

| Activity | Approach | Goal | ATT&CK techniques |
|---|---|---|---|
| `EAC0002` Network Monitoring | Collect | Expose | |
| `EAC0003` System Activity Monitoring | Collect | Expose | `T1110` |
| `EAC0005` Lures | Detect, Direct, Disrupt | Expose, Affect | `T1110` |
| `EAC0014` Software Manipulation | Collect, Direct, Disrupt | Expose, Affect | `T1110`, `T1082` |
| `EAC0015` Information Manipulation | Reassure, Motivate | Elicit | `T1082` |

The record's features are the event log, the login and command log, the SSH shell and the
persona shell replies.

## Coverage

| Goal | Approach | Activity | Per record | Sensor-wide |
|---|---|---|---|---|
| Expose | Collect | `EAC0002` Network Monitoring | Event log | |
| Expose | Collect | `EAC0003` System Activity Monitoring | Login and command log, Captured uploads | |
| Expose | Detect | `EAC0004` Network Analysis | Rule matching, Behaviour and indicator rules | |
| Expose, Affect | Detect, Direct, Disrupt | `EAC0005` Lures | SSH shell and every trap, Lure files, Scenario lures, Honeytokens, Acknowledge probe | Response playbooks (per-source tokens) |
| Elicit | Reassure, Motivate | `EAC0006` Application Diversity | Scenario sites | |
| Elicit | Reassure | `EAC0011` Pocket Litter | | Scenario identity |
| Expose, Affect | Collect, Direct, Disrupt | `EAC0014` Software Manipulation | Persona shell replies | |
| Elicit | Reassure, Motivate | `EAC0015` Information Manipulation | Persona shell replies | Scenario identity, OS profile |
| Affect | Prevent, Direct, Disrupt | `EAC0016` Network Manipulation | | Response playbooks (tarpit, blocking) |
| Expose, Affect, Elicit | Detect, Direct, Motivate | `EAC0023` Introduced Vulnerabilities | Model server trap, MCP server trap | |
| Prepare, Understand | Plan, Analyze | `SAC0004` Cyber Threat Intelligence | Threat feeds, MalwareBazaar lookup, InternetDB lookup | OTX exchange, Actor assessment, STIX export |

The one-line reason for each mapping is the feature's `why` in
`detections/engage/features.toml`.

### Activities the sensor does not carry out

API Monitoring (`EAC0001`), Network Diversity (`EAC0007`), Burn-In (`EAC0008`), Email
Manipulation (`EAC0009`), Peripheral Management (`EAC0010`), Personas (`EAC0012`),
Malware Detonation (`EAC0013`: uploads are kept, never run), Hardware Manipulation
(`EAC0017`), Security Controls (`EAC0018`), Baseline (`EAC0019`), Isolation (`EAC0020`),
Attack Vector Migration (`EAC0021`), Artifact Diversity (`EAC0022`), and the planning and
review activities Operational Objective (`SAC0001`), Persona Creation (`SAC0002`),
Storyboarding (`SAC0003`), Gating Criteria (`SAC0005`), After-Action Review (`SAC0006`),
Engagement Environment (`SAC0012`) and Threat Model (`SAC0009`). The `engage` report lists
them under "Not carried out by any feature".

## The report

```sh
uv run python -m agents engage                    # every record in the reports folder
uv run python -m agents engage --day 2026-11-30   # one day's records
uv run python -m agents engage --json             # the same as JSON
```

It reads the triage records (records of [known sources](configuration.md#known-sources)
are left out) and prints the records per activity with the features that carried it out
and the ATT&CK techniques it paired, the records per approach and per goal, the activities
carried out sensor-wide, the mapped activities no record showed, and the activities no
feature carries out. It reads only and runs whatever `[engage] enabled` says (the JSON
carries `"enabled"`).

The digest adds one line under "MITRE Engage": each activity carried out that day with its
record count.

## Data

`detections/engage/matrix.json` is the MITRE Engage v1.0 matrix from the
[mitre/engage](https://github.com/mitre/engage) repository at commit
`5ae09f6f7511ebb6d35d70a9107490900380d3d8` (2024-04-01), reduced to the goals,
approaches and activities (id, name, short description, type), the goal-to-approach and
approach-to-activity mappings, and the ATT&CK technique ids per activity. It is used under
the Apache License 2.0; the license text is in `detections/engage/LICENSE`, and
[detections/README.md](../detections/README.md#mitre-engage) describes the files.
MITRE Engage is a trademark of The MITRE Corporation.

Both files are bounded in size and validated whole when first read: every id in
`features.toml` must be an activity in the matrix, a feature name must be one the code
knows, and an unknown key is refused. A file that does not load leaves the labels out of
the console and the digest (logged), and the `engage` report stops with the error.
