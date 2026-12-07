# Data-flow diagram

![Winnie the Agent: data flow and trust boundaries](winnie-dataflow.png)

A light version ([winnie-dataflow-light.png](winnie-dataflow-light.png)) and SVG versions of both
([winnie-dataflow.svg](winnie-dataflow.svg), [winnie-dataflow-light.svg](winnie-dataflow-light.svg))
are in this folder.

Every place the product sends data to a language model is drawn in the
[AI lineage diagram](ai-lineage.md).

## How to read it

Data moves left to right. The numbered tabs mark the flows listed in the image's own panel and
below.

- **Attackers** reach the SSH honeypot and the protocol traps. Everything they send is untrusted.
- **Front-ends** capture events and uploads. They never call the agents.
- **Agents** run in a separate container on a timer: match, triage, actors, respond, digest,
  tune, detect and ship. They read the captured data as untrusted input and never talk to attackers.
- **Agent outputs** are local files. The front-ends read some of them back, read-only.
- **Operator approval** gates enforce actions: the blocklist, publishing a detection, the ticket
  system and the block webhook.
- **Models** get no tools, and the analyst model's answers must pass a schema check.
- **Outbound connectors** are optional and disabled by default. Whatever comes back is untrusted.
- **Reverse DNS** (flow 22, `[rdns]`, off by default): triage asks the agents container's DNS
  resolver for the PTR name of a record's source address and keeps the name only when it
  resolves back to the same address.
- **Threat feeds** (flows 23 to 26): ship, the process with egress, downloads each enabled feed
  over HTTPS and writes the parsed entries to `feeds.sqlite` in the state directory. Triage
  looks up each record's source address and each captured upload's SHA-256 there and records
  `feed_matches` on the record. The matches are shown only; nothing in respond or the exports
  acts on them. The operator console switches feeds on or off, adds custom feeds and can test a
  feed; the test of a keyed feed reads the feed's key and sends it in a header.
- **Rule sources** (flow 28): a feed can be a rule source: Sigma, YARA or STIX rule files, as
  one file, an archive or a local folder. Ship fetches it with the feed fetcher, with the
  feed's key where it has one, and keeps the files under `rules/<source id>/` in the state
  directory. A STIX rule source can also be a TAXII 2.1 collection.
- **Rule matching** (flow 29): the first step of run-all. Match reads new log lines, captured
  uploads (as bytes) and the rule files of the rule sources that are on (Sigma, YARA and STIX),
  with no network and no model, and writes `rulematches.sqlite`; triage reads it and puts
  `rule_matches` on the record. No rule text or matched value is kept. With `[suricata]` on,
  match also reads the alerts an optional Suricata sidecar writes to `eve.json` from the
  host's traffic.
- **The match loop** (flow 30): an optional second container (`match --follow`) that runs the
  same match stage every few seconds and applies a rule-triggered playbook's local steps
  (tarpit, depth, token, tag) to per-source state. Notify and enforce steps wait for the
  hourly run and the approval queue.
- **MalwareBazaar** (flow 27, optional): ship posts a captured upload's SHA-256 to
  `mb-api.abuse.ch` with its Auth-Key and caches the answer in `bazaar.json`, which triage reads.
- **OTX pulse lookup** (flow 18, `[connector.otx] lookup`, off by default): ship asks OTX
  which pulses name each candidate address and upload hash, with its key, and keeps the
  checked answers in `otx_lookup.json`. The actors step reads them; nothing else does.
- **Known sources** (flow 31): with actions on, the console's Settings screen adds, edits and
  removes entries in `known_sources.toml` in the state directory. Each pipeline run reads them
  together with `[known_sources]` and publishes the console entries as `known_sources.json`
  beside the overlay; the SSH honeypot and the protocol traps re-read that file. A process
  with `WINNIE_KNOWN_PUBLISHED` set, such as the exporter on AWS that runs ship with its own
  state folder, reads the published file at each pass and never writes it; a withdrawn list
  (`"withdrawn": true`) stops that pass. The match loop reads `known_sources.toml` itself. When the two cannot be read together, a run
  publishes an empty list before it stops.
- **Rule choices and operator rules** (flow 32): with actions on, the console's Rules screen
  turns single indicator and behaviour rules on or off in `rule_choices.toml`, and its Settings
  screen writes the operator's own indicators to `indicators.toml` and behaviour rules to
  `behaviours.toml` in the state directory, each save with an audit record under
  `reports/response/`. Triage reads all three each run, the operator's indicators and rules
  after the shipped ones.
- **Actor assessment** (flow 33): the actors step, after triage, builds one assessment per
  source from its triage records and the stored OTX answers and writes it to
  `reports/actors/`, which the console shows. Nothing acts on it. With `[actor] model` on, it
  may ask the analyst model (flow 5) for the sources that went furthest.
- **Feature switches** (flow 34): with actions on, the console's Settings screen turns a fixed
  list of features (local matching and labelling, the actor assessment, Suricata rule
  titles) on or off in `settings.toml` in the state
  directory, each save with an audit record under `reports/response/`. Every
  `python -m agents` command applies the file over `config.ini` at its start: each pipeline
  stage, the match loop and the console. The SSH honeypot and the protocol traps never read it.
- **Settings screen** (flow 14): the console shows `config.ini` there, read-only.

## Colors

| Role | Stroke | Fill | Used for |
| --- | --- | --- | --- |
| Application | `#1d4ed8` | `#dbeafe` | Honeypot, traps, agents |
| Safeguard | `#15803d` | `#dcfce7` | Approval queue, operator, enforce, console |
| Untrusted input or third party | `#b45309` | `#fef3c7` | Attackers, captured data, Suricata alerts, outside services |
| Model provider | `#6d28d9` | `#ede9fe` | Persona and analyst model APIs |
| Bundled or server-only data | `#4b5563` | `#f3f4f6` | Config, reports, state, feed files |
| Credential | `#dc2626` | `#fee2e2` | Feed keys and the MalwareBazaar Auth-Key, read by ship and the console |

A red arrow carries a credential; a double-headed red arrow is a request and its answer. A
dashed gray arrow is a read-only read. Gray `#475569` arrows carry data. Text is `#0f172a`.

## Trust boundaries

Each dashed rectangle is a trust zone:

- **Internet (untrusted)**: attackers.
- **Front-ends: write events only**: the SSH honeypot, the protocol traps and their config.
- **Captured, untrusted**: the event log, the upload quarantine and the Suricata alerts
  (`eve.json`).
- **Local files, no network**: the IP lookup databases.
- **Feed data and keys (local)**: `feeds.sqlite`, the bundled `detections/feeds/catalog.toml`,
  the feed keys (environment or file) and `bazaar.json`. The feed entries and MalwareBazaar
  answers come from third parties and are treated as untrusted data.
- **Agents container**: the agent steps, from match to ship.
- **Match loop container**: a separate, optional container with no network. It reads the
  event log, the quarantine, the rule files, Suricata's `eve.json`, `known_sources.toml` and `settings.toml`, and writes rule matches,
  per-source state and its own state files. It has no path to the approval queue, the connectors or a model.
- **Agent outputs (local)**: reports (actor assessments among them), state, overlay, detection
  drafts, tracked and sightings copies, InternetDB files, OTX candidates and pulse answers
  (`otx_lookup.json`), `feeds.toml`, `rule_choices.toml`, the operator's `indicators.toml` and
  `behaviours.toml`, `known_sources.toml` and the
  published `known_sources.json`, the feature switches in `settings.toml`, and
  `rulematches.sqlite`.
- **Operator approval**: the approval queue, the operator, the console and enforce.
- **Model providers (internet)**: the persona and analyst model APIs.
- **Third-party services (internet)**: Shodan InternetDB, notify connectors, the S3 bucket, the
  operator's cloud, the ticket system and block webhook, AlienVault OTX, the DNS resolver,
  MalwareBazaar and the threat feed providers (abuse.ch Feodo Tracker, Spamhaus DROP, Emerging
  Threats, blocklist.de and operator-added custom feeds).

## Numbered flows

1. Attackers reach the SSH honeypot and the protocol traps.
2. Persona prompts and replies, with the persona key.
3. Front-ends write events; FTP and S3 uploads go to quarantine.
4. Triage reads new log lines.
5. Analyst calls: triage, actors, tune and detect, with its key.
6. Agents write reports, state, overlay and detection drafts.
7. Respond notifies and files enforce requests.
8. The operator decides, one item or several at once; enforce runs approved actions only.
9. Front-ends read the overlay, per-source state and the published known sources, read-only.
10. Ship exports new lines to S3.
11. Track first: an approved block is only tracked; blocking is a second decision.
12. Ship sends tracked.json (tracked and enforced) to the operator's cloud; your systems pull it.
13. Ship fetches sightings.json; shown on the console, no action.
14. The operator reaches the console over a tunnel; with actions on it approves and enforces.
    The Settings screen shows config.ini, read-only.
15. Agents and the console read local IP lookup files, offline.
16. Ship asks Shodan InternetDB: addresses out, no key; checked answers to internetdb.json.
17. Or ship hands the wanted list and answers through the operator's object store.
18. Ship (the exporter on AWS) sends new indicators to the day's OTX pulse with its key; off and
    dry by default. With `lookup` on it also asks OTX which pulses name each candidate address
    or hash, with its key, and keeps the checked answers in otx_lookup.json, which the actors
    step reads; off by default.
19. Run-all (agents container) writes the candidates from records and upload hashes; ship only
    reads them.
20. Run-all writes the STIX 2.1 bundle when enabled, as a local file.
21. Traps ask a model when enabled: Telnet shell, SQL, HTTP, Redis; checked answers, own key.
    The model server and MCP traps answer through it and perform nothing a visitor asks.
22. Triage asks the DNS resolver for a source's PTR name, kept only if it resolves back to the
    address; off by default.
23. Ship fetches each enabled threat feed over HTTPS; a keyed feed sends its key in a header.
24. Ship writes parsed feeds to feeds.sqlite; it reads feeds.toml and the bundled catalog.toml.
25. Triage looks up source addresses and upload hashes in feeds.sqlite; feed_matches stay on
    the record.
26. The console lists feeds, writes feeds.toml and can test a feed; testing a keyed feed sends
    its key in a header, which the console reads from the feed keys.
27. Optional: ship posts an upload's SHA-256 to MalwareBazaar with its Auth-Key and caches the
    answer in bazaar.json, which triage reads.
28. Rule sources (Sigma, YARA, STIX, or a TAXII 2.1 collection of STIX) are fetched like feeds
    and kept as files under rules/; a refused or cut download keeps the last good copy.
29. Match runs the Sigma, YARA and STIX rules of the rule sources that are on against new log
    lines and captured uploads, and with [suricata] on reads the sidecar's alerts, and stores
    the matches; triage puts rule_matches on the record. No rule text or matched value is kept.
30. The optional match loop runs the match stage as lines arrive and applies a rule-triggered
    playbook's local steps (tarpit, depth, token, tag) to per-source state; notify and enforce
    steps wait for the hourly run and the approval queue.
31. With actions on, the console adds, edits and removes known sources in known_sources.toml.
    Each pipeline run reads them and publishes the console entries as known_sources.json,
    which the front-ends re-read and ship (the exporter on AWS) reads at each pass, read-only;
    the match loop reads the toml. Known sources are left out of every stage.
32. With actions on, the Rules screen turns indicator and behaviour rules on or off in
    rule_choices.toml, and the Settings screen writes the operator's own in indicators.toml and
    behaviours.toml. Triage reads all three each run, the operator's after the shipped.
33. Actors build one assessment per source from its triage records and the stored OTX answers
    into reports/actors/, shown on the console; nothing acts on it. With [actor] model on, the
    analyst model may be asked (flow 5).
34. With actions on, the Settings screen sets feature switches in settings.toml. Every
    python -m agents command applies it over config.ini at its start: each pipeline stage, the
    match loop and the console. The front-ends never read it.

## Where the labels are shorter than the behavior

- **"Front-ends only write events."** They also store uploads in quarantine, the SSH
  honeypot can call the persona model, and, when `[listeners] llm` is on, the protocol traps can
  call a model too (Telnet shell; SQL, HTTP and Redis answers), budgeted and schema-checked, with
  their own key.
- **"Nothing outside the honeypot changes without the operator's approval."** That covers
  enforce actions. Notifications, exports, lookups, feed downloads, MalwareBazaar lookups, OTX
  submission and OTX pulse lookups run without approval once enabled in the configuration.
- **"Loopback only" on the console** is where it listens. Testing a feed from the Feeds screen
  makes one outbound HTTPS request from the console process, with the feed's key when it has one.
- **Known sources** are drawn as one box for two files: the console writes
  `known_sources.toml` in the state directory, and each pipeline run writes
  `known_sources.json` beside the overlay. The console also reads the toml, and every stage
  reads `[known_sources]` from `config.ini`. The read drawn to ship is the exporter's: a
  separate `python -m agents ship` process with its own state folder that reads only the
  published file.
- **Rule choices and operator rules** are drawn as one box for three files in the state
  directory: `rule_choices.toml`, `indicators.toml` and `behaviours.toml`. The console also
  reads them, and each save writes an audit record under `reports/response/`, which the
  diagram does not draw.
- **Feature switches**: the read arrow ends on the agents container's edge because every
  stage reads `settings.toml` at its start. The console reads it at its start too, to apply
  it and show each switch, and each save writes an audit record under `reports/response/`;
  neither is drawn. A switch takes effect when a command next starts.
- **The Suricata sidecar** reads the host's network traffic, which the diagram does not draw;
  only its `eve.json` is shown.
- **"(internet)" on the provider zones** means outside the sensor. A provider can also be a
  service on a private endpoint or a local model.
- **"Agents run hourly"** is the default interval, and it is configurable.
- **Event export** (`[connector.s3_events]`) writes to an S3 bucket only.

See [architecture.md](../architecture.md), [security-model.md](../security-model.md) and
[operations.md](../operations.md) for the detail behind each flow.
