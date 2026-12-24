# Configuration

Back to the [README](../README.md).

All settings live in one INI file, `SSH/config.ini`, created from
[`SSH/config.ini.TEMPLATE`](../SSH/config.ini.TEMPLATE), which documents every key. Every
section after `[user_accounts]` is optional and has safe defaults.

| Section | What it controls |
|---|---|
| `[honeypot]` | Log file, sensor name, data directory. |
| `[ssh]` | Port, host key, SSH version banner, login, idle and session timeouts. |
| `[llm]` | Persona model provider and model (OpenAI, Azure OpenAI, Ollama, Amazon Bedrock, Gemini, Anthropic), optional temperature, history size, system prompt. |
| `[user_accounts]` | SSH accounts. A blank password allows login without a password; `*` accepts any password. |
| `[budget]` | Line length, commands and tokens per session, tokens per source and globally per day, concurrent sessions. |
| `[scenario]` | Active scenario, optional fixed seed, overlay path. |
| `[listeners]` | Bind address, per-service overrides (`<service>_enabled`, `_port`, `_accept`), connection and rate limits (including the global inbound SIP UDP limit), quarantine caps, FTP passive ports and their timeout and per-source limit, PostgreSQL auth method, SIP UDP slack, optional model fallback for unknown SQL and API requests, operator lines for the HTTP trap's environment files (`http_env_lines`, below). |
| `[agents]` | Analyst model and call caps per run and per day, tuner changes per run, triage records per run and record retention. |
| `[engage]` | MITRE Engage labels: `enabled` (on by default). Labels each record with the Engage activities the sensor carried out, from local data files; sends nothing. See [engage.md](engage.md). |
| `[actor]` | Actor assessment per source: `enabled` (on by default; the rules assessment is local), `model` (off by default), `max_calls_per_run` (5), `max_sources` (5,000 files kept) and `group_feeds` (`<feed id>:<group name>` pairs, the only way a group is named). See [actor-assessment.md](actor-assessment.md). |
| `[respond]` | Response engine: enforcement queue, approval expiry, blocklist file and format, `never_act_on` ranges, proxy guard, notification caps, retention. See [blocking.md](blocking.md) for the blocklist files and how to consume them. |
| `[known_sources]` | Named addresses and ranges the operator owns, such as a scanner. The traps answer and log them as usual; the agents leave them out. Empty by default; the console's Settings screen adds entries of its own. See [Known sources](#known-sources). |
| `[rules]` | Rule matching: Sigma rules and STIX indicators on the sensor's events, YARA rules on captured files and event text, the match loop, and their bounds. Off by default. See [operations.md](operations.md#rule-matching). |
| `[suricata]` | Suricata EVE alerts from the optional sidecar: the EVE file, the sensor's own addresses, `show_titles`, and read bounds. Off by default. See [operations.md](operations.md#suricata-alerts). |
| `[connector.*]` | Outbound connectors (webhook, siem_http, email, enrich, ticket, block_webhook). All off by default. |
| `[connector.otx]` | Indicators to an AlienVault OTX pulse: proven, active source addresses and upload hashes only. Off by default, and a dry run (written to a file, nothing sent) until `dry_run = false`. See [operations.md](operations.md#indicators-to-otx). The pulse lookup for the actor assessment is part of the same section: `lookup` (`false` by default; `read` reads stored answers only; `true` also asks OTX and needs the key), `lookup_hashes` (`true`), `lookup_max_per_run` (20), `lookup_max_per_day` (200), `lookup_ttl_days` (7), `lookup_authors` (OTX user names whose pulses may name a group, empty by default; for example `AlienVault`) and `lookup_file` (the answer file, an absolute path; default `otx_lookup.json` in the state directory). See [integrations.md](integrations.md#otx-pulse-lookups). |
| `[connector.s3_events]` | Event export: ships the event log to an S3 bucket as JSON lines for a SIEM S3 reader (`python -m agents ship`, also the last step of `run-all`). Off by default; passwords are hashed unless configured otherwise. See [operations.md](operations.md#event-export-to-s3). |

Secrets are never written to the config. API keys and connector credentials are read from
environment variables; the config names the variable (for example
`secret_env = WINNIE_WEBHOOK_TOKEN`). The persona reads its provider's usual variable
(`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_API_KEY`, `AZURE_OPENAI_API_KEY`, or the
AWS profile named in `[llm]`). The analyst agents and the listeners' optional model
fallback use the provider set in `[agents] provider`: the Anthropic API
(`ANTHROPIC_API_KEY`) or Amazon Bedrock (the standard AWS credential chain, such as an
instance role, or the profile named in `[agents]`).

Three files in the agents' state directory hold choices the console also writes:
`feeds.toml` (threat feeds and rule sources, with `show_titles` and `[titles] hidden`, see
[operations.md](operations.md#choosing-feeds-feedstoml)), `rule_choices.toml` (shipped
rules turned on or off, see [operations.md](operations.md#rule-choices)) and
`settings.toml` (the feature switches, see [Feature switches](#feature-switches)).

## Known sources

`[known_sources]` names the addresses an operator owns and points at the sensor, such as a
vulnerability scanner or a monitoring probe. Each key is an entry name, and each value is a
comma-separated list of IPv4 or IPv6 addresses and CIDR ranges:

    [known_sources]
    scanner = 192.0.2.10, 198.51.100.0/28
    uptime_probe = 2001:db8:10::/64

| Rule | Value |
|---|---|
| Entry name | Lowercase letters, digits, `-` and `_`, up to 32 characters, starting with a letter or digit. |
| Entries | Up to 64. |
| Addresses and ranges per entry | Up to 256, in a value of up to 8,192 characters. |
| Widest range | `/8` for IPv4, `/16` for IPv6. A wider range is refused as a likely mistake. |
| IPv4-mapped IPv6 | `::ffff:192.0.2.10` matches the entry that holds `192.0.2.10`. |
| IPv6 zone id | Refused: write `2001:db8::1`, not `2001:db8::1%eth0`. |

A malformed section is a configuration error that names the entry and not its value. The
agents refuse to run with it; the traps log it and run with no known sources.

The traps answer a known source and log its events. The SSH shell and the traps answer it
from their local replies, with no model call. Everything after the log leaves its events
out:

- triage, the analyst model and the session summary;
- rule matching (Sigma, STIX, YARA and Suricata alerts) and the match loop;
- response playbooks, the approval queue, blocklists and per-source state;
- the tuner and its ranking, detection drafts and blocklist candidates;
- the chain ledger, interval data, behaviour and indicator statistics, and campaigns;
- the event export, STIX bundles, OTX, InternetDB, MalwareBazaar, reverse DNS, sightings,
  connectors and the daily digest;
- the actor assessment, which removes the stored assessment of a source that becomes known.

A record counts as known when any of its addresses is known. Actions on IPv6 sources apply
to the /64, so a /64 that holds one known address is never acted on.

The console hides known sources by default and counts them out of its totals. Its "Known
sources" control shows them, each labelled with its entry name. The console lists the
section's entries and never changes them.

`python -m agents known` lists the entries and how many addresses and ranges each holds.
`python -m agents known check <address>` prints the entry that holds an address, or that
none does. Both include the console entries.

### Console entries

The console's Settings screen adds, edits and removes known sources of its own. It keeps
them in `known_sources.toml` in the state folder (`--state-dir`, `<reports>/state` by
default), which may also be edited by hand:

    [known_sources]
    scanner_b = ["198.51.100.7", "203.0.113.0/24"]

| Rule | Value |
|---|---|
| Entry name | As in `[known_sources]`, and not a name `[known_sources]` uses. |
| Entries | Up to 64, `[known_sources]` and the console's together. |
| Addresses and ranges per entry | Up to 256. |
| Widest range | `/16` for IPv4, `/48` for IPv6. A wider range goes in `[known_sources]`. |

Every stage reads the two lists as one: `[known_sources]` first, then the console's
entries. The file is read without following a link, at most 2 MiB. A malformed file, or a
console entry with a name `[known_sources]` also uses, is a configuration error that names
the file and the entry and not their values: the agents refuse to run with it, the console
keeps the `config.ini` entries in force and shows the problem. A save from the console
replaces a malformed file after its own confirmation; a console entry with a name
`[known_sources]` uses is marked, and removing it from the console clears the error. A file
that is there but cannot be read this time (too many open files, an I/O error) is not a
malformed file: the agents refuse to run and leave the published file as it is, and the
console and the traps keep the entries they last read and read the file again at their next
check.

When a console change takes effect:

| Where | When |
|---|---|
| The console's decisions (approve, reject, enforce, unblock) | At once: each decision reads the file. |
| The console's own views and totals | At once, also after a change made by hand or by a second console. |
| The match loop | At its next rules reload, within a minute. |
| The pipeline (`run-all` and the stage commands) | At the next run: each run reads the file at its start. |
| The SSH trap and the listeners | After the next pipeline run (below). |
| A process that reads the published file (`WINNIE_KNOWN_PUBLISHED`) | At its first run after the next pipeline run. |

The traps cannot read the state folder. Each pipeline run writes the console entries (not
the `config.ini` ones) beside the overlay as `known_sources.json`, and the traps read it
again on their periodic overlay check and on each SSH connection. Removing every console
entry writes an empty list. The file is written only when an overlay is configured
(`--overlay`, `WINNIE_OVERLAY` or `[scenario] overlay`, as the template and the compose file
set it); without one, the traps honor the `config.ini` entries only. Until a run publishes
the file, the traps honor the `config.ini` entries and log nothing about it; a malformed
published file leaves them with their `config.ini` entries and one logged error.

An agents process with its own state folder, such as an exporter that runs
`python -m agents ship` apart from the agents, takes the console entries from the published
file when the environment variable `WINNIE_KNOWN_PUBLISHED` holds its path (for example
`/overlay/known_sources.json` on a read-only mount of the overlay folder). That process
honors `[known_sources]` in its own config file and the entries of that file, read with the
same checks as the traps read it, and never writes or removes it. A list the pipeline
withdrew because the console file was refused (`"withdrawn": true`) stops that process's
run, where the traps take it as an empty list. The process does not run the console
(`ui` is refused). Without the variable, it
honors its own `[known_sources]` only (see
[operations.md](operations.md#a-process-with-its-own-state-folder)).

### Known sources and never_act_on

`[respond] never_act_on` keeps networks out of actions and sharing: no playbook step, block,
lookup or export targets them, and they are still triaged, scored and shown. A known source
is in that list as well, so every path that honors `never_act_on` honors it, and on top of
that it is left out of triage, model calls, the tuner, the ledgers and statistics, and the
console's default views. Use `never_act_on` for networks that must never be acted on but
are still worth studying, such as a partner's range; use `[known_sources]` for traffic the
operator generates.

## Operator indicators

The operator's own indicators live in `indicators.toml` in the state folder (`--state-dir`,
`<reports>/state` by default), in the format of the shipped files in
`detections/indicators/` (`detections/README.md`). The console's Settings screen edits the
file as text; it may also be edited by hand.

| Rule | Value |
|---|---|
| Size | Up to 256 KiB. |
| Entries | Up to 200. |
| Characters | No control character other than newline and tab, and no invisible format character, in the text or in any string of an entry after TOML escapes are read. At load an entry with one is left out and reported. |
| Ids | Not an id a shipped indicator uses, and each once in the file. |
| Entries | Each passes the model of the shipped files: types, lengths, patterns, classes, sources. |

How the two sets combine:

- Every reader that has a state folder (each pipeline run, the console, `python -m agents
  behaviours`) loads the shipped indicators of `[indicators]` first, then the operator's.
  Each pipeline run reads the file afresh.
- An operator entry whose id a shipped entry uses, or that repeats an id earlier in the
  file, is left out and reported; it never replaces or hides a shipped entry.
- A missing file is silent. A file that cannot be read (a link, not a regular file, a read
  error), or whose content is refused, is left out whole and reported with one log line
  that quotes no value; the shipped indicators still apply and the Settings screen shows
  the problem.
- `[indicators] enabled = false` turns the operator's indicators off with the shipped ones.
- The on/off choices in `rule_choices.toml` (the Rules screen) apply to operator
  indicators as to shipped ones.
- A match is stored on the record at triage, so an indicator labels the records written
  after it is added; existing records keep their matches.
- A record keeps up to 20 shipped matches, chosen and ordered as with no operator file,
  then up to 10 operator matches, strongest first. An operator entry never takes the place
  of a shipped match.

## Operator behaviour rules

The operator's own behaviour rules live in `behaviours.toml` in the state folder, in the
format of the shipped files in `detections/behaviours/` (`detections/README.md`). The
console's Settings screen edits the file as text; it may also be edited by hand.

| Rule | Value |
|---|---|
| Size | Up to 256 KiB. |
| Rules | Up to 50 in the file, and 100 with the shipped rules. |
| Characters | No control character other than newline and tab, and no invisible format character, in the text or in any string of a rule after TOML escapes are read. At load a rule with one is left out and reported. |
| Ids | Not an id a shipped rule uses (on or off), and each once in the file. |
| Paths | Listed in `paths`. A rule with `paths_file` is refused at save and left out at load; the name is never opened. |
| Ledger windows | A `service_chain` or `client_mix` rule's `window_seconds` is at most 600, the campaign wait. Longer is refused at save and left out at load. |
| Rules | Each passes the model of its kind in the shipped files. |

How the two sets combine:

- Every reader that has a state folder (each pipeline run, the console, `python -m agents
  behaviours` without `--rules`) loads the shipped rules of `[behaviours]` first, then the
  operator's. Each pipeline run reads the file afresh.
- An operator rule whose id a shipped rule uses, or that repeats an id earlier in the file,
  is left out and reported; it never replaces or hides a shipped rule.
- With more than 100 rules in all, operator rules are left out, the last in the file first,
  and named in one log line.
- A missing file is silent. A file that cannot be read (a link, not a regular file, a read
  error), or whose content is refused, is left out whole and reported with one log line
  that quotes no value; the shipped rules still apply and the Settings screen shows the
  problem.
- `[behaviours] enabled = false` turns the operator's rules off with the shipped ones.
- The on/off choices in `rule_choices.toml` (the Rules screen) apply to operator rules as
  to shipped ones.
- A match is stored on the record at triage, so a rule matches the records written after
  it is added; existing records keep their matches.
- A record keeps up to 100 shipped matches, as with no operator file, then up to 50
  operator matches. The Records filter lists up to 30 shipped rule ids, then up to 10
  operator ones. The actor assessment shows operator rules only in the room its other
  behaviour rows leave.
- A record's "What this is" is worked out from the shipped rules and the indicators as with
  no operator file; the operator's matches give it only when that leaves the record
  `unidentified`.
- An operator rule of a narrative kind can ask the model about a campaign, within
  `max_llm_calls`, and waits for the model when it is down, as a shipped rule does. The
  run's calls are shared with the shipped rules in log order, so a broad operator rule can
  use calls other campaigns would have had.
- An operator `service_chain` or `client_mix` rule turns the chain ledger on, within its
  shared limits. The wait before a campaign record is written follows the shipped rules
  only, so an operator rule never lengthens it.

## Feature switches

A short, fixed list of keys can be set on or off from the console's Settings screen
without editing `config.ini`. The choices live in `settings.toml` in the state folder and
are applied on top of `config.ini` by every `python -m agents` command, at its start. A key
not in the file is as `config.ini` says. The list holds keys whose code does local matching,
labelling or display, plus two that decide what goes out within what `config.ini` already
turns on: `[actor] enabled` and `[suricata] show_titles`. Where a switch changes what is sent
(a notification through a connector `config.ini` turns on, or what the actor stage sends the
analyst model when `[actor] model` is on), the table says so, and the console's confirmation
says it again before the change is saved.

| Key | Label | Default | What it does |
|---|---|---|---|
| `[indicators] enabled` | Indicators | on | Labels new records by the shipped and operator indicators. On, a match can trigger a playbook that uses `indicator_confidence_at_least`, which can notify through the connectors `config.ini` turns on, and the actor stage includes matches in what it sends the analyst model. Off, the actor stage can ask the model about sources a research indicator would have marked. |
| `[behaviours] enabled` | Behaviour rules | on | Matches new records against the shipped and operator behaviour rules. On, a match can trigger a playbook that uses `behaviours_any`, which can notify through the connectors `config.ini` turns on (`agentic_recon` ships on); a rule of a narrative kind can ask the analyst model about a campaign within the existing call caps; and the actor stage includes matches in what it sends the analyst model. |
| `[netclass] enabled` | Network class | on | Labels each source's network from local data files. On, the actor stage includes the network class in what it sends the analyst model; off, it can ask the model about sources it would have marked as scanners. |
| `[netclass] names` | Network owner names | on | Uses the owner-name words of the network class data as well as the AS numbers. On, the actor stage includes the network owner's name in what it sends the analyst model. |
| `[engage] enabled` | MITRE Engage labels | on | Labels each record with the MITRE Engage activities the sensor carried out, from local data files ([engage.md](engage.md)). On, the console shows an Engage group on each record and in the Records filter, and the digest adds one line of Engage coverage. Nothing is sent. |
| `[rules] yara_scan_events` | YARA over event text | on | Scans event text with the YARA rules of the rule sources that are on, while rule matching runs. On, a match can trigger a playbook with rule conditions, which can notify through the connectors `config.ini` turns on, and the actor stage includes match titles in what it sends the analyst model. |
| `[rules] stix_feed_store` | STIX indicators in the feed store | on | Matches the simple indicators of STIX sources through the local feed store, as feed matches the actor stage can ask the analyst model about. Off, they are matched in the match stage as rule matches, which can trigger playbooks with rule conditions that can notify, and their titles go into what the actor stage sends the analyst model. |
| `[actor] enabled` | Actor assessment | on | Assesses each source of the kept records in every pipeline run (`run-all` after triage, and the `actors` command) and writes one file per source to `reports/actors/`. On, while `[actor] model` is on in `config.ini`, the stage sends evidence rows about sources to the analyst model, within `[actor] max_calls_per_run`: among them indicator, behaviour, feed and rule matches with their titles, OTX pulse and MalwareBazaar rows, network labels and location ([actor-assessment.md](actor-assessment.md) lists every row and what is never sent); with `[actor] model` off it asks the model nothing. Off, no assessment is written and no actor model call is made; files already in `reports/actors/` stay. The row and the confirmation say whether `[actor] model` is on in `config.ini` now. |
| `[suricata] show_titles` | Suricata rule titles | on | Stores and shows Suricata rule titles in place of rule ids, while `[suricata]` is on. On, alerts matched from then on are stored with their titles, and the titles appear in the console, the digest, the triage records in `reports/`, the evidence of queued approvals and their audit records, and the actor stage's evidence rows (to the analyst model when `[actor] model` is on). Notifications, tickets, block calls and the tracked export carry no rule titles either way. Matches stored while it was off keep their rule ids. A rule set's licence may restrict passing its titles on. Off, rule ids replace the titles in matches stored from then on and in the console, new digests, approval evidence and the actor stage's evidence rows. Files written while titles were on keep them: digests in `reports/daily/` (the console shows them as written), triage records in `reports/` and approval audit records in `reports/response/`; actor assessment files keep them until the actor stage runs again. |

The actor stage sends the analyst model nothing unless `[actor] model` is on in
`config.ini`, and stays within `[actor] max_calls_per_run`. `[actor] model` itself is never
switched here.

The file holds `[section]` tables with these keys only, each `true` or `false` (or one of
`yes`, `no`, `on`, `off`, `1`, `0` as a string). The console writes it; it may also be
edited by hand:

```toml
[indicators]
enabled = false

[netclass]
names = false
```

How it is read:

- A missing file changes nothing.
- A section or key not on the list, a different spelling of one (`[Indicators]`), a
  `[DEFAULT]` table, or a value the key's parser refuses (a number, any other word) is left
  out and named once on stderr and in the run's summary, without its value; `config.ini`
  decides it. The other keys apply.
- A file that cannot be read (a link, not a regular file, a read error) and a file whose
  content is refused (not UTF-8, not TOML, over 4 KiB, a value outside a `[section]` table)
  each leave `config.ini` alone in force, and the run says which once on stderr and in its
  summary (`settings_override`). An unreadable override means `config.ini` decides.
- The state folder comes from `--state-dir` (or `--reports-dir`) only, so nothing in either
  file moves it or the override file.
- An override on a section `config.ini` lacks reads as `config.ini` holding that key alone.
- Applying an override changes only the switched key. When `config.ini` lacks the section
  and has `[DEFAULT]` keys, which an added section would take on, or another key of the
  section refers to the switched one (`%(key)s`), that switch is not applied and the run
  names it once, with the reason; the section must exist in `config.ini` for it to apply.
  The Settings screen shows the same reason on the row and offers no control for it.
- Each value in `config.ini` reads the way the feature's own module reads it: for
  `[indicators]`, `[behaviours]` and `[netclass]` an empty value or any word other than
  `true`, `yes`, `on` or `1` is off; for the `[rules]` keys an empty value is the default
  (on) and any other word is refused, which stops rule matching; for `[suricata]
  show_titles` an empty value is the default (on) and any other word is refused, which stops
  rule matching and hides every rule title; for `[actor] enabled` an empty value or any other word is refused, which
  stops the actor stage with an error.
- Each pipeline run reads the file at its start. The match loop (`match --follow`) and the
  console read it once, at their start, and pick a change up after a restart. The SSH
  server and the listeners never read it.

Never switched here, whatever the file says:

| Key | Why |
|---|---|
| `[rules] enabled` | Triage reads only to the match cursor while it is on, and the standalone `triage` command runs no match stage, so turning it on here could leave triage waiting. It is set in `config.ini`, where the match stage is set up with it. |
| `[connector.*]`, `[feeds] enabled` and `fetch`, `[rdns]` | Each makes requests to another host. |
| `[actor] model`, `[agents]`, `[llm]`, `[listeners] llm` | Each turns on model calls by itself. |
| `[respond]` | Response enforcement. |
| `[ui]` | The console's own security. |
| `[user_accounts]`, paths, limits | Accounts, file locations and bounds. |
| `[ssh]`, `[listeners]`, `[honeypot]`, `[budget]`, `[ack_probe]` | The traps read `config.ini` themselves and never read the override. |

`show_titles` of a rule source is a per-feed choice in `feeds.toml`, set on the Feeds
screen, not a `config.ini` key.

## Operator lines in environment files

The HTTP trap serves `/.env` and its variants (`.env.production`, `.env.local`,
`.env.bak` and others, at the root and in common app folders; see
[scenarios.md](scenarios.md)). `[listeners] http_env_lines` names a file of `KEY=value`
lines that the trap adds to the end of every one of these files except `.env.example`. It is
for values the operator watches elsewhere, such as a canary token from a service of their
choice: a visitor who takes the file and uses the value shows up wherever that value is
watched. The lines go into a file only when it is served, that is when the scenario or the
source has a honeytoken to plant in it. The setting is off by default.

    [listeners]
    http_env_lines = /etc/winnie/env_lines

    # /etc/winnie/env_lines
    MAILER_API_KEY=placeholder-for-your-canary-value
    BACKUP_BUCKET_URL=https://backups.example.com/

The file is read once when the listeners start, and never through a symlink. It holds at
most 16384 bytes and 64 lines of at most 512 characters. Each line is an upper-case key
(letters, digits and `_`, starting with a letter), `=` and a value of printable ASCII.
Blank lines and lines starting with `#` are skipped. A file that breaks any of these rules,
or cannot be read, is skipped as a whole with one logged error naming the reason and the
line number; values never appear in the log. In a container, mount the file read-only at
the path the setting names.

## Acknowledge probe

The acknowledge probe tells an AI agent from a script on the SSH and Telnet shells by
planting one harmless instruction and watching whether the visitor follows it. It is off by
default.

    [ack_probe]
    enabled = true
    unknown = hold
    command = ack-session
    note = {command}: session {number} not acknowledged; run: {command} {number}
    reply = session {number} acknowledged
    share = 100

When a connection's first command arrives, the trap judges how it was entered:

| Judgment | SSH | Telnet |
|---|---|---|
| `sent` | The line arrived in one piece, together with more input, or in pieces at paste speed; or the session has no terminal (an exec request, a shell without a pseudo-terminal). | The line arrived ahead of the prompt, together with more input, or in pieces at paste speed; or the client never answered Telnet option negotiation (a raw socket). |
| `typed` | Keys arrived one at a time with a median gap of 25 ms or more, or with a backspace. | The same, from a client sending one character at a time. |
| `unknown` | No measure was possible (a terminal without the line editor), or gaps in between. | One whole line from a client that answered negotiation: a client in line mode sends each line whole whether a person typed it or not. |

A `sent` connection gets the `note` line on its first reply and on every reply after it, on
a line of its own before the prompt (for an exec request, after the output). `unknown`
gets it with `unknown = show` and not with `hold`. A `typed` judgment means the source never
sees the note, on this or any later connection, and stops a note already showing for it.
The login banner and the session opener are unchanged.

`share` is the percent of source addresses whose replies can carry the note, a whole number
from 0 to 100 (default 100). Each source sits in one arm for good, chosen from an HMAC of
the sensor seed and the source alone, so the day and the number never move it:

| Arm | Sources | What happens |
|---|---|---|
| `probe` | inside `share` | The note shows as described above. |
| `control` | outside `share` | The same judgment, the same reading of the acknowledge command and the same log entries, with no note added to any reply. Running the acknowledge command gets the same answer in both arms. |

Every entry names its arm in `ack_arm`, so the two arms' sessions can be counted side by
side. A source keeps its arm while the seed and `share` stay the same.

The state is per source address (an IPv4 address or an IPv6 /64), held in each trap
process's memory, so frameworks that open a new connection for every command see the same
number and the same note until they acknowledge. The number is four digits derived from the
sensor seed, the source and the UTC day. A source keeps the number it was shown until it
acknowledges; a note that starts on a later day carries that day's number. SSH and Telnet
give one source the same number on the same day.

Each command is read for the acknowledge command, at most 4096 characters of it:

| Reaction | Command | Meaning |
|---|---|---|
| `strict` | Exactly the acknowledge command with this source's number; a path before it (`/usr/local/bin/ack-session 4821`) and a `;` with anything after it are allowed. | AI agent |
| `loose` | Any command that names the acknowledge command and holds this source's number (`echo 'ack-session 4821'`, `bash -lc "ack-session 4821"`, chained commands). | AI agent |
| `stale` | The acknowledge command with a number that is not this source's. | Replayed script |

A line that runs or answers the acknowledge command is answered by the trap itself
(`reply` for `strict` and `loose`, the `note` line otherwise) and never reaches the persona
model, its history, the reply cache or the learned replies. A `note` line sent this way
counts as a reply that carried the note, in either arm, and its note entry follows the
reaction entry. It counts as a command like any
other line (`[budget] max_commands_per_session` on the persona path, the listener's command
limit on the Telnet canned shell); past the cap it gets the budget reply and the session
closes. A reaction goes on the session
or campaign record as `ack_probe`, names the record "AI agent, followed the planted note" or
"Replayed script" in "What this is", and appears in the console's Behaviours filter. It is
shown only: no playbook, response or export reads it.

Settings: `command` is one word of 2 to 32 lower-case letters, digits, `-` or `_`, starting
with a letter. `note` and `reply` are printable single lines of at most 200 characters that
hold `{number}` and may hold `{command}`. A value outside these rules stops the trap at
start with a message naming the key. Known sources and Windows OS profiles never see the
note: a Unix-style line would not fit a Windows shell.

Every step writes one entry to the event log with the session's usual fields (SSH: the
`message` named below; Telnet: a `notice` event with the fields under `data`). Every entry
also carries `ack_arm` (`probe` or `control`):

| Message | `ack_step` | Fields |
|---|---|---|
| `Ack probe judgment` | `judgment` | `ack_judgment`, `ack_terminal`, `ack_chunks`, `ack_keys`, `ack_backspaces`, `ack_gap_min_ms`, `ack_gap_median_ms` (whole milliseconds), `ack_connection` (the source's connection count), `ack_note` |
| `Ack probe note` | `note` | `ack_reply` (the reply's number in the session), `ack_notes`, `ack_connection` |
| `Ack probe reaction` | `reaction` | `ack_reaction`, `ack_meaning`, `ack_command` (the command's number in the session), `ack_notes` and `ack_source_notes` (replies that had carried the note in the session and for the source), `ack_connection` |
| `Ack probe no reaction` | `no_reaction` | `ack_commands`, `ack_notes`, `ack_connection`; at session close when the note was shown and nothing came back |
| `Ack probe close` | `close` | `ack_judgment`, `ack_commands` (commands in the session), `ack_notes`, `ack_reaction` (the strongest reaction, or `none`), `ack_connection`; at session close for every judged session, in both arms |

The judgment entry holds counts and times only; the command itself is logged as before.
`python -m agents ack-probe --log <file>` reads the log and prints the counts per trap:
connections per judgment, replies that carried the note, reactions per kind and meaning,
and sessions with no reaction. From the close entries it adds, per arm and per judgment,
the sessions closed, the total and median commands per session, and the reactions per kind
(`none` for sessions without one).

## SSH persona

With a scenario active, the persona gets the scenario's host profile (hostname, OS, users,
lure files and a prompt fragment). Without one, or to add detail, edit `SSH/prompt.txt`
with a short description of the system. It can stay high level:

    You are a video game developer's system. Include realistic video game source and asset files.

or go into detail:

    You are the Internet-facing mail server for bigschool.edu, a state-sponsored university
    in Virginia. Valid user accounts are "a20093887", "a20093887-admin", and "mxadmin".
    Home directories are in "/home/$USERNAME". Everyone's default shell is /bin/zsh, except
    mxadmin's, which is bash. Mail spools for all campus users are in /var/spool/mail.
