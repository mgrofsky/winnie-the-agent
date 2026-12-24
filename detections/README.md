# Detection drafts: human approval required

Everything under `detections/pending/` is a **draft** written by `python -m agents detect`.
Nothing here is deployed, sent, or enforced automatically.

- `*.yml`: Sigma rules built from a fixed template in `agents/detect.py`, one file per rule
  id (`<first 8 characters of the id>-<kind>.yml`). The model can only supply the title and
  description of a new draft, and those are length-capped and limited to a safe character
  set. Indicator values come from regex extraction over attacker commands, so they are
  attacker-controlled strings; Sigma wildcards and backslashes in them are escaped, so they
  match literally. Read each one before use. `date` is when a rule was first drafted and
  `modified` when it last changed; a rule already in `approved/` is not drafted again.
  Log sources, the pipeline in `pipelines/winnie-events.yml` and what was tested are in
  [docs/portable-formats.md](../docs/portable-formats.md). Before a draft is written, the
  sensor's own matcher runs it against the events it was drafted from; a draft that matches
  none of them is not written, and one the sensor cannot evaluate (a DNS rule) is written
  unchecked. `python -m agents detect` reports the three counts.
- `pipelines/winnie-events.yml`: one pySigma processing pipeline with two halves. The items
  without the `winnie_match_` prefix convert a rule into a query on the raw event log, for a
  search engine elsewhere. The `winnie_match_` items are the field map of the sensor's own
  matcher (`agents/sigmamatch.py`, see
  [Rule matching](../docs/operations.md#rule-matching)): which log sources the sensor fills,
  the protocols and events each one covers, and the Sigma field names mapped to the
  normalized event's fields. They wait for a state only the matcher sets, so they never
  apply in a conversion. Change the map here; a test checks every field it names is one the
  sensor writes.
- `provenance.json`: the triage record ids each pending draft was built from. The
  `publish_detection` action uses it to pick the drafts for a record.
- `blocklist-candidates.csv`: `ip, sessions, attempts, first_seen, last_seen, judgement,
  protocols, source_proven, reason, expires`, covering every protocol. The first seven
  columns are unchanged from earlier versions; new columns are only ever appended. Private
  and reserved addresses (including the documentation ranges) are skipped. BENIGN-only
  sources are left out, and so are UDP-only sources that never completed a nonce round
  trip, since their address may be forged.
  - `source_proven`: `yes` when the address completed a TCP exchange or a SIP nonce round
    trip, so it cannot be a forged UDP source. Every row written today is `yes`; check it
    anyway, so a consumer keeps working if unproven rows are ever included.
  - `reason`: the highest thing the source did, from this list, lowest first: `probe`
    (connected, nothing more), `login_attempt`, `object_list` (listed storage buckets or
    objects), `register` (a SIP registration was accepted), `login` (a fake login was
    accepted), `object_read` (downloaded a stored object), `command` (ran commands after a
    login, or a takeover or command execution attempt on a service without one), `relay`
    (tried to relay mail or proxy a request), `dial` (placed a SIP call), `upload` (sent a
    file), `honeytoken` (used a planted credential). Code picks it from counts and signal
    names; nothing the attacker sent is copied into it.
  - `expires`: `last_seen` plus `[agents] blocklist_access_expiry_days` (default 30) for
    sources that got past a login or used a planted credential, otherwise plus
    `[agents] blocklist_expiry_days` (default 14). The file is rewritten in full on each
    run and rows past their expiry are left out.
  - Every cell comes from a parsed address, a count, a re-formatted timestamp or a fixed
    word. A cell that would still start with `=`, `+`, `-`, `@` or a control character is
    written empty, so the file cannot carry a spreadsheet formula.

  Read [Using the intelligence outside the sensor](../docs/operations.md#using-the-intelligence-outside-the-sensor)
  before feeding this file to anything that blocks or pages.

## Indicator lists

`detections/indicators/*.toml` hold indicator entries that triage matches against each
campaign and SSH session; `[indicators] enabled` and `path` in `config.ini` turn them off or
point at other files. A single shipped indicator or behaviour rule is turned on or off
without editing its file in `rule_choices.toml` or on the console's Rules screen
([docs/operations.md](../docs/operations.md#rule-choices)). Each `[[indicators]]` entry has:

| Key | Values |
|---|---|
| `id` | lower-case letters, digits, `.`, `_`, `-`; unique across files |
| `type` | what the value is compared with (below) |
| `protocol` | with `type = "client"` only: `ftp`, `telnet`, `postgres`, `mysql`, `redis`, `smtp`, `mssql`, `mllp` or `mcp` |
| `match` | `exact`, `prefix` or `contains`; `suffix` for `rdns`; addresses `exact` only; `body` `contains` only |
| `value` | up to 200 characters |
| `class` | `framework`, `tool` or `research` (optional, below) |
| `framework`, `tool`, `label` | the framework, a short tool or operator name (up to 40 characters), and a longer label |
| `confidence` | `low`, `medium` or `high` |
| `sources`, `reported`, `notes` | the https pages that state the fact, the report date, and each source's own qualification |
| `techniques` | optional: ATT&CK technique ids such as `T1046` or `T1110.001`, each once, at most 10 |

Types, each compared with one kind of value so an entry for one service never matches
another service's client:

| `type` | Compared with |
|---|---|
| `user_agent` | the HTTP `User-Agent` of HTTP, S3 and model server (`llm`) campaigns |
| `sip_user_agent` | the SIP `User-Agent` of SIP campaigns |
| `ssh_client` | the client's SSH identification string (`SSH-2.0-...`) on SSH campaigns and sessions |
| `client` | the client value of the trap named by `protocol`: MySQL connection attributes (`program_name`, `_client_name`, `_client_version`), the PostgreSQL `application_name`, the MSSQL application name and client interface, the SMTP `HELO`/`EHLO` name, the MCP `clientInfo` name and version (`name/version`) |
| `path`, `query` | an HTTP request's path, or its path and query joined by `?` (the query as sent, percent-encoding included) |
| `body` | an HTTP request's logged body as sent (its first 2,048 characters), `contains` only |
| `file_name` | the last segment of an S3 request's object key, or the file name of an FTP download or upload (`RETR`, `STOR`, `APPE`, `STOU`), up to 255 characters; a campaign keeps up to 1,000 distinct names |
| `ipv4`, `ipv6` | a source address |
| `rdns` | the source's forward-confirmed reverse-DNS name (`[rdns]`, see [operations.md](../docs/operations.md#reverse-dns-of-a-source)): `exact`, or `suffix` on a label boundary (`scan.example` matches `a.scan.example` and `scan.example`, never `evilscan.example`) |

Client values and host names compare without case; paths, queries, bodies and file names
compare exactly. The
class says what a match stands for: `framework` (an agent framework), `tool` (scanner or
attack tooling, including SSH client libraries) or `research` (an internet-measurement
scanner whose operator publishes how its traffic identifies itself). An entry without
`class` is `framework` when it names a framework and `tool` otherwise. Each match on a
record carries its class and tool name.

Matching is plain string comparison; no regular expression is built from these files. A
file that does not validate is left out whole and logged. Shipped files:

- `agentic-frameworks.toml`: the ARTEX user agents `artex-enrich/`, `norma/`, the opt-in
  assessment label `ARTEX-Assessment/` and the API reconnaissance scripts' `(spa-api-recon`
  (medium) and `ReconProbe/1.0` (low), the user agents ARTEX agents chose at run time in
  observed activity (`artex-pentest`, `artex-readonly`, `artex-audit`, `artex-spawn`,
  `artex-verify`, `ARTEX-worker/`, `ARTeX-authorized-pentest`, low) and its
  `artex-probe-` file names (low); HexStrike's HTTP framework and browser agent user agents
  (medium), its exploit template's user agent and its reflected XSS test marker (low);
  CyberStrikeAI's web shell client user agent (medium) and its form-encoded OS probe
  command in a body or query (low); and low-confidence paths, queries and placeholder
  object names reports listed from ARTEX activity. The paths, queries and placeholder
  names carry no framework, since any scanner may request them.
- `scanner-tooling.toml`: the fixed HTTP user agents of Nmap's scripting engine, Hydra,
  sqlmap, ffuf, httpx, older nuclei releases, zgrab2 and LeakIX's `l9explore` and
  `l9tcpid`, and the defaults of headless Chromium (`HeadlessChrome/`), Go's `net/http`
  (`Go-http-client/`) and Python `requests` (`python-requests/`), class `tool`. The last
  three are used by ordinary software too: a match names the client.
- `exploit-tooling.toml`: request strings reported from exploitation of NemesIIS
  (CVE-2026-142748, Microsoft IIS with older ASP.NET): the public proof of concept's user
  agent `nemesiis-cve-2026-142748-poc` and the `Nemesiis-Auditor/` user agent, class `tool`,
  and two paths that name no tool, the `/WinSxS/` folder the exploit request reaches and
  the `.q7x` page extension of the web shells written afterwards. All low confidence.
- `sip-tooling.toml`: the SIP user agents of SIPVicious (`friendly-scanner`), sippts
  (`pplsip`) and sipsak, class `tool`.
- `ssh-clients.toml`: the SSH identification strings of Go `x/crypto/ssh` (also zgrab2's
  default), libssh (the current form and the hyphen form of 0.7.3 and older), libssh2,
  Paramiko, AsyncSSH, JSch and Nmap's host-key script, class
  `tool`. Most are libraries used by ordinary software too: a match names the library.
- `research-scanners.toml`: Censys's published user agent, driftnet.io's
  `internet-measurement.com` host names and the Internet Census Group's
  `internet-census.org` host names (each from the operator's page), and two user agents
  a SANS Internet Storm Center diary recorded from Net Systems Research and ipip.net (low
  confidence, a third party's log), class `research`.

Every shipped entry cites the tool's source at a release tag or commit, or the operator's
own page.

Each record also gets one identity built from its matches, the first that applies in this
order: `chain` (a `service_chain` behaviour), `probe` (a `single_probe` behaviour),
`behaviour` (any other behaviour rule), `framework` (an indicator naming a framework),
`tool` (an indicator of class `tool` with a `tool` name), `research` (an indicator of
class `research`, or else a source in a research scanner's published network: network
class `scanner`, below), else `unidentified`. The label comes from the match: the framework name
with "-like", the entry's `tool`, or the rule label up to its first colon. A `tool` entry
without a `tool` name, such as a reconnaissance path, stays in the findings and gives no
identity. See [operations.md](../docs/operations.md#what-this-is). Client strings are trivially changed, so client entries are low confidence. Add
your own entries, including addresses, as operator indicators (below).

### Operator indicators

An operator's own indicators live in `indicators.toml` in the state folder, in the format
above, and are edited from the console's Settings screen (Indicators) or by hand. The
shipped files stay as they are.

    [[indicators]]
    id = "example-lab-scanner-ua"
    type = "user_agent"
    match = "prefix"
    value = "ExampleScan/"
    tool = "ExampleScan"
    class = "tool"
    label = "ExampleScan, an in-house test scanner"
    confidence = "high"
    sources = ["https://example.com/examplescan"]
    reported = "2026-01-15"

- The file holds only `[[indicators]]` entries: up to 200, at most 256 KiB, with no control
  or invisible character other than newline and tab, written out or as a TOML escape. At
  load an entry holding one is left out and reported.
- They load after the shipped entries. An id a shipped entry uses, or one repeated in the
  file, is left out and reported; a shipped entry is never replaced.
- A file that cannot be read or whose content is refused is left out whole and reported;
  the shipped entries still apply.
- `[indicators] enabled = false` turns them off with the shipped ones, and the Rules screen
  switches them on and off as it does a shipped entry, marked "operator".
- A match labels the records written from the next triage run on. It never changes a
  judgement, a blocklist reason or an export.
- A record keeps its strongest 20 shipped matches as it does with no operator file, then
  up to 10 operator matches of its own, strongest first, so an operator entry never takes
  the place of a shipped match.

The limits and the order are in
[configuration.md](../docs/configuration.md#operator-indicators); the Settings part in
[console.md](../docs/console.md#indicators).

### Operator behaviour rules

An operator's own behaviour rules live in `behaviours.toml` in the state folder, in the
format of `detections/behaviours/*.toml`, and are edited from the console's Settings screen
(Behaviour rules) or by hand. The shipped files stay as they are.

    [[rules]]
    id = "example-admin-paths"
    kind = "path_set"
    label = "Example: several admin paths from one source"
    confidence = "low"
    paths = ["/example-admin", "/example-console", "/example-export"]
    min_paths = 2

- The file holds only `[[rules]]` entries of the kinds above: up to 50, at most 256 KiB,
  with no control or invisible character other than newline and tab, written out or as a
  TOML escape. At load a rule holding one is left out and reported.
- A rule lists its paths in `paths`. `paths_file` is refused at save, and at load a rule
  that names one is left out and reported; the name is never opened.
- They load after the shipped rules. An id a shipped rule uses (on or off), or one
  repeated in the file, is left out and reported; a shipped rule is never replaced.
- A `service_chain` or `client_mix` rule has a `window_seconds` of at most 600, the
  campaign wait, so it never holds campaign records back longer. A longer window is
  refused at save; at load that rule is left out and reported.
- The limit of 100 rules in all still holds. Past it, operator rules are left out, the
  last in the file first, and named.
- A file that cannot be read or whose content is refused is left out whole and reported;
  the shipped rules still apply.
- `[behaviours] enabled = false` turns them off with the shipped ones, and the Rules screen
  switches them on and off as it does a shipped rule, marked "operator".
- Operator matches never take the place of shipped ones. A record keeps up to 100 shipped
  matches as it does with no operator file, then up to 50 operator matches. The Records
  filter lists up to 30 shipped rule ids and then up to 10 operator ones. In the actor
  assessment an operator rule is a row "Operator rule: <label>" in the room the other
  behaviour rows leave, and a last row counts any left out. A record's "What this is"
  comes from the shipped rules and the indicators as with no operator file; an operator
  match gives it only to a record that would otherwise be `unidentified`.
- A rule of a narrative kind can ask the model about a campaign it matches, under the same
  `max_llm_calls` cap, which shipped and operator rules share in log order; when the model
  is down, that campaign waits for it as with a shipped rule.

The limits and the order are in
[configuration.md](../docs/configuration.md#operator-behaviour-rules); the Settings part in
[console.md](../docs/console.md#behaviour-rules).

## Network classes

`detections/networks/*.toml` say what kind of network a source address is on (cloud,
hosting, VPN, Tor exit, content network, residential ISP, mobile carrier, business,
education, government, research scanner, or unknown). Triage stores the class with the
source's place and the console shows it; it is decided offline and never changes a
record's judgement or reaches the blocklist. `[netclass] path` points at other files.
How the class is decided, the optional range files and database type fields, and the
precedence are in [operations.md](../docs/operations.md#what-kind-of-network).

- `asns.toml`: `[[networks]]` entries of `asn`, `class`, `provider` (up to 64 characters),
  `confidence`, `sources` (https pages that state who runs the AS), `checked` (the day
  the source was read) and `notes`. The shipped file has 104 AS numbers: 15 cloud, 31
  hosting, 9 content network, 6 research scanner (Censys, Driftnet, Modat, ONYPHE), 1 VPN
  (Proton), 35 residential ISP and 7 mobile, each checked against its PeeringDB or registry
  record, and the research scanners against the operator's own page. An AS number
  repeated across files keeps the first.
- `names.toml`: `[[names]]` entries of `keyword` (lower-case words) and `class`, matched
  as whole words in the AS owner's name, low confidence.

Check them with `python -m agents netclass --validate`. A file that does not validate is
left out whole and logged.

## MITRE Engage

`detections/engage/` holds the data behind the MITRE Engage labels
([docs/engage.md](../docs/engage.md)): which Engage activities the sensor carried out for a
record, worked out when the record is read.

- `matrix.json`: the MITRE Engage v1.0 matrix from
  [mitre/engage](https://github.com/mitre/engage) at commit
  `5ae09f6f7511ebb6d35d70a9107490900380d3d8`, reduced to `goals`, `approaches` and
  `activities` (id, name, short description, and for activities `type`: Engagement or
  Strategic), `goal_approaches` and `approach_activities` (id pairs), and
  `activity_techniques` (the ATT&CK technique ids MITRE maps to each activity, from its
  `attack_mapping.json`). 5 goals, 9 approaches, 31 activities, 596 activity-technique
  pairs over 175 techniques. `source` names the repository, commit and license.
- `features.toml`: one table per sensor feature with `label`, `activities` (ids from
  `matrix.json`) and `why` (one line on why the activity's description fits). The table
  names are fixed in `agents/engage.py`, which also decides when each applies.
- `LICENSE`: the Apache License 2.0, under which MITRE publishes the Engage data.

Both files are validated when first read: bounded sizes, every id known, no unknown keys.

## Threat feeds

`detections/feeds/catalog.toml` lists the threat feeds Winnie can fetch, every one off. The
operator turns a feed on in `<state-dir>/feeds.toml` or on the console's Feeds screen;
`[feeds] catalog` points at another catalog. How feeds are fetched, stored and shown is in
[operations.md](../docs/operations.md#threat-feeds).

Each `[[feed]]` table has:

- `id`: lower-case letters, digits, `_` and `-`, at most 48 characters, unique.
- `name`: up to 120 printable characters, shown on records and in the console.
- `url`: `https`, port 443, no user information, no fragment, and no query string unless
  `allow_query = true`.
- `format`: `lines`, `csv` (with `column`, a number from 0 or a header name with
  `has_header = true`), `json` (with `list_path` and `value_path`, dotted keys) or `jsonl`
  (with `value_path`); for a rule source, `file`, `archive` or `folder` (with `path` in
  place of `url`), and for a `stix` source also `taxii` (a TAXII 2.1 collection's
  `/collections/<id>/objects/` URL).
- `kind`: `address`, `hash` (SHA-256), `domain` or `url`; for a rule source, `sigma`,
  `yara` or `stix`.
- `interval_minutes`: from 5 to 10080. Use the provider's stated download interval.
- `expires_hours`: from 1 to 2160, covering at least two intervals. A feed not refreshed
  within it stops matching and shows as stale.
- `needs_key`: `true` for a feed that takes a key, with `key_header` (the header the key
  goes in) and optionally `key_prefix` (for example `"Bearer "`). The key itself is named
  in `feeds.toml`, never here.
- `terms_url`: the provider's terms page, required for a catalog entry.
- Optional: `attribution` (a credit line the console shows), `allow_empty` (an empty list
  is a valid answer), `max_bytes` and `max_entries` (below the `[feeds]` caps; a rule
  source takes `max_bytes` only), and `redirect_hosts` (catalog only: exact host names one
  redirect may go to, for a provider whose downloads answer with a redirect).

### Rule sources

A rule source brings detection rules as data: Sigma, YARA or STIX files the operator fetches
from a provider with their own key, or keeps in a local folder. The rules stay in
`<state-dir>/rules/` on the sensor; this repository holds only the code that reads them and
the shipped catalog entry, `sigmahq-core` (the public SigmaHQ core rule set, Detection Rule
License 1.1). To add one, put a `[[custom]]` table in `feeds.toml` (or use the Feeds screen)
with a rule kind and format, for example:

```toml
[[custom]]
id = "own-yara"
name = "Our YARA rules"
format = "folder"
path = "/srv/winnie-rules/yara"
kind = "yara"
interval_minutes = 60
needs_key = false
expires_hours = 24
```

Then `python -m agents feeds test own-yara` shows how many files would be kept and why the
rest are left out, without saving anything. The checks on each file are in
[operations.md](../docs/operations.md#rule-sources).

To add an entry, check the provider's current URL, format, key requirement, terms and
download interval, append a `[[feed]]` table, then run `uv run pytest -q tests/test_feeds.py`
(the shipped catalog must load) and `python -m agents feeds test <id>`, which fetches and
parses the feed once without saving it (a keyed feed needs its key named in `feeds.toml`
first). An unknown field or a wrong type refuses the whole catalog.

## Behaviour rules

`detections/behaviours/*.toml` hold rules over a campaign's HTTP request sequence, one kind
over a shell session's commands as well, two kinds over a source's activity across every
service, one over a campaign's authentication attempt times, and two over the files a
campaign's source wrote or deleted; `[behaviours] enabled` and `path`
turn them off or point at other files, and `data_path` names the folder of rule data files
(default `detections/data`). Each `[[rules]]`
entry has `id`, `kind`, `label`, `confidence`, `description`, optional `enabled`,
`sources`, `notes` and `techniques` (ATT&CK technique ids, each once, at most 10, as on an
indicator), and the kind's thresholds:

| Kind | Thresholds | Matches when |
|---|---|---|
| `discovery_then_use` | `min_routes`, `within_seconds` | that many distinct paths were requested within that long of the asset or document that showed them to the source |
| `adaptive_retries` | `min_requests`, `window_seconds`, `min_client_errors`, `min_changes` | within the window: that many requests, that many 4xx answers, and that many errors followed by a changed path, query or method on the same host |
| `object_enumeration` | `min_ids` | that many distinct object ids were asked of one item route |
| `recovery_probing` | `min_steps`, `min_flows` | that many username, recovery, reset or activation flow requests across that many flow kinds |
| `marker_reuse` | `min_hits`, `other_source_only` | a per-source marker served to a source came back in a request (with `other_source_only`, from a different source) |
| `single_probe` | `min_targets`, `max_per_target`, `follow_seconds` | at least `min_targets` targets (destination port, host name, site) each received a single GET that asked to close its connection (`conn_close`) and was the only request on it, and no target received more than `max_per_target`; a probe answered 3xx whose next request to the same host and port, within `follow_seconds`, asks for another path is followed, and neither request counts |
| `path_set` | `paths`, `distinctive`, `min_paths`, `min_distinctive`, `window_seconds` | inside some window of `window_seconds` (1 to 3600), at least `min_paths` distinct paths of `paths` were requested, at least `min_distinctive` of them from `distinctive` (a subset of `paths`); paths match exactly and case-sensitively, one trailing slash is ignored on either side, and the query is not part of the path; at most 1,000 paths and 200 distinctive, each printable ASCII starting with `/`, at most 200 characters, without `?` or `#`; or the paths from a file (see below) |
| `ordered_sequence` | `steps`, `window_seconds`, `interleaved`, `retry_after_405` | the `steps` (2 to 16, each a `path` and one to eight upper-case `methods`) were requested in order on one host name and port, first to last inside `window_seconds` (1 to 300); with `interleaved` (the default), other requests may sit between steps; with `retry_after_405` set to a method, a request of that method for a step's path right after the step's request was answered 405 belongs to the step; paths compare as in `path_set` |
| `service_chain` | `window_seconds`, `min_stages`, `sweep_min_ports`, `enum_min_paths`, `probe_min_requests`, `auth_min_attempts` | one source (an IPv4 address or an IPv6 /64) shows at least `min_stages` of four stages inside some window of `window_seconds` (whole minutes, 60 to 3600) that overlaps the record: `sweep` (that many destination ports, any service), `enumeration` (that many distinct HTTP paths), `probing` (that many HTTP requests with an injection or traversal marker in the path, query or logged body), `authentication` (that many attempts on any service, SSH included) |
| `secret_files` | `kinds`, `min_kinds`, `http_min_kinds`, `window_seconds` | inside some window of `window_seconds` (1 to 3600), at least `min_kinds` kinds of secret file are named in the commands of one SSH session or one Telnet login, or at least `http_min_kinds` are requested in one HTTP campaign; each kind (2 to 32) is a `name` and its `files` (1 to 16 file names or path fragments, printable ASCII, at most 8 parts); see below |
| `paired_loads` | `within_ms`, `min_urls`, `window_seconds` | inside some window of `window_seconds` (1 to 3600), at least `min_urls` (2 to 1000) distinct URLs (host name, port, path and query) were each fetched by two GETs within `within_ms` (1 to 10,000) of each other, both answered 2xx or 3xx |
| `client_mix` | `window_seconds`, `min_families`, `classes` | one source (an IPv4 address or an IPv6 /64) presents at least `min_families` (2 to 16) distinct client families inside some window of `window_seconds` (whole minutes, 60 to 3600) that overlaps the record; a family is the `tool` name, or the `framework` name of a `framework` entry, of an indicator of one of `classes` (default `["framework", "tool"]`) that matched a client string the source sent: an HTTP or SIP user agent, an SSH identification string, or a `client` value; entries with the same name (trimmed, any case) are one family, and strings no entry matches never count |
| `regular_interval` | `min_attempts`, `min_users`, `min_minutes`, `max_median_gap_seconds`, `min_regular_share`, `tolerance_seconds`, `tolerance_ratio` | one campaign (one source, an IPv4 address or an IPv6 /64, on one service inside one campaign window) holds at least `min_attempts` (10 to 4,096) authentication attempts across at least `min_users` (1 to 1,000) user names, from first to last at least `min_minutes` (1 to 1,440) apart; the median gap between consecutive attempts is at most `max_median_gap_seconds`; and at least `min_regular_share` (0.5 to 1) of the gaps, and of the time from the first attempt to the last, are in gaps within the tolerance of the median: the larger of `tolerance_seconds` and `tolerance_ratio` times the median |
| `incrementing_names` | `min_files`, `window_seconds`, `near_spread`, `extensions`, `script_extensions` | inside some window of `window_seconds` (1 to 3600), at least `min_files` (2 to 100) distinct files written (every write counts toward its window; a name written again in it is one file) whose names, compared without case by the part after the last `/`, differ only in their digit values (each run of digits as one marker gives the same shape), in one letter or digit at one position (names of equal length, at most 64 characters), or are short names around one number (at most three letters, one run of 2 to 8 digits, the same extension and digit count) whose numbers lie within `near_spread` (0 to 100,000; 0 turns this off); `extensions` is `any`, `script` (only names whose extension is in `script_extensions`) or `other` (only the rest); `script_extensions` holds 1 to 32 lower-case extensions without the dot, default `php`, `jsp`, `jspx`, `asp`, `aspx`, `ashx`; names over 120 characters or holding an unprintable character are left out |
| `write_then_delete` | `within_seconds`, `max_bytes`, `min_pairs` | at least `min_pairs` (1 to 100) deletes of a name the source wrote (the same full path for FTP and an HTTP PUT, the same S3 bucket and key, or for an HTTP DELETE also a `multipart/form-data` upload whose file name is the path's last segment) at most `within_seconds` (1 to 300) earlier, each write paired with one delete; with `max_bytes` above 0, only writes whose logged size is at most `max_bytes` count |

`recon.toml` ships one rule of each kind. The first five are labelled "agentic
reconnaissance"; `single-get-probes` (`single_probe`, low confidence, `min_targets = 3`,
`max_per_target = 3`, `follow_seconds = 30`) is labelled "probe shape". A match of the
first five also asks the model for a narrative; a `single-get-probes` match does not.

`chain.toml` ships `cross-service-chain` (`service_chain`, medium confidence,
`window_seconds = 600`, `min_stages = 3`, `sweep_min_ports = 3`, `enum_min_paths = 10`,
`probe_min_requests = 2`, `auth_min_attempts = 3`); change the thresholds there. Each count
is exact up to 16 per minute, so a threshold is at most 16. Evidence comes only from TCP
events and UDP events whose source completed a nonce round trip. The probing markers are a
short, coarse list of substrings (`agents/chain.py`), checked as sent and after one
percent-decode. Triage keeps the evidence in `chain_ledger.json` in its state directory:
per source and minute, at most 16 items per stage, for six hours, at most 6,000 sources
and 12,000 source-minutes (about 10 MB), least recently seen sources first out. The match
goes on the source's campaign records whose time overlaps the window, with each stage's
times, count and services, and does not ask the model for a narrative. Campaigns are
triaged at least `window_seconds` after their hour ends (ten minutes by default), so the
evidence after their last event is in.

`chain.toml` also ships `client-family-mix` (`client_mix`, low confidence,
`window_seconds = 600`, `min_families = 3`, `classes = ["framework", "tool"]`). Its label
says it is a hint: one address can be shared by several clients, such as a gateway, a
proxy or a cloud function pool. Research-scanner entries do not count by default: they
name the measurement project that announces itself, not a client tool. The Go HTTP default
(`Go net/http`) and the Go SSH default (`Go SSH library`) are two families, so one Go
program that speaks HTTP and SSH presents both. The families come from the configured
indicator entries (`[indicators]`), so with indicators off the rule matches nothing. The
ledger keeps, per source and minute, at most 16 family and service pairs (a short hash of
the family name with the service), from the same verified events; each distinct client
string is matched against the entries once per run (a cache of at most 4,096 strings).
With this evidence the ledger is at most about 11 MB. The match goes on the source's
campaign records whose time overlaps the window, with each family's name and the services
it was seen on, gives the `behaviour` identity unless a stronger class applies, and does
not ask the model for a narrative.

`interval.toml` ships `regular-interval-guessing` (`regular_interval`, low confidence,
`enabled = true`, `min_attempts = 200`, `min_users = 20`, `min_minutes = 5`,
`max_median_gap_seconds = 2.0`, `min_regular_share = 0.7`, `tolerance_seconds = 0.25`,
`tolerance_ratio = 0.5`); change the thresholds or `enabled` there. Its label names the
pace, machine-regular guessing, and says that Hydra's `-W` and many password guessing
tools send attempts this way; its `sources` link Hydra's option at a release tag. An
attempt is an `auth_attempt` event of any trap (Telnet, FTP, the database traps, Redis,
SMTP, SIP REGISTER with credentials, HTTP and site sign-in forms, S3) or a failed or
successful SSH password attempt on a connection that ran no command. Every trap and the
SSH honeypot write times in milliseconds, so the gaps are measured in milliseconds. Each
campaign keeps the times of its earliest 4,096 attempts (eight bytes each, at most 64 KB
per campaign) and its exact first and last attempt; the attempt count and the user names
(up to 1,000 distinct) are the campaign's own counts. A source faster than about one
attempt a second for an hour is measured on its earliest 4,096 attempts. The median
ignores a few long pauses; the share of time rules out quick bursts separated by long
pauses, whose short gaps are many but cover little of the span. Several parallel
connections whose attempts interleave at drifting offsets give irregular gaps. A run
across the end of a campaign window is judged in each window. UDP events of a SIP source
that has not completed a nonce round trip give an unverified campaign, which no rule is
evaluated on; a REGISTER that answers the trap's digest challenge completes the round
trip, so a digest guesser's attempts are counted. The match lists the service, attempts,
user names, the time from first to last attempt, the median gap, the tolerance and the
percentage of gaps within it; it gives the `behaviour` identity unless a stronger class
applies and does not ask the model for a narrative.

`secrets.toml` ships `secret-file-reads` (`secret_files`, low confidence, `min_kinds = 3`,
`http_min_kinds = 5`, `window_seconds = 600`) with twelve kinds: `/etc/shadow`, `.env` (with
its variants such as `.env.production`, `.env.local`, `.env.bak` and `.env.example`, one
kind), SSH private keys (`id_rsa`, `id_ecdsa` and `id_ed25519` are one kind), `.aws/credentials`,
`.azure/`, `.kube/config`, `.git-credentials`, `.pgpass`, `.my.cnf`, `wp-config.php`,
`web.config` and `appsettings.json`, the list of the hunting query for commands that read
several kinds of credential and secret files in Microsoft's analysis (linked in `sources`).
Its label says credential harvesting scripts and worms read the same files. A file name or
fragment is compared, without case and with backslashes read as slashes, part for part
with the end of a path: `.kube/config` matches `/root/.kube/config` and never
`/root/.kube/config.bak` or `/srv/kube/config`; a fragment ending in `/` names a directory
and matches it and anything under it. In a shell, the texts compared are the arguments of
each command of a line, past wrappers such as `sudo`, plus an option's value after `=` and a
remote copy's path after `:` (`host:~/.kube/config`), at most 256 a line and the first
1,000 lines of a session; `cat /etc/shadow`, `head .env` and `find / -name id_rsa` each
name a kind. SSH commands are placed at their logged time; Telnet lines carry no time of
their own, so a Telnet login is evaluated when its campaign spans at most `window_seconds`.
Over HTTP the texts are the request path as logged and after one percent-decode, and each
query value after one percent-decode, over the campaign's first 300 requests. HTTP takes
more kinds than a shell: ordinary web scanners request `/.env`, `/wp-config.php` and
`/.git-credentials` together every day. The match counts the kinds, gives the `behaviour`
identity unless a stronger class applies and does not ask the model for a narrative.

`pages.toml` ships `paired-page-loads` (`paired_loads`, low confidence, `enabled = false`,
`within_ms = 1000`, `min_urls = 5`, `window_seconds = 600`): the shape of a browser tool that
loads each page twice at the same time, once for its content and once for a screenshot.
Its `sources` link such a tool's browser code at a pinned commit and its `notes` say how
it fetches. Event times are kept to the millisecond. A retry after an error is not a pair:
both answers must be 2xx or 3xx. Browsers, retrying clients, prefetch and scanners running
several templates against the same pages show the same shape, so the rule ships off; set
`enabled = true` in the file to use it. A match gives the `behaviour` identity unless a
stronger class applies and does not ask the model for a narrative.

`files.toml` ships three rules over the files and objects a campaign's source wrote or
deleted: HTTP uploads (a PUT with a body, a `multipart/form-data` file part) and DELETEs,
FTP `STOR`, `APPE`, `STOU` and `DELE`, S3 `PutObject`, `CompleteMultipartUpload` and
`DeleteObject`, at most 300 per campaign. `incrementing-script-names`
(`incrementing_names`, medium confidence, `min_files = 3`, `window_seconds = 600`,
`near_spread = 100`, `extensions = "script"`) and `incrementing-file-names` (the same, low
confidence, `extensions = "other"`) split the incrementing shapes by extension: backup
tools and cameras number their files too, and that label says so. `write-then-delete`
(`write_then_delete`, low confidence, `within_seconds = 2`, `max_bytes = 1024`,
`min_pairs = 1`) is a storage write-permission test. Their `sources` and `notes` cite the
Google Threat Intelligence Group and Mandiant report on incrementing web-shell names and a
test blob written and deleted in about 330 to 400 ms. A match lists up to eight of the
file names it counted, gives the `behaviour` identity and does not ask the model for a
narrative. The rules read one campaign (one source, one service, one hour), so a burst
that crosses the hour counts in two campaigns.

A `path_set` rule can take its paths from a file in the data folder instead of `paths`:
`paths_file` (a file name, or a relative path inside the data folder), `paths_url` (the
https raw URL it is fetched from, pinned to a commit), `paths_sha256` (the file's SHA-256)
and `distinctive_sha256` (the SHA-256 of each distinctive path's text, in place of
`distinctive`). The file format: printable ASCII lines ending in LF; a line starting with
`#` is a comment; every other line is one path starting with `/`, as `paths` takes it; no
blank lines; at most 256 KB and 2,000 lines. `python -m agents wordlists fetch` downloads
each pinned file into the data folder and `python -m agents wordlists verify` checks them
([docs/operations.md](../docs/operations.md#rule-wordlists)). At load the file is checked
against `paths_sha256` and each distinctive digest must name one of its paths. A rule whose
file is missing, over a cap, malformed or mismatched is inactive: it is logged once per
process with the file and the reason, `python -m agents behaviours --validate` lists it
(with the reason and the file's own `enabled`), and every other rule loads. Over a log,
`python -m agents behaviours` also reports the shipped rules turned off by choice
(`rules_off_by_choice`) and a refused choices file (`rule_choices_error`); the report's
fields are listed in [docs/operations.md](../docs/operations.md#behaviour-report).

`artex.toml` ships two rules. `artex-api-wordlist` (`path_set`, medium confidence, `min_paths = 40`,
`min_distinctive = 5`, `window_seconds = 600`) reads the ARTEX api-recon wordlist,
`detections/data/artex-api-wordlist.txt`: one file of 1,794 bytes holding 126 paths, fetched
from `https://raw.githubusercontent.com/BaaRai/ARTEX/becc47a58fa8859274a9fcd5cd9e599173f5445b/skills/api-recon/wordlists/api.txt`.
The wordlist is licensed AGPL-3.0; it is not part of this repository and is not
redistributed by it, and the rule is inactive until `python -m agents wordlists fetch` has
run. Its 10 distinctive paths, the certificate, enrolment, edge, peer and renewal routes,
appear in none of SecLists' Discovery/Web-Content API lists, `common.txt` or
`quickhits.txt` (as a whole path or as the part after the API version prefix),
nuclei-templates or Nmap's `http-enum` fingerprints, and name no common framework route.
Its `sources` link the wordlist at a pinned commit and its `notes` say what the distinctive
paths were compared against. The match is labelled with the wordlist's name, gives the
record the `behaviour` identity and does not ask the model for a narrative. It also ships `artex-fingerprint-sequence` (`ordered_sequence`, low
confidence, `window_seconds = 5`, `interleaved = true`, `retry_after_405 = "GET"`): a GET
of `/`, then HEAD of `/login`, `/signup`, `/app` and `/docs`, the order of ARTEX's
task-start target fingerprint, with its `notes` giving the timeouts, the 405 fallback and
the settings that turn the probes on. Its label says the sequence is short and that other
clients may send it. Any rule may carry `sources` (up to five https links) and `notes` (up to
1,000 characters).

`hexstrike.toml` ships `hexstrike-directory-check` (`ordered_sequence`, low confidence,
`window_seconds = 30`, `interleaved = true`): HEAD of `/admin`, `/login`, `/api`,
`/wp-admin`, `/phpmyadmin` and `/robots.txt` in that order, the fallback directory check of
HexStrike's server, which gives each request a five-second timeout and follows redirects
with HEAD. Its label says the paths are common and other clients may send the sequence.
The match gives the record the `behaviour` identity and does not ask the model for a
narrative.

Indicator and behaviour matches appear on the triage record, in the digest and in the
console, and playbooks can use them (`behaviours_any`, `indicator_confidence_at_least`; see
[docs/playbooks.md](../docs/playbooks.md#conditions)). They never change a record's
judgement and never put a source in `blocklist-candidates.csv`. The shipped entries and
rules, with an example record, are in [docs/web-deception.md](../docs/web-deception.md).
The console's Records screen filters by framework, technique, behaviour and indicator
from its Signals row ([docs/operations.md](../docs/operations.md#records)).

## Published sources

The [indicator lists](indicators/) and [behavior rules](behaviours/)
keep source references, matching conditions and confidence labels alongside the rules.

ARTEX is one example in that library. Its [client indicators](indicators/agentic-frameworks.toml)
and [request-pattern rules](behaviours/artex.toml) draw on these sources:

- [Microsoft analysis](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/): user-agent strings and observed behavior.
- [Wiz field observations](https://www.wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors): client strings, reconnaissance paths and use of discovered routes.
- [API wordlist source](https://github.com/BaaRai/ARTEX/blob/becc47a58fa8859274a9fcd5cd9e599173f5445b/skills/api-recon/wordlists/api.txt): the paths used by the path-set rule, pinned to the reviewed commit. The file is AGPL-3.0 and is fetched at install with `python -m agents wordlists fetch`; the rule is inactive until then.
- [Google Threat Intelligence Group and Mandiant report](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks): short-lived web shells with "ephemeral, somewhat-incremental file names" and a tiny test blob written and deleted in about 330 to 400 ms, the shapes of the [file rules](behaviours/files.toml).
- [Request sequence source](https://github.com/BaaRai/ARTEX/blob/becc47a58fa8859274a9fcd5cd9e599173f5445b/server/target_fingerprint.go): the optional GET/HEAD fingerprint sequence, pinned to the reviewed commit.
- [Datadog Security Labs report](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/): user agents the agents chose at run time and placeholder S3 object keys requested before guessing.
- [Google Threat Intelligence report](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks): the `artex-probe-` file names written during access probing.
- [Wiz intent ID analysis](https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn): `artex-verify` user agents carrying an intent number.

HexStrike and CyberStrikeAI are further examples, in the same
[indicator file](indicators/agentic-frameworks.toml) and in
[hexstrike.toml](behaviours/hexstrike.toml):

- [HexStrike server source](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py): the HTTP framework and browser agent user agents, the generated exploit template's user agent, the reflected XSS test marker and the HEAD directory check sequence, pinned to the reviewed commit.
- [CyberStrikeAI web shell client source](https://github.com/Sycun/CyberStrikeAI/tree/b089077058c49ebeb0485fe875bbfe5107d70987/internal/handler): the web shell client's user agent and its form-encoded OS probe command, pinned to a commit of a maintained copy of the project.

The [secret-file rule](behaviours/secrets.toml) takes its list of secret files
from the hunting query for commands that read several kinds of credential and secret files
in the Microsoft analysis above. The [paired page loads rule](behaviours/pages.toml),
off by default, follows the [PentAGI browser tool](https://github.com/vxcontrol/pentagi/blob/cffed9485aa1cca70762cd08a57ac62a80406258/backend/pkg/tools/browser.go),
which fetches each page's content and its screenshot at the same time.

These sources inform the patterns; Winnie defines the matching thresholds and confidence
labels. Client strings can be changed or copied, and other tools can send the same requests.
A match does not confirm ARTEX, HexStrike, CyberStrikeAI, an AI agent, or the identity of
the operator.

The [regular-interval rule](behaviours/interval.toml) names a pace, not a tool:
many authentication attempts across many user names at a steady short gap from one source
on one service. [Hydra's `-W` option](https://github.com/vanhauser-thc/thc-hydra/blob/v9.5/hydra.c#L534),
the wait between connects per task, is one way a password guessing tool produces it.

## Promoting a draft

Before promoting a draft:
1. Check the indicator is not shared infrastructure (CDN, cloud NAT, a scanner you rely on).
2. Test the Sigma rule against a day of normal logs for false positives.
3. Move it out of `pending/` yourself, or approve the `publish_detection` action a playbook
   queued for it (`python -m agents approve <id>`), which moves the draft to
   `detections/approved/`. Nothing moves a draft without one of those two steps.

See [docs/architecture.md](../docs/architecture.md#detect) and
[docs/playbooks.md](../docs/playbooks.md#approval-workflow).
