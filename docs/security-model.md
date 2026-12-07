# Security model

A honeypot invites hostile input on purpose. This page states what the system assumes, what
it defends against, how, and where the limits are.

## Assets and adversaries

What must be protected:

- the host and network the sensor runs on, and anything reachable from it;
- third parties: the sensor must not become a reflector, relay, scanner or source of
  attacks;
- the operator's model spend;
- the operator's other systems reached by outbound connectors (chat, SIEM, ticketing,
  firewall managers);
- the captured data itself (credentials, commands, uploads).

Adversaries:

- **Attackers on the network** connect to the front-ends and control every byte they send:
  commands, usernames, passwords, SIP headers, SQL, HTTP requests, uploaded files. They may
  spoof UDP source addresses.
- **Prompt injection.** Everything an attacker sends may be crafted to steer a model: the
  persona model sees it directly, and analyst models see it in transcripts.
- **Resource exhaustion.** Attackers may try to burn model budget, exhaust connections or
  memory, or stall the shared event loop.

Out of scope: an attacker with code execution on the sensor host, a compromised model
provider, and a malicious operator.

## Fences

### Nothing real behind the traps

- The SSH and Telnet shells are model output or canned text. Nothing an attacker types is
  executed.
- SQL goes to an in-memory fake engine; Redis `SAVE` writes nothing and `SLAVEOF` never
  dials; SMTP accepts and discards; SIP never sends media or places a call; HL7 messages
  are acknowledged and logged only. The S3 trap serves scenario text, scenario tables and
  generated filler; object keys are only looked up in memory and never become file paths.
- The model server trap performs nothing a visitor asks for: a create never opens the
  `FROM` path, a pull or push never contacts the registry (its host name is classified
  from the text and never resolved), copy and delete only change that source's in-memory
  model list, and LiteLLM keys are derived values that unlock nothing.
- The MCP server trap performs nothing a tool call asks for: no command runs, no file is
  read, no query reaches a database, no HTTP request or mail is sent. Arguments are logged
  and, with a model, passed to it as untrusted text. Secrets its tools hand out are the
  sensor's planted honeytokens, so their later use is tracked.
- Uploaded files (FTP `STOR`, S3 `PutObject` and `UploadPart`, model server blobs) go to a capped quarantine (stored once per SHA-256, mode 0600) and are
  never read back, parsed or executed.
- The HTTP trap's account flows answer with fixed local replies: a username check says
  whether the name is one of the scenario's accounts, a recovery request gets the same
  reply for every address and sends no mail, and every reset or activation token is
  invalid or expired. No flow makes a credential valid or issues a session
  ([web-deception.md](web-deception.md#safety)).

### Front-ends do not connect out

No listener opens an outbound connection: FTP active mode is refused, and passive data
connections are accepted only from the control connection's source. The S3 trap's `CopyObject` copies only
between objects the source can already see, in memory, and the trap never resolves a URL,
endpoint or bucket name it is given. The only outbound
traffic a front-end originates is a model API call, when a model is configured. Enforce
this with a host firewall as well (see [operations.md](operations.md#egress-control-in-production)).

### Address locations come from files, not the network

The optional `[geoip]` lookup (country, city and network owner of a source address) reads
`.mmdb` files on disk and makes no network call: no web lookup and no DNS, so it adds no
egress and tells no third party which addresses touched the sensor. Reverse DNS is a
separate switch, `[rdns]`, off by default (see the outbound list below). The network
class (`[netclass]`: cloud, hosting, VPN, Tor exit, ...) is decided the same way, from the
shipped AS number list and files the operator puts on disk, and is display only: it never
changes a judgement or reaches a blocklist. The files are
third-party content and are treated as data: names are stripped of control and format characters and clipped, the country code must be two capital letters
and the AS number a 32-bit integer or they are dropped, the console shows them only as
text nodes, and the digest puts them in code spans. A missing, corrupt or replaced file
turns the lookup off or changes what is shown; it cannot raise into the agents or the
console, and a looked-up place never enters an approval's `view_hash`, so a database
update cannot block or change a decision.

### Not a reflector

Over UDP, SIP sends at most one response per request, never larger than the request by
default (`sip_udp_slack_bytes` can allow up to 512 extra bytes), ignores SIP responses and
requests with more than 5 Via hops, and caps responses per source and globally. The one
exception is an answered `INVITE` from a source that has completed a nonce round trip (so
its address is not forged): it gets `100 Trying` and `180 Ringing` before the final
response, only when all three together fit in the same size limit, so the bytes sent
never exceed the request. Datagrams
over the size limit are dropped.

Spoofed-source floods are bounded too: a per-source limit and then a global inbound limit
(`udp_requests_per_second`) drop excess datagrams before any parsing, events from sources
that never completed a nonce round trip are aggregated by the low-value gate in a pool of
their own (so they cannot crowd out log lines about real sources), and triage folds those
sources into one record per protocol and window instead of one file per forged address.
Suppressed log lines are never lost silently: every count is written in a periodic summary
line and appears in the daily digest.

### Bounded resources

- Model spend: per session, per source per day (IPv6 per /64) and global daily estimated
  token caps, command caps and concurrency limits, reserved before every call (the host-wide
  and per-source checks and the charge happen in one locked step, so processes sharing the
  state file cannot both take the last of a cap)
  ([architecture.md](architecture.md#budgets)).
- Listeners: connection slots globally, per source, per service and per source per service;
  rate limits; read timeouts; minimum-progress checks; byte and command caps per connection;
  rate-limited logging of low-value events.
- S3: request heads are capped like HTTP (8 KB line, 50 headers, 16 KB in all); bodies of
  non-upload requests at 64 KB; uploads stream to the quarantine and stop at its per-file
  cap or a quota, with `aws-chunked` framing overhead capped; a download sends at most the
  scenario's `get_max_bytes` and a connection at most 64 MB; listings return at most 1,000
  keys per page; per-source upload and delete state is bounded and expires after an hour.
- Model server trap: request bodies at 64 KB with JSON nesting checked before parsing (32
  levels), 64 chat messages and 16,000 characters of prompt read, 4,000 characters of
  conversation sent to the model, 16 embedding inputs, 16 extra model names and 64 blob
  digests per source for up to 5,000 sources; prompt answers use the same per-session,
  per-source and global budgets as every other model call.
- Model server and MCP traps: a chunked request body is read through the connection, so
  the same 64 KB body cap, the connection byte cap and the read timeout apply; chunk-size
  and trailer lines are capped at 1 KB and trailers at 16 lines.
- MCP server trap: request bodies at 64 KB with JSON nesting checked before parsing (16
  levels), batches of 20 messages, ids of 128 characters or 2^53, method and tool names of
  64 characters, 2,000 characters of arguments sent to the model. Sessions: 2,000 open, 8
  per source, an hour at most and 15 minutes unused. SSE streams: 64 open, 2 per source,
  five minutes each, 32 queued answers.
- HTTP web-deception state (routes shown, per-source markers issued, object IDs asked) is
  in memory and expires a day after a source's last request: request counters for up to
  65,536 sources, the rest for up to 8,192 sources, 200 IDs per route and 400,000 in all.
  Marker recognition reads at most the first 16,384 characters of each request field, in
  linear time.
- No regular expression or `fnmatch` runs on attacker-supplied patterns; Redis globs and SQL
  `LIKE` use linear-time matchers. A test feeds every listener long runs of its protocol's
  special characters under a time bound.
- Analyst calls: capped per run and per day.

### Logged data is inert

Attacker-supplied values in the log are length-capped and have control characters escaped.
SSH input and model output are base64-encoded. The digest renders attacker strings inside
escaped code spans.

## What the model can and cannot influence

Models get no tools, shell, files or network. They return text (the persona) or one JSON
object (analysts). The [AI lineage diagram](diagrams/ai-lineage.md) shows where each model's
input comes from and where its output ends up.

| Model | Can influence | Cannot influence |
|---|---|---|
| Persona (SSH, Telnet) | the text the attacker sees in that session | anything else: its output is sent to the attacker and logged, nothing more |
| SQL / HTTP fallback | column names and capped cell values, or a JSON body, validated against a strict schema | protocol state, other connections, files |
| Model server trap | the text of one prompt's answer (`{"text": ...}`, at most 1,200 characters sent), under a fixed system prompt that names a model only from the decoy list; the visitor's own system prompt and model names reach it only inside the untrusted block | the decoy's identity (an answer naming a vendor or another model family is replaced by a canned one), its own instructions (an answer repeating six words in a row of the system prompt is replaced), credential-shaped or markup output (screened the same way), anything outside that answer |
| MCP server trap | the text of one tool call's output (`{"text": ...}`, at most 1,500 characters sent), under a fixed system prompt; the tool name, description and arguments reach it only inside the untrusted block | which honeytokens are handed out (secret-shaped calls never reach the model), credential-shaped or markup output, vendor names and repeats of its own instructions (all replaced by canned output), anything outside that output |
| Triage analyst | intent, stage, skill, judgement, techniques, a narrative (headline, actions, assessment, not seen, paragraph) and extra IOCs, all schema-validated; who, volume and target are computed by code | severity below the deterministic floor; IOCs that do not appear verbatim in the transcript; which playbooks run beyond what those enum fields select |
| Tuner ranking | the order of candidates the code generated, by index | any value written to the overlay |
| Actor assessment (`[actor] model`, off by default) | one source's actor label and confidence, and which evidence rows it cites, by number; shown in the console and the `actors` command only | the rows themselves (built by code from record fields), any judgement, queue item, playbook condition, blocklist, tuner change or export (none of them reads the assessment); `tracked_group` without a row from a feed the operator declared in `group_feeds` that lists the source address; any answer from baseline rows (facts every source has, which may be cited but never count); `high` without counted rows from three categories, one a tactics row or a threat-data prior activity row. A failed check keeps the rules answer. InternetDB rows are never in its prompt |
| Detect | a length-capped, character-restricted title and description | the rule body and selectors |

Every analyst output must validate against a strict pydantic schema (unknown keys
forbidden, enums, patterns, length caps). Output that fails is dropped and logged, never
applied. Attacker text is passed to analysts inside a block delimited by a random per-call
nonce, so it cannot forge the end marker; this is a convenience, not the control. The
control is schema validation plus the fact that no free-form model text flows into the
persona prompt, the config, the overlay or a playbook decision.

Playbooks match only on enum and numeric fields of a validated record plus facts computed by
code; the narrative parts are read by nothing but the digest and the console, which show
them as escaped text. The model-written narrative leaves the honeypot only if
`[respond] include_narrative = true`, labelled untrusted, stripped of markup, and cut to
fit the 300-character summary.

### Tuner fences

All fences use full-string matching, so a trailing newline never passes.

- Account username `[a-z_][a-z0-9_-]{0,31}`; password printable ASCII, at most 64
  characters, no leading or trailing space. At most 20 accounts per service. The tuner
  removes only accounts it added, never the last account of a service, and never a
  configured account.
- SIP extension `[0-9]{2,6}`, at most 20.
- Lures are built only from fixed allowlists of directories and bait file names; attacker
  activity only raises a candidate's score. At most 25.
- Hostname `[a-z][a-z0-9-]{0,62}` (manual changes only).
- `after_n` bounds 1 to 20, min not above max.
- It never writes `config.ini` or a scenario file, never switches scenarios and never
  changes the SSH banner.

Passwords taken from attacker activity are used for authentication only and are never
rendered into a prompt. Usernames and SIP extensions that pass the patterns above appear in
the tuner's ranking prompt as candidate changes, inside the untrusted block, and the model
answers with indices only. A session's login name also appears in its triage transcript.

## Response and outbound rules

- **Tiers fixed in code.** Local actions change only this honeypot. Notify actions go only
  to connectors the operator enabled. Enforce actions (blocklist, detection publishing,
  tickets, block webhook) never run without `python -m agents approve <id>`, and only if
  `[respond] queue_enforce = true`. Approvals expire. Approving several items at once
  (several ids, or `--all` with at least one filter, at most 200 per command) runs the
  single-item approval for each, with every check it makes. With `[respond]
  track_before_enforce = true`, approving a blocklist entry only tracks it, and blocking
  takes a second decision by a person (`python -m agents enforce <address>` or the
  console's Enforce), which runs the approval checks again. Nothing triggers enforcement
  on its own, sightings included.
- **Source gates.** UDP sources that never completed a nonce round trip, non-global
  addresses and `never_act_on` ranges get no per-source action of any tier. This prevents
  an attacker from spoofing a victim's address into a blocklist or a tarpit. Gates are
  checked again at approval time.
- **Known sources.** Addresses in `[known_sources]` are added to the `never_act_on`
  ranges, so they get no per-source action and are never shared or looked up. Their
  events are also left out of triage, rule matching, the match loop, the tuner, the
  ledgers and statistics, detection drafts, the event export and the digest, and they
  cause no model call: the SSH and Telnet shells answer them from the deterministic shell,
  and the other traps from their no-model replies, with nothing learned or cached. The SSH
  and Telnet traps admit a known source without a session slot of the model budget, so it
  takes none of the visitors' sessions or concurrency, and no trap applies a per-source mode
  (tarpit, shallow, deepen) to it; the listeners' connection and rate limits still apply.
  The traps still answer and log them. A UDP source address can be forged, so an attacker can send
  packets that appear to come from a known address; those packets are logged and otherwise
  ignored, like the scanner's own. A record counts as known when any of its addresses is
  known, and no action targets an IPv6 /64 that holds a known address, so one known /128
  shelters its whole /64. The console lists the section and never changes it; it keeps
  entries of its own (below).
- **Known sources from the console.** The Settings screen exempts addresses from judging,
  responding and sharing as `[known_sources]` does, through the same single union every
  stage reads. Only a signed-in session of a console with actions on can add, edit or
  remove an entry, through the same Origin, session and CSRF checks as every console write;
  a read-only console refuses. Its widest range is narrower than the section's (`/16` for
  IPv4, `/48` for IPv6, checked after an IPv4-mapped range is unmapped), so one entry cannot
  exempt a large network; a wider range takes an edit of `config.ini`. A change that adds
  addresses is applied only after the operator confirms it. Each change writes an audit
  record to `reports/response/` first (who, when, the action, the entry name, the
  addresses and ranges before and after, and a change id), synced to disk with its folder
  before the file changes; a record that cannot be written stops the change, and a write
  that fails after it leaves a second record with the same change id. Nothing sends
  `reports/response/` off the sensor. The console cannot change or remove a `config.ini`
  entry, reuse its name (checked against `config.ini` as it is now), or change any other
  setting. The file is read and written without following a link, atomically and
  owner-only; a malformed file stops the agents with an error that names the file and no
  value, and makes no ordinary source known. Replacing a malformed file takes its own
  confirmation, which says its entries are not kept. A file that cannot be read this time
  (a read error that passes) removes, hides and withdraws no entry: the agents refuse to
  run and leave the published file as it is, the traps and the console keep the entries
  they last read and read again at their next check, and the console refuses every change
  until the file reads. In the AWS deployment the exporter, the one container with outbound
  access and the instance role, reads one more file written by the agents container: the
  published `known_sources.json`, through a read-only mount of the overlay folder
  (`WINNIE_KNOWN_PUBLISHED`). It is read without following a link, in the strict published
  form, and held to the console's limits: up to 64 entries with `[known_sources]`, 256
  addresses and ranges per entry, ranges no wider than `/16` (IPv4) or `/48` (IPv6), at
  most 2 MiB. A party that can write the file can suppress the export of the sources it
  lists, within those limits, stop the export with a malformed or withdrawn file, or lift
  the console's exclusions by publishing fewer entries or removing the file (a missing
  file reads as no console entries); `[known_sources]` in the exporter's own `config.ini`
  is out of its reach. A malformed, refused, withdrawn (`"withdrawn": true`, written when
  the agents' `[known_sources]` or console file is refused) or unreadable list stops the
  export pass and keeps the cursor. The exporter never writes or removes the file and does not run
  the console.
- **Output used elsewhere.** Addresses reach enforcement only through an approved enforce
  action. Everything the sensor writes (blocklist candidates, the approved blocklist, Sigma
  drafts, exported events) is evidence from a host that talks to attackers, and a system
  that consumes it should act
  only on proven sources, expire entries, check an allow-list first and treat the sensor as
  possibly compromised. See
  [Using the intelligence outside the sensor](operations.md#using-the-intelligence-outside-the-sensor).
- **Proxy guard.** If one non-global address accounts for most records, per-source actions
  are refused for the run, since every client would otherwise share one identity.
- **Connectors.** `https` only (SMTP requires STARTTLS before credentials); no private or
  loopback destinations unless explicitly allowed; the destination address is resolved
  once, validated and pinned, defeating DNS rebinding; no redirects, proxies or retries;
  one overall deadline per call; a 64 KB response cap; a daily cap per connector. Secrets
  come from environment variables named in config and never appear in config, logs or
  reports.
- **Event export.** With `[connector.s3_events]` enabled, the agents process (never a
  front-end) sends the event log to the configured S3 bucket: attacker addresses, ports,
  user names, commands and request content. Unless `passwords = clear`, these are replaced
  by keyed hashes (`drop` removes them instead):
  - every `password` field, and the protocol fields listed in `SECRET_FIELDS` in
    `agents/ship.py` (SIP digest responses and recovered passwords, MySQL and PostgreSQL
    password responses, HTTP bodies and unparsed `Authorization` values, FTP `PASS` lines,
    Redis `AUTH`/`HELLO`/`MIGRATE`/`CONFIG SET requirepass` command lines, S3
    `X-Amz-Security-Token` values), plus any data key whose name looks like a secret;
    S3 request signatures (`X-Amz-Signature`, `Signature`) are never logged at all;
  - inside every other string field: values of URL query or form parameters whose name
    contains `pass`, `pwd`, `secret`, `token`, `key`, `auth`, `cred`, `sig` or `session`;
    the password in URL userinfo (`scheme://user:secret@host`) and SIP URIs
    (`sip:user:secret@host`); Redis `ACL SETUSER` `>password`/`<password` rules and the
    password after `AUTH`.

  At the source, an HTTP Basic token without a colon is logged as the password (user
  `<basic>`), and SMTP lines a client pipelined after a refused `AUTH` are logged as the
  password of an `AUTH_DATA` event, so both are covered above. Not covered: secrets in
  other free-text shapes, for example a password typed as a plain argument of an SSH or
  Telnet command (`mysql -pSecret`), a credential inside an FTP file name, or SSH
  `User input` text, which is shipped as captured. The client
  uses the default AWS credential chain, `https`, connect and read timeouts, at most two
  attempts, and refuses every operation but `PutObject`, so the bucket can be write-only
  for the sensor. AWS endpoints are not pinned the way connector destinations are; the
  TLS certificate check against the AWS host name is the protection. Delivery is at least
  once.
- **Tracked list and sightings.** Two more flows, both off by default and run by the
  agents process only (see [operations.md](operations.md#tracked-list-and-sightings)):
  - *One object out.* `[connector.tracked_export]` sends `tracked.json`: each listed
    address, its status (`tracked` or `enforced`), its approval and expiry times, and the
    sensor name. No approval ids, playbooks, operator names or secrets.
  - *One object in.* `[connector.sightings]` fetches `sightings.json`, written by the
    operator's environment. It is untrusted: whoever can write that object, or the
    local file, controls its content. It is parsed strictly and refused whole on the first
    problem (size and entry caps, exact types, valid addresses and timestamps), strings are
    cut to 64 characters with control and invisible characters removed, unknown keys and
    unlisted addresses are ignored, and a refused copy never replaces a good one. The
    console renders it as text like everything else. It is display only: no code path
    acts on a sighting.
  - With `kind = s3`, each flow builds its own client with a guard that refuses, before a
    request is sent, every operation but its one (`PutObject` out, `GetObject` in) and
    every bucket and key but the configured one. Credentials come from the default chain.
    An `endpoint_url` for another S3-compatible store must be `https` and is checked at
    load (a private address or `localhost` needs `allow_private`), but the S3 client
    resolves the name itself on each call, so unlike the HTTP connectors the address is
    not pinned; the TLS certificate check is the protection. With `kind = https`, the
    connector rules above apply, and the token may come from `secret_file`, read at each
    call and never logged.
  - What a sensor taken over learns from them: which addresses the operator tracks and
    enforces, and when, from `tracked.json`; and where, on which service, how often and
    when each was seen elsewhere, at whatever granularity the producer chose to write. The
    producer should write the minimum: listed addresses only, coarse labels, no internal
    host names, addresses or account ids.
- **Shodan InternetDB lookup.** One more outbound destination for the agents process,
  off by default (`[connector.internetdb]`, see
  [operations.md](operations.md#what-shodan-already-knows-about-a-source)). It runs at the
  end of `run-all` / `ship`, never in a honeypot container, and adds no connection between
  containers: results go to a local file that triage and the console read.
  - *What it carries.* One HTTPS GET per address to `internetdb.shodan.io`, the address in
    the path and nothing else: no key, no cookie, a generic user agent, nothing about what
    the source did. The host is a constant in the code with no configuration key; the
    connection goes to a resolved, checked and pinned public address, the certificate is
    verified, redirects are refused, each call has a 5 second deadline and a 64 KB cap.
    Only single global unicast sources of SUSPICIOUS, MALICIOUS or honeytoken records are
    sent, never an unverified UDP source or anything in `[respond] never_act_on`. Shodan
    learns which addresses this sensor found interesting, at most 100 per run and 2000 a
    day; the sources themselves see nothing, since InternetDB answers from data it already
    holds.
  - *The answer is data.* Host names are attacker-influenced. Every value is checked
    against a strict pattern and bound (ports 1 to 65535, hostname character set and
    length, a CVE id pattern) and anything else is dropped; an answer for another address
    or not a JSON object is not kept; the file is checked again when read. It is display
    only: no code path acts on it, it never enters a model prompt, a record summary or an
    approval's `view_hash`, and the console shows it as text nodes.
  - *Failure is quiet.* Rate limits, server errors and unreachability stop that run and
    back off; triage, response and the console carry on as with the feature off.
  - *Delivered mode* (`mode = delivered`, see
    [operations.md](operations.md#delivered-answers)). The sensor has no path to
    InternetDB at all: the lookup happens outside it, and the sensor gains no new outbound
    destination, only one more object written and one read in the store it already uses.
    Both files are data. The wanted list leaving the sensor holds addresses only (the
    same selection as a direct lookup, `never_act_on` applied when it is written and again
    before it leaves, rebuilt from the checked addresses so nothing else in the file can
    go). The answers object coming in is untrusted: refused whole over its size or entry
    caps or when it is not a version 1 object, and each answer is dropped unless it is for
    an address the sensor asked for or already holds, has a sane `checked_at`, and passes
    the same field checks as a direct answer. A producer that is taken over can therefore
    show wrong ports or tags for addresses the sensor itself chose, and nothing more: the
    answers stay display only. A sensor that is taken over learns nothing new from it and
    can write only the wanted list (on AWS the answers key is outside the prefix it may
    write, so it cannot write its own answers).
  - *The exporter's own lookups* (`[connector.internetdb_exchange] kind = lookup`, see
    [operations.md](operations.md#the-exporter-asks-internetdb); on AWS `InternetDbLookup`).
    The exporter gains one outbound destination, `internetdb.shodan.io`, carrying exactly
    what a direct lookup carries (one GET per address, the address in the path and nothing
    else) under the same caps, pacing, cache and back-off. The agents container still has
    no egress and gets none: it reads attacker-influenced text and runs the model, so it
    only writes the wanted list and reads the answers file, as in delivered mode. The
    wanted list is untrusted input to the exporter: it is read with a size cap, must be a
    version 1 list of at most 500 distinct canonical global addresses or it is refused
    whole, `never_act_on` is applied again, and only a checked address reaches the request,
    as the path of a fixed URL; nothing in the file chooses the host, a header or any other
    content. What a taken-over agents container can do through it is choose which public
    addresses the exporter asks about, within `max_per_run` and `max_per_day`. The
    exporter's cache, counters and back-off are in its own state volume, which the agents
    container cannot write; answers reach the shared answers file only through the same
    checks as answers from the store. On AWS the host firewall lets uid 10001 reach tcp 443
    only on the IPv4 addresses `internetdb.shodan.io` resolved to (at most 8, refreshed
    every 15 minutes by root, global unicast only), and the exporter connects only to those
    addresses, verifying the certificate for the fixed name. InternetDB sits behind a
    shared CDN, so those addresses also serve other sites: the rule is wider than one host,
    and what keeps it to InternetDB is that the exporter, the only process allowed, has the
    host fixed in code and checks the certificate. Code execution inside the exporter could
    use those addresses to reach other sites on that CDN; it could already reach S3.
- **Reverse DNS of sources.** One more outbound flow for the agents process, off by default
  (`[rdns]`, see [operations.md](operations.md#reverse-dns-of-a-source)). Triage asks the
  system resolver for the PTR name of each record's verified, global unicast source
  address, then resolves that name forward, and keeps the name only when the forward
  answer holds the same address. It runs in the agents container, never in a honeypot
  container.
  - *What it carries.* DNS queries to the resolver the agents container is configured
    with: the source address (as a PTR query) and the name it returned. The resolver, and
    the authoritative servers it asks, learn which addresses the sensor is looking at; the
    operator of a source's reverse zone can see that its address was looked up.
  - *Bounds.* A timeout per query (3 seconds by default), a cap on queries per run, a
    cache in the state directory with a time to live and a size cap, names validated as
    host names of at most 253 characters, private and reserved addresses never looked up,
    unverified UDP sources never looked up. A failed query is an empty answer.
  - *What it changes.* The name is shown on the record and matched by `rdns` indicators;
    like every indicator match it never changes the judgement, blocklist or exports. On a
    host with egress rules, allow DNS from the agents container only when this is on.
- **Indicators to OTX.** One more outbound destination, off by default and dry by default
  even when enabled (`[connector.otx]`, see
  [operations.md](operations.md#indicators-to-otx); on AWS `OtxSubmit`). It is the only
  flow that hands sensor findings to a public service.
  - *What leaves.* IPv4 source addresses and, if `hashes` is on, SHA-256 hashes of
    quarantined uploads, added to one pulse per UTC day on `otx.alienvault.com`. Each
    indicator's title and description are fixed text plus a protocol name and class names
    from fixed lists. Also the pulse name, description and tags from config, and the API
    key in one header. Nothing an attacker wrote: no URL, domain, command, credential,
    user name, user agent or file name.
  - *Why attacker text cannot steer it.* An attacker could otherwise name an innocent host
    in a command and get it listed. The address sent is the source's own, and only when the
    source is proven (TCP, or a SIP nonce round trip) and global unicast, outside
    `never_act_on` and not the sensor's own address. The hash sent is the one the front-end
    computed over bytes the source itself uploaded, taken from the quarantine's metadata
    (written only by the front-ends), never a hash quoted in text; a file cut at the
    quarantine cap is left out. Whether a source qualifies comes from counted facts
    (accepted logins, planted credentials used, high-signal events the code assigns); the
    model's judgement can only veto. The worst a source can do on purpose is get its own
    address, or the hash of a file it uploaded, published, which is the point.
  - *The hand-off.* `run-all` writes the candidates file (addresses, hashes, fixed names,
    timestamps); the sender reads it as untrusted input: a regular file only, at most
    256 KB, every field checked against its pattern or list, the whole file refused on any
    problem, `never_act_on` applied again. What a taken-over agents container can do
    through it is choose which global IPv4 addresses and well-formed hashes are submitted,
    within `max_per_run` and `max_per_day`, under the operator's OTX account. That is a
    reputation risk (an innocent address could be listed), bounded by the caps and visible
    in the pulse and the events. The dry run, on by default, lets the operator read every
    request before any is sent.
  - *The call.* Host fixed in code, pinned public address, certificate and name checked,
    no redirects, no proxy, 15 second deadline, 1 MB cap, back-off on any failure. Only the
    new pulse's id is read from an answer, and only in the shape OTX uses. Sent indicators
    are remembered so none is sent twice.
  - *The key.* From an environment variable or a key file, read only when a request is
    about to be sent; never logged and never written to state, events, the dry-run file or
    an error message (errors carry the exception type only). On AWS it is a SecureString
    read at boot by root into a file only the exporter mounts.
  - *What a pulse reveals.* A public pulse tells anyone that the account's owner runs a
    honeypot and roughly when each listed source hit it. Private (`public = false`) is the
    default.
  - *Pulse lookups* (`lookup`, off by default, see
    [integrations.md](integrations.md#otx-pulse-lookups)). One GET per candidate to
    `otx.alienvault.com/api/v1/indicators/IPv4/<address>/general` or
    `.../file/<sha256>/general`, built in code from a checked address or 64 hex digits,
    under the same transport rules with a 1 MiB cap. It sends the candidate (the same
    addresses and hashes the submission may send, through the same exclusions, never a
    known source, and never a hash whose every uploading source is known or excluded) and
    the key, nothing else. OTX learns which addresses and hashes the sensor asks about, and
    when. Each batch is counted in the answer file before its first request, and an answer
    file that cannot be read stops the lookups, so a lost or damaged file never lifts the
    daily cap. A 429, a 5xx, a redirect or a refused key ends the run's lookups and backs
    off.
  - *Pulse text is third-party text.* Anyone with an OTX account can publish a pulse, with
    any name, author text or adversary. The answer is read as untrusted input of unknown
    shape: only named fields of the expected type, each string cleaned of control
    characters and clipped, lists capped, pulse ids pattern-checked, at most 25 pulses
    kept per item; an answer that holds the key, in its bytes or any decoded string, is not
    kept. In the actor assessment the text is quoted, and it reaches the analyst model only
    inside the untrusted-data block, whose answer is checked in code. A pulse names a group
    only when it lists the source address, OTX sent its author exactly as a name in
    `lookup_authors` (compared before any cleaning) and its adversary is a plain name. The
    answers are display only: nothing that judges, queues, blocks, tunes or exports reads
    them, and a test fails if one does.
- **Threat feeds.** Inbound third-party lists, off by default (`[feeds]`, see
  [operations.md](operations.md#threat-feeds)). The fetch runs in the exchange stage of
  `ship` and `run-all`, never in a honeypot container; triage reads the local store only.
  - *Feed bodies are untrusted input.* Whoever runs a feed host controls the body. It is
    capped in bytes before and after gzip (`max_bytes`, default 64 MB), read line by line
    with a line cap, and JSON is checked for depth before it is parsed. A value that does
    not normalize is dropped and counted; an address network that is not wholly public, or
    wider than /8 (IPv4) or /19 (IPv6), is dropped. A feed over `max_entries` (default
    500,000), over 50,000 ranges or 500,000 networks from ranges, or with no entries, is
    refused whole, and a refused body never replaces the last good copy. Feed names and
    errors are cut and cleaned before they are stored, and are shown as text.
  - *Outbound requests.* One GET per due feed to the URL in the catalog or `feeds.toml`:
    `https` only, port 443, no user information, no fragment, a query string only where the
    entry allows it, a host whose addresses are all public, connected to the address that
    was checked, certificate verified, no redirects (one, to an `https` port 443 URL on a
    host a catalog entry lists in `redirect_hosts`, checked and pinned the same way and sent
    without the key header), no proxy, one deadline. The request
    carries a generic user agent, the cache validators and, for a keyed feed, the key
    header; nothing from the sensor's records. A feed host learns that the sensor fetches
    its list, and when.
  - *Keys.* By reference only: `feeds.toml` holds an environment variable name or a file
    path, never a key. The key is read when the request is built, sent only in the feed's
    key header (never in a URL), and never reaches the store, the fetch state, events,
    logs, the console or an error message; request errors carry fixed text or the
    exception type. From the console a key name must be a `WINNIE_FEED_*` environment
    variable or a file inside `[feeds] secret_dir`.
  - *Console write and test actions.* Changing feeds needs actions on, the session cookie,
    the CSRF header and a matching `Origin`, like every console action. Every field is
    checked against a fixed list, type and length, and the result is checked as
    `feeds.toml` would be before it is written atomically; a custom URL must also resolve
    only to public addresses. Each change writes an audit record (`ui:<operator>`) first,
    and nothing changes if that fails. A test fetches under the same URL rules, caps and
    pinned address, saves nothing, returns counts and at most 5 short samples, and runs one
    at a time, at most 5 a minute.
  - *Matches are display only.* A feed match is shown on the record, in the digest and as
    a console signal. It never changes a judgement, a block, a playbook or an export (the
    blocklist, OTX, STIX), the same as an indicator match. Addresses in
    `[respond] never_act_on` and the sensor's own address never match.
  - *Residual risk.* An operator with console actions can add a custom feed on a host of
    their choosing and name a `WINNIE_FEED_*` key for it, which sends that key to that host
    on the next test or fetch. Put only feed keys in such variables, and give console
    actions only to people trusted with them.
  - *Per-hash lookups* (`[connector.malwarebazaar]`, see
    [operations.md](operations.md#malwarebazaar-lookups)). One POST per captured upload's
    SHA-256 to `mb-api.abuse.ch` (fixed in code), under the same transport rules, with the
    key in the `Auth-Key` header. The hash comes from the quarantine's own metadata, never
    from attacker text, and uploads from `never_act_on` networks or the sensor's address
    are not looked up. Each answer field is checked against a strict pattern, and the
    family is display only.
- **Rule matching.** Sigma rules from the rule sources that are on, matched against the
  sensor's own normalized events, YARA rules over its captured files, and STIX indicators
  over its events, off by default
  (`[rules]`, see
  [operations.md](operations.md#rule-matching)). It runs in the agents process, never in a
  honeypot container, and makes no network request.
  - *Rule files are untrusted input.* Whoever writes a rule source controls the rules. A
    file is refused past `max_file_bytes`, a YAML nesting depth or node count, or when it
    holds an anchor or alias (nothing is expanded), and rules are read up to a count per
    source and in all. Rules are parsed into pySigma's objects, and every field a rule names
    must be in the field map before a matcher is built. pySigma's matcher then generates
    Python source for each rule, with the rule's values written as quoted literals
    (`repr`), and runs it with `exec`; a flaw in that quoting would let a rule file run
    code in the agents process. Take rule sources only from providers you trust that far.
  - *Resource use by a rule file.* Building a rule's matcher costs about the square of its
    comparisons in memory, so one rule is refused past a count of values (as written and
    as its condition uses them), of `|re` patterns and a pattern length before its matcher
    is built; each rule's matcher is charged that square against a budget per source and
    in all, so many rules just under the cap cannot add up; compiled patterns are budgeted
    by RE2 program size per source and in all, and a source's load has a wall-clock bound. A heavy
    rule cannot be interrupted while it runs, so these load-time caps are what bound the
    time per event.
  - *Patterns.* Regular expressions run on RE2 (linear time, a memory cap per pattern, its
    own error logging off so a refused pattern is never written out). A pattern RE2 cannot
    run leaves its rule out. Each event has a time budget across its rules, and one rule's
    error never stops the others.
  - *Attacker text.* Events come from the log as normalized fields of fixed types; strings
    are clipped and other types left out before any rule sees them, and a long field is
    matched as its first and last parts only, so padding does not raise the cost per rule.
    An event the time budget cuts short is not dropped: it is tried again with a larger
    budget at the next call and otherwise stored as `incomplete`, so padding cannot hide an
    event, only mark it. One call has a wall-clock bound, so the stage always ends and
    `run-all` always gets to triage.
  - *Triage waits for matching.* Triage reads only the lines the stage has finished, so no
    record is written before its matches. The cost: an attacker who makes matching slow
    (events near the per-event budget, about 1,200 a minute at the defaults, or events
    that are queued for another try) delays triage, by one run for a queued event and by
    the stage's lag for a flood; it cannot stop it, since every call finishes or queues
    the lines it reads and a queued event is settled at the next call. A run whose stage
    fails does not hold triage, so a broken stage never stops it.
  - *What is kept.* The store, the records, the logs, the status and the console hold a
    match's rule labels (title, author, level, ATT&CK ids), the event's time, protocol,
    connection and source address, and counts. Rule text, patterns and matched values are
    never stored, printed or logged; errors carry the exception type only. Titles and
    authors are cut, cleaned of control characters and shown as text.
  - *Correlation state.* Correlation rules are counted per source (an IPv4 address, an
    IPv4-mapped IPv6 address as its IPv4 address, or an IPv6 /64, so one network cannot pose as many sources and push the others out) in memory
    bounded by source count, matches per source and the longest time span, and carried between
    runs in `rulecorr_state.json` (mode 0600, atomic replace, a link refused, a size cap on
    read). It holds addresses, times and digests (of the correlation's definition, its
    group values, counted values and log lines), never a value an attacker sent. A
    malformed or oversized file starts empty and says so; a link at the path is not
    followed, and the stage reports an error and keeps its cursor until it is removed.
  - *State directory.* The match store, its journal, WAL and shared-memory files, the
    correlation state and the retry queue live in the agents' state directory. The store's
    entries are checked through one open handle on the directory and a link at any of them
    is refused; the other files are written atomically and refuse links. These checks hold
    only if the state directory is writable by the agents user alone: anyone else who can
    write there can swap an entry between the check and SQLite's open.
  - *Matches select playbooks, nothing more.* A rule match never changes a judgement or an
    export. A playbook may ask for one (rule id, source, level, technique, kind); the
    match then selects that playbook and adds evidence to its approval requests, and the
    playbook's steps keep their fixed tiers: local steps run on their own, enforce steps
    wait for a person. A playbook whose enforce step rests only on rule, behaviour or
    indicator matches is refused at load. The request names the rule's labels (title,
    author, level, ATT&CK ids), never its text; the console marks the title and author as
    what the rule source says and shows them as text only. A match whose matching did not
    finish meets no trigger.
  - *A rule's level is the rule's own claim.* A third-party rule can match everything and
    declare itself critical. The shipped level-triggered playbook (`rule_match_high`) ships
    off, and a level trigger should name the rule sources it trusts (`rule_sources`).
  - *The match loop applies local steps only.* `python -m agents match --follow` (the
    optional `match-loop` compose service) runs the match stage as lines arrive and, for a
    match that meets a playbook's rule trigger, applies that playbook's local steps to the
    per-source state: the same changes a response run may make on its own. It runs only
    playbooks and steps whose conditions it can decide from the match (rule conditions and
    `protocols`), never a notify, enrich or enforce step, never a model call or a network
    request; its container has no network and holds no model key, AWS setting or connector
    secret. The response engine's gates hold: no non-global or `never_act_on` source, no
    action while the last response run suspected a proxy, none for a SIP source (whose
    address may come over UDP and is checked only by triage), nothing while `[respond]` is
    off. One playbook runs once per source per `[rules] loop_action_ttl_hours` (or its
    cooldown, if longer) however many rules the source trips, respects the cooldown of the
    hourly run's runs, shares one daily cap with them, and gives one source at most a tenth
    of it. Its heartbeat, notes and
    ledger hold rule ids, source ids and counts, never rule text. It takes its own instance
    lock and the stage lock, never the run lock; every writer of the per-source state and
    the honeytoken registry holds that file's lock, so the loop and the hourly run never
    lose each other's changes.
  - *Detection drafts.* The detect agent checks each Sigma rule it drafts with the same
    matcher against the events it was drafted from; a draft that matches none of them is not
    written. Drafts still need human approval.
  - *YARA rules and captured files.* YARA rules from `yara` rule sources scan the files the
    traps captured, in the agents process with yara-x, through the quarantine's read-only
    mount, and a new line's decoded command and request body, each capped in length and
    timed out on its own. Both the rules and what they scan are untrusted.
    - Rules are data: each file is compiled on its own with includes disabled, and a file
      with an include statement is refused. Only modules that read the scanned bytes and nothing
      else are allowed (`pe`, `elf`, `macho`, `dotnet`, `dex`, `lnk`, `hash`, `math`,
      `string`). A rule using any other module, such as `console` (output), `time` (the
      clock), `cuckoo` or `vt` (outside reports), is left out, and a file whose compiled
      rules still import another module is refused whole, so a module the list does not
      know is refused too. A rule cannot run code, read a file or make a request.
    - Bounds: a rule file's size, rules per source and in all, and compile time per source
      (checked between files: one file's compile cannot be interrupted, so the file size
      cap bounds it; a 1 MiB file of about 15,000 rules compiles in under a second).
    - Files are bytes: the stage opens a quarantine file only by the name the quarantine's
      own sidecar gives (checked against the quarantine's naming), without following a
      link, only when it is a regular file, reads at most `yara_max_scan_bytes`, and checks
      the bytes against the SHA-256 they are filed under. A name an upload line gives is
      used only to find that file's sidecar (checked against the same naming, read without
      following a link), and only when the sidecar names the line's SHA-256. Nothing is
      executed, unpacked or written out; yara-x reads the bytes from memory.
    - Scans: a timeout per scan (a scan cut short, or a file that could not be read, is
      stored as `incomplete`, never dropped), a count of files per call, a time budget per
      call for files and another for event text, a source set aside for the call after
      repeated timeouts, and the call's own wall-clock bound, so hostile rules cannot hold
      triage for long. A file cut short by the budget holds its line for at most
      `yara_file_retries` more calls before it is recorded as `incomplete`. Event text is best effort: past its budget it is not scanned, and
      that is counted. Pattern
      matches are tracked only where a condition needs them, and then at most
      `yara_max_matches_per_pattern` per pattern: a file built to repeat patterns at every
      offset (over 2 GB of match records unbounded) costs a few megabytes.
    - Kept: the rule's name, its title, author, level and ATT&CK ids from its metadata
      (validated and clipped), and the file's SHA-256. No rule text, matched string or file
      content is stored, printed or logged; yara-x's error messages quote rule text, so
      only a reason is counted.
  - *STIX indicators.* Indicators from `stix` rule sources (bundle files or a TAXII 2.1
    collection) are matched against the sensor's normalized events in the agents process.
    Bundles and the events are untrusted.
    - Bundles are data: a file is refused past a size, a JSON nesting depth (walked without
      recursion) or an object count, and indicators are read up to a count per source and
      in all. Only `indicator` objects with `pattern_type` `stix` are used. `stix2-patterns`
      parses a pattern only after its length, bracket depth and operator count are checked;
      Winnie walks the parse tree itself and runs nothing from it. `stix2-matcher` is not
      used.
    - Bounds per pattern: observations and comparisons, values in one `IN` set, the
      `REPEATS` count and the `WITHIN` window. `LIKE` and `MATCHES` run on RE2 (linear time,
      a length cap, a memory cap, program size budgeted per source and in all, its error
      logging off); a pattern RE2 refuses leaves its indicator out, counted. A long event
      field is matched as its first and last parts only.
    - Bounds per call: a wall-clock budget for pattern evaluation, checked between
      indicators and events; what it cuts off is counted in `rules status`, not held for
      later, so a flood of events or costly indicators delays nothing beyond the call. An
      event is compared only with indicators whose object paths it fills.
    - Patterns over several events keep per-address state in `stixcorr_state.json` (mode
      0600, atomic replace, a link refused, a size cap on read), bounded by addresses,
      events per address and the longest window. It holds addresses, times, indicator keys
      (digests) and line digests, never a value an attacker sent or a pattern.
    - Simple indicators (one equality on an address, a SHA-256, a domain or a URL) are
      written to the feed store under the source's id, so their values are kept in
      `feeds.sqlite` like any feed's entries and shown in `feed_matches`. A row expires at
      the earliest `valid_until` it holds, so no entry outlives its indicator. Every other
      pattern, compared value and matched value stays under `rules/`: it is never stored,
      printed or logged elsewhere, and parse errors are counted by reason only.
    - A TAXII fetch goes through the feed fetcher's own GET: the host's checked, pinned
      address, no redirect, the key header on each page (never logged), one byte cap over
      all pages and one deadline, and a cap on pages and objects; a broken or cut page keeps
      the last good copy. The `next` value and the URL's query never reach a message.
  - *Suricata alerts.* With `[suricata]` on, the match stage reads the alert lines of the
    EVE file an optional Suricata container writes (the `suricata` compose profile, the
    upstream image; Winnie adds no Suricata code, rules or dependency). Suricata captures on
    the host's interface with `NET_RAW`, `NET_ADMIN`, `SYS_NICE`, `SETUID`, `SETGID`,
    `SETPCAP`, `CHOWN` and `DAC_OVERRIDE` only, and shares nothing with the agents but its EVE volume, which they mount
    read-only and no trap container mounts. Its ruleset and any update key stay in its own
    volumes.
    - The file is untrusted: an alert's fields carry what an attacker sent (signature
      context, payload, HTTP fields), and whoever writes the ruleset controls the signature
      text. Only `event_type` alert lines are read. Each line is bounded in length and JSON
      depth, each field is checked for type and range, and a line that fails is counted and
      skipped. Each call is bounded in lines, bytes and time, and in new rows per source
      and in all, and repeats are one row with a count.
    - Kept: the rule id (`gid:sid`), the signature as a title (cut, cleaned of control
      characters, labelled in the console and digest as what the rule source says, and
      shown as text only), the level from the severity, ATT&CK ids from the rule's
      metadata, the source address, protocol, time and count. Payload, category, HTTP
      fields and other metadata are never stored, printed or logged.
    - An alert belongs to the address that is not the sensor's own. An alert between two
      other addresses is left out, so traffic the sensor did not take part in is never
      recorded against anyone.
    - A TCP alert is tied to its source's activity in the event log before the match loop
      may act on it. A UDP or ICMP alert, whose source address can be spoofed, and a TCP
      alert never tied to activity are kept by source address only: triage shows them, and
      the match loop never acts on them. A playbook with a Suricata trigger follows the
      same tier rules as any rule trigger.
- **Notification content.** Built from structured fields; attacker-derived URLs, domains,
  addresses and `@` are defanged in chat, email and ticket outputs; the enrichment
  response is treated as untrusted and flattened to a few short scalar fields.
- **Caps.** Per-playbook and per-connector daily notification caps, with a share reserved for
  priority playbooks, so a flood of routine events cannot spam the operator or crowd out
  important alerts.

## Container boundaries

Non-root, read-only root filesystem, no capabilities, `no-new-privileges`. Front-ends can
write only their own data volume; they read the overlay and per-source state but cannot
change them. The agents read the front-end volume read-only and do not mount the
repository. A compromised listener therefore cannot alter what the agents produce, and a
compromised agents process cannot change the front-ends' code or configuration.

The optional Suricata sidecar (`suricata` profile, off unless chosen) is the exception: it
parses traffic on the host's network with `NET_RAW` and `NET_ADMIN`, starts as root to hand
its directories to its own user, and has a writable root filesystem. A compromised sidecar
reaches the host's network stack and can write anything to `eve.json`, but mounts nothing of
Winnie's. That is why the agents read the EVE file read-only and treat it as untrusted.

## Operator console

`python -m agents ui` (see [operations.md](operations.md#operator-console)) is a web
console for the operator. It is a security component even though only the operator uses
it: almost everything it displays was typed by attackers.

**What it can read and write.**

| Mode | Reads | Writes |
|---|---|---|
| Read-only (default) | event log, agent data (records, digests, queue, tuner and decoy state, detections, sightings file, feed catalog, `feeds.toml` and feed store, `rule_choices.toml`), overlay, playbooks, the shipped indicator and behaviour rules | nothing (in Docker every mount is read-only) |
| Actions on (`--actions` or `[ui] actions = true`, plus agent data mounted read-write) | the same | approval queue, blocklist store and file, `tracked.json`, `response/` audit records, approved detections: what `approve`, `reject`, `unblock` and `enforce` write; `feeds.toml` from the Feeds screen; and `rule_choices.toml` from the Rules screen |

With actions on it calls the same `approve`, `reject`, `unblock` and `enforce` functions as
the CLI, so the same gates apply: the source is re-checked at approval and at
enforcement, the queue lock stops a double execution, expired items cannot be approved.
Decisions are recorded as `ui:<operator>`. The overlay and the event log stay read-only
in both modes. With actions on, the console is in the same trust zone as the agents
container.

**Loopback only, behind a tunnel.** The server binds a loopback address and refuses
anything else unless told otherwise; the Docker service binds 0.0.0.0 inside its container
and the host publishes it on 127.0.0.1 only. There is no public URL and no inbound port:
the operator reaches it through `ssh -L` or SSM port forwarding. The console is on a
network of its own, so the honeypot containers cannot connect to it. That network cannot
be internal (Docker does not publish ports from internal networks), so what limits the
container's egress is what it holds: no model key, no AWS settings, no connector secrets,
read-only data. With actions on, the Feeds screen adds its only outbound traffic: a feed
test, and the name lookup of a custom feed's host when it is saved (see Threat feeds
above).

**Optional external name, behind a same-host proxy.** With `[ui] external_host` (or
`--external-host`) set, the console also answers to that one HTTPS name, served by a
TLS-terminating reverse proxy on the same host that forwards to the loopback port (see
[operations.md](operations.md#reaching-it-over-a-private-network)). It still binds
loopback, and the bind guard is unchanged. What changes:

- Who can reach the console is then decided by the VPN's access rules, not by host
  access. Allow only the operator's devices, to that one port, and nothing initiated from
  the sensor towards them.
- Join the sensor with a tagged key and check the tag after joining: an untagged key
  joins it as the key's creator, with that person's access to the whole private network.
  See [operations.md](operations.md#joining-the-sensor-to-the-vpn).
- The token and session checks are unchanged. Under the external name a POST needs an
  `https://` `Origin` equal to that name, the cookie is `Secure`, and responses carry
  HSTS. A session is bound to the kind of name it was issued under (loopback or external),
  so a cookie from one is refused on the other.
- The console never reads `X-Forwarded-*`, `Forwarded` or identity headers. It cannot tell
  a proxied request from a direct one, so nothing the proxy adds can sign anyone in or
  change a check.
- A sign-in page that hands out the token (the AWS template's optional `/go`,
  `UiTailnetSignIn`) removes the token as a second check: whoever the access rules let
  reach the node is signed in, and with actions on can approve blocks. The console itself
  still trusts no header; the page simply gives every admitted visitor the token.
- Opening tcp 443 for the VPN client (or for the exporter's InternetDB lookups,
  `InternetDbLookup`, or its OTX submissions, `OtxSubmit`) opens it for every process on
  the host network. On
  the AWS template that would include the exporter, the one container with the instance
  role, which reads attacker-written data; the template therefore limits its user (uid
  10001) with host `OUTPUT` rules to what it reached before the option (its endpoints, the
  S3 prefix list's CIDRs, the metadata service, DNS) and nothing over the tunnel, and
  rejects the rest; with `InternetDbLookup` also InternetDB's pinned addresses, and with
  `OtxSubmit` OTX's (one /32 each, after the other rules). Those rules fail closed: a missing or stale prefix list stops the
  export, it never widens the reach. They are applied before Docker starts at every boot,
  because Docker restarts the containers itself, and Docker does not start without at
  least the exporter's `REJECT`. They depend on the exporter running as uid 10001 and
  on nothing else unprivileged running on the host network.
- If the node's state is kept outside the host (the AWS template keeps it in a Parameter
  Store SecureString so a rebuilt host is the same node), that parameter is a credential
  for the node: anyone who can read it can join a copy of the sensor to the network, with
  the sensor's tag and access. The instance role is the only principal the template lets
  write it.
- A name a public CA issues a certificate for appears in certificate transparency logs.
  Give the node a neutral name that does not say it is a sensor or a honeypot.
- This is for a private network. A public reverse proxy or tunnel would put the sign-in
  page on the internet with only the token in front of it; do not use one.

**Sign-in and request checks** (`agents/ui/server.py`):

- At start the server logs one sign-in link with a random token (or uses
  `WINNIE_UI_TOKEN`, at least 24 characters). `GET /?token=...` sets an HttpOnly,
  SameSite=Strict session cookie. The cookie holds its issue time and an HMAC-SHA256 of
  it under a random key made fresh at every start, never derived from the token: a
  session ends when the server restarts (even with a fixed `WINNIE_UI_TOKEN`) and after 12
  hours, both enforced by the server, with nothing stored server-side. An altered,
  expired or future-dated cookie gets the same 401 as no cookie. The CSRF value is an
  HMAC of the cookie value, so one session's value is refused with another's cookie. The
  token itself is never stored in a cookie, returned by an endpoint or logged again.
- The sign-in token is not used up: after a restart or expiry the operator opens the same
  logged link again (with a fixed `WINNIE_UI_TOKEN`, the same link across restarts). The
  token is compared first, so the correct one always signs in; failed attempts are
  counted and answered 429 once over 10 a minute, which slows guessing but cannot lock the
  operator out.
- Every request's `Host` must name localhost, 127.0.0.1 or [::1], which defeats DNS
  rebinding. Every POST also needs an `Origin` exactly equal to `http://` plus that
  `Host` (so a page on another local port or under another loopback name cannot post),
  the session cookie, the `X-Winnie-CSRF` header, actions turned on, and a JSON object
  body of at most 16 KiB (32 KiB for `POST /api/queue/bulk`, which lists up to 200 ids and
  hashes).
- A POST refused by any of those checks is answered before its body is read and the
  connection closed, so an unauthenticated client cannot hold a worker with a slow body.
  An accepted body must arrive within 10 seconds in total. At most 32 connections are
  served at once; the rest get a fixed 503. HTTP/0.9 requests are closed unanswered.
- Static files come from a fixed table; no file is looked up from the request path.
  Errors become a bare 500.
- The console's unblock removes exactly one listed entry: the target must parse to a key
  already on the blocklist. A network covering several entries (or everything, such as
  `0.0.0.0/0`) is refused; ranges are unblocked with `python -m agents unblock`.
- Enforce takes one tracked entry exactly as listed, with a hash of the entry as the page
  showed it (address, status, times). An entry that changed, expired or was enforced since
  the page loaded gets a 409 and nothing changes.
- A bulk queue decision (`POST /api/queue/bulk`) passes the same checks as a single one
  and decides each item through the single-item path: its own `view_hash` against the file
  on disk, the connector refusal, expiry and status under the queue lock. An item that
  fails a check is refused on its own; the others are decided. The whole body is checked
  before anything is decided, and more than 200 items is refused outright.
- The Rules screen's changes (`POST /api/rules/switch`, `POST /api/rules/bulk_off`) pass
  the same checks. A switch names a shipped rule by kind and id; an unknown id is a 404.
  The bulk action applies only the list its preview showed: the apply reads the records
  again and refuses a different list (409), a cut window and a source that is not on. Each
  change writes its audit record before `rule_choices.toml`, which is written owner only
  and atomically, and read never through a link; nothing a fetched rule says is written to
  either.
  The titles switch (`POST /api/feeds/titles`) is audited and written as the Feeds
  screen's other changes are.

**Displayed text is attacker-controlled.** Commands, usernames, passwords, HTTP requests
and transcripts are all hostile input. The console renders them as text only, never as
HTML: no inline script, a strict Content-Security-Policy (`default-src 'none'`, scripts
and styles from the console itself only, `frame-ancestors 'none'`), `nosniff`, no
referrer, no caching, cross-origin isolation (`Cross-Origin-Opener-Policy`,
`Cross-Origin-Embedder-Policy` and `Cross-Origin-Resource-Policy`), a
`Permissions-Policy` that turns off device and browser features, and JSON with `<`, `>`,
`&`, U+2028 and U+2029 escaped.

**The Activity screen adds no new trust.** It reads the same event log the transcript
replay reads, read-only, through the same GET-only checks (signed-in session, Host and
Origin rules), and has no POST route. Its index lives in memory and writes nothing. Every
answer goes through the same sanitising boundary as the rest of the API (control and
invisible characters removed, strings, lists and dicts capped, long fields flagged as
cut), honeytoken values the sensor planted are masked (in the whole text before any cut,
and in sources and session ids too, as in the transcript), and the page renders
everything as text. Every request reads at most 16 MiB of the log back, and its in-memory
index and facet counters are bounded, so a flood of long lines or made-up values cannot
make one request or the index grow without limit. A source or session from the log becomes a link only when it matches a strict
pattern (an address, a session id), and only inside the console.

**What it deliberately cannot do.** It never calls a model, so nothing it shows can steer
one. It never displays secrets: for a keyed feed it shows the key's name, never the key,
and its Settings screen shows configuration values only from a fixed allowlist (below). It
cannot change `config.ini`. It cannot roll back the tuner (use
`python -m agents tune --rollback N`) or change playbooks, scenarios or the overlay.

**Host access is the control.** Anyone who can reach the loopback port and read the
container log (or knows `WINNIE_UI_TOKEN`) can use the console, and with actions on can
approve a block. Restrict shell, Docker and SSM access on the host accordingly. With an
external name set, add the VPN's access rules to that list: anyone they let reach the
proxy needs only the token.

### Settings screen

The Settings screen's Configuration part (`GET /api/settings`, `agents/ui/settingsscreen.py`)
lists `config.ini` as the console read it at start. It is built once, from the console's own
parsed copy, and served through the same GET checks and sanitising boundary as every other
answer. It reads no environment variable and has no write route; a key a feature switch
overrides is marked with its effective value (see [below](#feature-switches-from-the-console)). The Known sources part
beside it lists every known source with its addresses and ranges and writes only the
console's own entries (see [Response and outbound rules](#response-and-outbound-rules)
above).

- **Values from an allowlist.** A value is shown only for a (section, key) pair on a fixed
  list in the code: ports, limits, switches, model names and similar. Every other key, and
  every key a later release adds, shows only "set" or "not set" until it is put on the list.
- **Never shown, whatever the list says.** Every value in `[user_accounts]`; every key of a
  `[connector.*]` section except `enabled`; any key whose name contains `secret`, `token`,
  `password`, `key`, `credential`, `header`, `url` or `endpoint`. These rules are checked in
  code on top of the list.
- **Left off the list.** `[ssh] host_priv_key`, `[scenario] seed`, the endpoint, profile and
  prompt keys of `[llm]` and `[agents]`, every key that holds a path, the keys that name
  addresses or host names (bind addresses, `never_act_on`, `external_host`,
  `sensor_addresses`, `ftp_pasv_address`) and every key under `[DEFAULT]`.
- **Doc links from a fixed table.** A section's docs link comes from a table in the code,
  never from the file, and opens the project's docs page in a new tab with no opener or
  referrer.
- **Known sources by name.** The Configuration part shows each `[known_sources]` entry's
  name and its number of addresses and ranges, never an address. The Known sources part
  shows the addresses and ranges of every entry, to a signed-in session.
- **Errors in fixed text.** A file that cannot be read is named by the parser's error type;
  the parser's own message, which can quote a line, and the file's path are not shown.
  A section the console could not use is named with a message that holds no value.

### Operator indicators from the console

The Settings screen's Indicators part (`agents/ui/indicatorscreen.py` over
`agents/ui/textfilescreen.py`) writes one file, `indicators.toml` in the state folder. The
shipped indicator files are never written.

- **Who.** A signed-in session on a console with actions on, through `POST
  /api/settings/indicators/save` with the Origin, session and CSRF checks every console
  write has. A read-only console answers 403 and writes nothing.
- **Caps.** The request body is at most 513 KiB, refused before it is read; the text at
  most 256 KiB and 200 entries. A text is refused whole when it is not TOML of the shipped
  shape, holds a key or table the models do not know, has an entry the model refuses,
  repeats an id or uses a shipped id, or holds a control or invisible character other than
  newline and tab. That character test runs over the raw text and again over every parsed
  string of every entry (each field, list item and key), so a TOML escape such as
  `"‮"` is refused too, naming the entry and the field. When the pipeline or the
  console loads the file, an entry with such a string is left out and reported. The
  parser's nesting is bounded by a caught recursion error.
- **The write.** The file is read and written without following a link, under a lock
  opened without following a link, owner-only (0600), through a temporary file that is
  synced and read back through the same check before it replaces the file. A file that
  cannot be read refuses the save (503).
- **The confirmation.** A change that adds an entry or changes what an entry matches or
  names (`type`, `match`, `value`, `protocol`, `class`, `confidence`, `framework`, `tool`,
  `techniques`), and any save over a file whose content is refused, is saved only with
  `confirm_hash`, the SHA-256 of the text the operator confirmed, and `file_sha256`, the
  SHA-256 of the file the confirmation was shown against. A confirmed save over a file
  changed since is asked about again with the lists as they now are, also when that change
  alone would need no confirmation. A save that needs no confirmation (a comment, label or
  removal) carries no file hash and is written over the file as it is then.
- **The audit record.** Each save first writes `reports/response/*-indicators-*.json` (who,
  when, a change id, the ids added, changed and removed, the SHA-256 of the text before and
  after), synced to disk with its folder, and with that folder's parent when the write
  creates the folder. A refused save leaves no record; a write that
  fails after the record leaves a second record with the same change id, marked failed.
  Nothing in the sensor sends `reports/response/` off the machine.
- **What a match can change.** An indicator match is stored on the records triage writes
  after the change and shown in the console. It is read by the record's identity, the
  client families of `agents/chain.py`, a playbook that uses
  `indicator_confidence_at_least` (a trigger; no shipped playbook uses it) and the actor
  assessment, where a `research` class match on a quiet source gives "Research scanner"
  with no model call. It never changes a judgement, a high-signal count, a blocklist
  reason or an export, and it never changes a record already written.
- **Drawn as text.** The file's text, its problems and every label are drawn as text,
  never as HTML; a refused file is shown with its control and invisible characters
  replaced.

### Operator behaviour rules from the console

The Settings screen's Behaviour rules part (`agents/ui/behaviourscreen.py` over the same
`agents/ui/textfilescreen.py`) writes one file, `behaviours.toml` in the state folder, with
the same session checks, write, confirmation binding, audit record
(`reports/response/*-behaviours-*.json`) and drawing as text as the indicator file. The
shipped rule files are never written.

- **Caps.** The request body is at most 513 KiB, refused before it is read; the text at
  most 256 KiB and 50 rules, and the shipped and operator rules together at most 100. The
  character test runs over the raw text and every parsed string, as for indicators.
- **No files named.** An operator rule lists its paths inline. A rule with `paths_file` is
  refused at save and left out at load, and the name is never resolved or opened, so the
  file cannot reach outside the pinned data folder or read one of its files.
- **The confirmation.** Any change other than a rule's `label`, `description`, `notes` or
  `sources`, and any save over a refused file, is saved only with `confirm_hash` and
  `file_sha256`.
- **Cost.** Every rule kind is bounded by the request, file and time limits of the shipped
  rules, so 50 operator rules cost at most what 50 more shipped rules would. The
  `secret_files` rules share one lookup of each token, and the chain ledger keeps its
  global limits whichever rules turn it on.
- **What a match can change.** A behaviour match is stored on the records triage writes
  after the change and shown in the console. A rule of a narrative kind can ask the model
  about a campaign within the existing `max_llm_calls` cap, and a playbook that names the
  rule in `behaviours_any` is triggered by it. Operator matches are kept after the
  shipped ones on a record (100 shipped, then 50 operator), in the Records filter (30, then
  10, each record counted by its own match's mark) and in the actor assessment (only in
  the room left), so they never push a shipped match out. They give a record's "What
  this is" only when the shipped rules and indicators leave it unidentified. An operator
  `service_chain` or `client_mix` window is at most 600 seconds, and the campaign wait
  follows the shipped rules only, so an operator rule never holds records back. A match never changes a judgement, a blocklist reason or an export, and never
  changes a record already written.

### Feature switches from the console

The Settings screen's Feature switches part (`agents/ui/switchscreen.py`, allowlist in
`agents/switches.py`) writes one file, `settings.toml` in the state folder, which every
`python -m agents` command applies on top of `config.ini` at its start. `config.ini` itself
is never written.

- **What a session can turn on.** Indicators, behaviour rules, the network class and its
  owner names, YARA over event text, and STIX indicators in the feed store: keys whose code
  does local matching, labelling or display. They can change the content of what
  `config.ini` already sends: a match can trigger a playbook that notifies through the
  connectors `config.ini` turns on (indicators, behaviour rules, YARA over event text, and
  STIX indicators in the feed store when turned off), a narrative behaviour rule can ask the
  analyst model within the existing call caps, and, with `[actor] model` on in
  `config.ini`, labels and matches go into what the actor stage sends the model and can
  change which sources it asks about, within its call cap. The confirmation says so for
  each key.
- **Actor model calls and rule titles.** Two switches decide what goes out:
  - `[actor] enabled` runs the actor stage. It starts calls to the analyst model only when
    `config.ini` already has `[actor] model` on, and stays within `[actor]
    max_calls_per_run` and the run's shared model budget; with `[actor] model` off it
    writes assessments from its rules alone. The row and the confirmation say which case
    applies, read from `config.ini` as it is now, and a confirmation shown before
    `[actor] model` changed is asked again.
  - `[suricata] show_titles` on puts Suricata rule titles in place of rule ids in what is
    stored from then on and in the console, the digest, the triage records in `reports/`,
    approval evidence and its audit records, and the actor stage's evidence rows, which go
    to the analyst model while `[actor] model` is on. Notifications, tickets, block calls
    and the tracked export carry no rule titles. The confirmation says so and that a rule
    set's licence may restrict passing its titles on. Turning it off hides the titles in
    the console, new digests, approval evidence and the actor stage's rows; digests,
    triage records and approval audit records already written keep them, and actor
    assessment files keep them until the stage runs again.
- **What a session cannot turn on.** Any connector, feed fetching, reverse DNS or anything
  else that makes a request to another host; anything that needs a credential; anything
  that by itself turns on model calls (`[actor] model`, `[agents]`, `[llm]`, `[listeners]
  llm`); response enforcement (`[respond]`); the console's own settings (`[ui]`); accounts,
  paths and limits; every trap setting; and `[rules] enabled`, which holds triage at the
  match cursor.
- **Only the switched key changes.** Applying an override never makes another key read
  differently: a switch whose section `config.ini` lacks while it has `[DEFAULT]` keys, or
  whose key another key of the section refers to, is not applied and is reported once with
  the reason. Each `config.ini` value is read the way the feature's own module reads it.
- **The allowlist holds at load.** The loader applies only listed keys with a value their
  own parser accepts, written as `true` or `false`. A hand-edited file naming anything else
  (`[ui] actions`, `[respond] enabled`, `[connector.otx] enabled`, `[feeds] fetch`, a path)
  leaves that key as `config.ini` has it, and the run names it once without its value.
- **Fail to config.ini.** A file that cannot be read, or whose content is refused, leaves
  `config.ini` alone in force and is reported once; it never turns a feature on. The state
  folder comes from the command line, so the file cannot move itself or the state folder.
- **Who.** A signed-in session on a console with actions on, through `POST
  /api/settings/switches/save` with the Origin, session and CSRF checks every console write
  has; the body is at most 2 KiB with a fixed field set. A read-only console answers 403.
- **The write and the confirmation.** The same lock, link-free read, owner-only atomic write
  and read-back as the operator files. Every change is saved only with `confirm_hash` (of
  the file text the save writes), `file_sha256` (of the file the confirmation was shown
  against) and `config_sha256` (of the `config.ini` values it showed, read again for each
  view and save); a file or `config.ini` changed since is asked about again. A settings
  file or a `config.ini` that cannot be read refuses the save (503); replacing a refused
  file always asks.
- **The audit record.** Each save first writes `reports/response/*-switches-*.json` (who,
  when, a change id, each key's override and effective value before and after, the SHA-256
  of the file before and after and of the `config.ini` values), synced. A refused save leaves none; a write that fails
  after the record leaves a second record marked failed.
- **Who reads it.** Pipeline runs at their start; the match loop and the console at their
  start, so they keep their values until restarted. The SSH server and the listeners never
  read it.

## Fingerprinting

The source is public, so assume the attacker has read it. What they can and cannot use:

**Not recognisable from the source.** The bait in the bundled scenarios is expanded per
sensor from the private sensor seed: the organisation name and domain, host names, internal
networks, people and user names, every account password, password hash, token, key and
session id (see [per-sensor bait](scenarios.md#per-sensor-bait)). None of these values is
in the repository, so searching for one finds nothing, and two sensors with different seeds
do not share them. Passwords are drawn from shapes and word lists that real people use, and
keys and tokens from plain formats with no project-specific prefix. Without the seed the
values cannot be predicted.

**Still recognisable.** Templates hide values, not structure. Someone who has read the
scenarios can still match:

- protocol behaviour: how each trap answers, its error texts, timing, which commands and
  queries it understands, the login policy (`after_n` accepts any password after a few
  tries), and the S3 and SQL emulation's gaps;
- software versions in banners and headers (FreePBX 16.0.40, MariaDB 10.11.6, a given
  Postfix, nginx or Apache version), which are the same on every sensor running a scenario;
- the shape of the fake data: table and column names, file paths and their layout, Redis
  key names, HTTP routes and page text, bucket name suffixes, the order and number of seed
  rows, the generator ranges, and the fictional phone ranges and documentation addresses;
- the story itself: one organisation of a recognisable kind with these services and these
  files;
- tokens issued by earlier versions, which carried fixed markers (an `AKIAFAKE` key id
  prefix, `sk_test_hp_`, `hpt_`, `Trk`). Current versions never issue them; they are only
  recognised when they come back;
- the naming conventions the generators use (host name shapes, the invented halves of
  organisation names, the person and password word lists), which narrow a guess without
  giving a value.

Planted tokens (honeytokens and per-source pairs) carry no fixed marker. Each has the length
and alphabet of the real format and is derived from the seed; the sensor recognises one by
looking it up in an index of every value it can have issued, not by its shape, so a reader
of the source has nothing to search for. Per-source HTTP markers (`{marker:NAME}` in a
scenario) work the same way: each value is derived from the seed, the scenario, the source
and the name, in a plain format its name suggests (a short hex hash, a UUID, a 32-character
key, or 20 lowercase letters and digits), and is recognised by lookup of what the listener
issued.

**AWS-style access key ids.** A planted key id is `AKIA` and 16 characters of `A-Z2-7`,
which is the shape real key ids have. There is no shape-based guarantee that such an id was
never issued to a real account. AWS documents no reserved range, and any rule that would
give one (a fixed fragment, a character real ids never contain, a checksum) is a constant
anyone who reads this source could search for, which is the fingerprint this design
removes. The guarantee settled on is about the pair, not the id:

- the secret paired with a planted key id is derived from the sensor seed (40 base64
  characters), so it is not the secret of any real key, and AWS refuses any request signed
  with it whatever the key id; a planted pair can never authenticate anywhere but on this
  sensor;
- a planted key id alone could equal a real one: there are 2^80 possible ids, so even with
  a hundred billion keys issued the chance is below one in 10^12 per token. The only thing
  a key id alone reveals to its holder is the owning account's id (via
  `sts:GetAccessKeyInfo`, which needs valid credentials of the caller's own);
- the synthetic-data checker refuses AWS-shaped key ids in a scenario unless they are the
  sensor's own planted tokens, so a real key id cannot be pasted into a pack by mistake.

The least harmful option was the real shape: it costs a vanishing collision risk with no
access attached, against a marker that would identify every sensor.

An operator who needs a sensor that survives a careful look should write their own
scenario, or at least pin the identity and change the story, banners and data layout of a
bundled one. The bundled scenarios are examples.

## Known limits

- Docker's userland proxy hides client addresses; per-source controls are meaningless until
  it is disabled.
- The SSH library buffers a whole input line before the line cap applies.
- Token reservations are estimates; a cap can be exceeded by at most one call's estimation
  error.
- The daily budget is shared per host, not across hosts.
- The S3 trap speaks plain HTTP. Access key ids are logged; signatures are verified only for
  scenario accounts that carry a secret, so any other key is accepted or refused by policy,
  not by cryptography.
- The captured data contains real-looking and sometimes real credentials. Protecting it is
  the operator's job.
- Code execution on the sensor is out of scope as an attack, but if it happens the
  attacker can read the tracked list and the sightings file, and with the exchange
  credentials overwrite the export object and read the sightings object. Keep the
  sightings file to the minimum the operator needs to decide.
- The operator console trusts anyone who can reach its loopback port and read its log.
  Host access is the only control in front of it. With `external_host` set, the VPN's
  access rules and the token are.
