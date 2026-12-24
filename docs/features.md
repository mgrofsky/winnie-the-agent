# Features

Back to the [README](../README.md).

This project is built on [DECEIVE](https://github.com/Cisco-Talos/DECEIVE), a
high-interaction SSH honeypot in which a large language model plays a Linux server. This
project adds traps, scenarios, triage, source intelligence, response, and detections to it.

## Traps

- **Multi-protocol login traps**: SIP (UDP and TCP), FTP, Telnet, PostgreSQL, MySQL, MSSQL,
  Redis, SMTP, HTTP, HL7 v2 over MLLP and an S3-compatible object store. Each one looks
  real long enough to capture
  credentials and intent, then fakes a working service after a fake login.
- **Model server trap**: an unprotected Ollama, vLLM or LiteLLM server that lists decoy
  models, answers prompts through the budgeted model or canned replies, and records model
  pulls, creates and copies aimed at host files or internal addresses without performing
  them. See [operations.md](operations.md#model-server-trap).
- **Acknowledge probe** (off by default): tells an AI agent from a script on the SSH and
  Telnet shells. A connection whose first command arrives whole sees one extra line on each
  reply asking it to run an acknowledge command with a number; following it marks the
  source as an AI agent, and an old number marks a replayed script. `share` keeps a
  control group of sources that are judged and logged the same way without the line. See
  [configuration.md](configuration.md#acknowledge-probe).
- **MCP server trap**: an unprotected Model Context Protocol server whose decoy tools
  (shell, files, database, secrets, HTTP, email) perform nothing, hand out planted
  honeytokens to secret-shaped calls, and record every tool call with the client's name.
  See [operations.md](operations.md#mcp-server-trap).

## Scenarios and web deception

- **Scenarios**: one TOML file describes the whole fake target (organisation, host, users,
  services, banners, accounts, fake data, HTTP pages and APIs, honeytokens), so every
  protocol on a sensor tells the same story. Eight scenarios ship with the project.
- **Web deception**: decoy JavaScript bundles, source maps, runtime config and OpenAPI
  documents that show a scenario's API, per-source values that show when something served
  comes back, and safe account flows. Triage keeps each HTTP campaign's request sequence
  and matches it against indicator lists and behaviour rules kept in data files, shown
  beside the judgement and never feeding it. See [web-deception.md](web-deception.md).

## Model use

- **Budgets**: every model call first reserves its estimated tokens against per-session,
  per-source and daily token budgets, with concurrency limits, all enforced in code. They
  are estimates, not provider billing, and calls in flight can pass a limit by the
  estimate error.
- **Learned replies**: the decoy shell answers a command from its deterministic shell
  first, then from replies it has learned, and asks the model only for what it has not seen.
  A model reply that came back the same in enough unrelated sessions is stored and served
  from then on, a whole repeated script line by line, across restarts.
  `python -m agents learned` shows the share of commands each step answered and what still
  reaches the model.

## Triage

- **Triage**: one validated record per SSH session or per trap campaign, plus a daily digest.
  A command sequence the model already analysed, from any address, gets the stored answer
  filled with its own tokens, with no model call (`python -m agents analyses`).
- **Tool and behavior signals**: rules check for use of routes exposed by the decoy,
  changed retries after errors, several known client families within ten minutes, and
  activity chained across services. Client indicators cover scanners, browsers, SSH
  libraries and frameworks, with ARTEX as one example. Matches are clues for investigation,
  not proof of which tool or person is behind a session. The rules are editable data files;
  see [Published sources](../detections/README.md#published-sources). Each shipped rule
  has a switch on the console's Rules screen ([Rule choices](operations.md#rule-choices)).
- **Source label**: every record gets one plain label built from its matches (a
  multi-stage chain, an AI agent or a replayed script from the acknowledge probe, a probe
  shape, another behaviour, a framework, a tool, a research scanner, or unidentified), and
  the console's Records and map filter by it.
- **MITRE Engage labels**: every record lists the MITRE Engage activities the sensor carried
  out for it (Lures, Network Monitoring, Information Manipulation, ...), with their
  approaches and goals and the record's ATT&CK techniques MITRE maps to each. The console
  shows them on the record page and filters Records by them, the digest adds one line, and
  `python -m agents engage` reports coverage over a day or all records, with the
  activities the sensor does not carry out. Worked out from local data files when a record
  is read. See [engage.md](engage.md).

## Source intelligence

- **Open-source intelligence on each source**: public data added to the record and shown in
  the console, none of it changing a judgement.
  - **Location** (optional): country, city and network owner, read from GeoLite2 or
    DB-IP Lite database files on disk (no network call), also shown in the digest.
  - **Network type**: cloud, hosting, VPN, Tor exit, content network,
    residential ISP, mobile carrier, business, education, government or research scanner,
    with an icon, decided offline from a list of AS numbers checked against PeeringDB or
    registry records, plus range files you add.
  - **Announced scanners**: internet-measurement scanners such as Censys, Driftnet,
    Modat and ONYPHE, told apart from other traffic by the user agents, host names and
    networks their operators publish.
  - **Reverse DNS name** (optional, off by default): looked up by the agents and
    kept only when the name resolves back to the address.
  - **Shodan InternetDB** (optional, off by default): open ports, host names, tags
    and known CVEs that Shodan's public InternetDB holds for interesting sources, looked up
    by the agents (never a honeypot container), or delivered through the object store by a
    lookup outside the sensor, checked as untrusted data. Free for non-commercial use.
  - **Threat feeds** (optional, off by default): address and SHA-256 feeds
    you pick from a shipped catalog or add yourself, fetched into a local store and shown
    on the record and as console signals, never acted on. See
    [operations.md](operations.md#threat-feeds).

## Response

- **Response playbooks**: deterministic rules that react to triage records with local
  changes (tarpit, deeper or shallower interaction, per-source honeytokens), notifications
  through opt-in connectors, and enforcement actions that run only after a person approves
  them. Optionally in two steps: a blocklist entry is tracked first, for your cloud to
  watch and report sightings of, and blocked only on a second decision. Winnie publishes
  the lists and your systems pull them; [blocking.md](blocking.md) explains
  Approve and Enforce and how to set up the pull.
- **Bulk decisions**: approve or reject several queue items at once: from the CLI by id or
  with `--all` and filters by playbook, action, or source, and on the console's Queue
  screen by selecting items. Each item goes through the single-item checks. See
  [operations.md](operations.md#deciding-several-queue-items).
- **Rule triggers**: a playbook can ask for a rule match by rule id, source, level, ATT&CK
  technique, or kind. The match loop (`python -m agents match --follow`) matches new lines
  as they arrive and applies such a playbook's local steps between the hourly runs. See
  [operations.md](operations.md#playbook-rule-triggers) and
  [playbooks.md](playbooks.md#rule-match-triggers).
- **Tuning**: a fenced tuner that adds the fake accounts, SIP extensions and lure files
  attackers actually go for, writing only to a versioned overlay file.

## Detections and exports

- **Detections**: Sigma rule drafts and blocklist candidates for human review, with a
  processing pipeline onto the sensor's own events.
- **Rule matching** (optional, off by default): rules from rule sources you choose, matched
  on the sensor's own events and files and shown beside the judgement. See
  [operations.md](operations.md#rule-matching).
  - **Sigma rules** on each normalized event.
  - **YARA rules** on captured uploads and on commands and HTTP request bodies.
  - **STIX 2.1 indicator patterns**, from bundles or TAXII 2.1 collections.
  - **Suricata alerts** from an optional sidecar that watches the traffic to the sensor.
  - **Rule titles** of a source can be kept private (`show_titles = false`): the rule id
    stands in for the title everywhere.
- **STIX 2.1 export** (optional, off by default): a local bundle of what the sensor saw,
  with indicators only for sources and files that passed promotion or operator approval.
  What has and has not been tested with other tools is in
  [portable-formats.md](portable-formats.md).
- **Indicators to OTX** (optional, off by default, dry run until you turn sending on): the
  addresses of proven sources that did more than probe, and the SHA-256 of files they
  uploaded, added to one AlienVault OTX pulse per day. Never attacker-written text. A
  public pulse shows that you run a honeypot; the pulse is private by default.
