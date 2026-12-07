# Operations

How to deploy, run, upgrade and troubleshoot a sensor. Read
[security-model.md](security-model.md) first; this page assumes you have decided where the
sensor may run and what it may reach.

## Before you deploy

- **Isolation.** Run the sensor on a dedicated host or VM, in a network segment with no
  route to production systems, management networks or other sensors. Treat the host as
  hostile: assume anything on it can be read by an attacker who finds a bug in a
  listener.
- **Legal and policy.** A honeypot records traffic, credentials and content sent by third
  parties. Whether you may operate one, where, and what you may keep depends on your
  jurisdiction, your hosting provider's acceptable use policy and your organisation's
  policies. The operator is responsible for this, not the software.
- **SIP.** The SIP trap advertises a PBX on 5060. It never places, bridges or forwards a
  call and never sends media, but it attracts toll-fraud scanners and some hosting
  providers prohibit VoIP services. Over UDP, a spoofed request makes the trap send its
  (smaller) response to the spoofed address, within per-source and global rate caps. Keep
  `sip_udp_slack_bytes = 0` on internet-facing sensors unless you need to answer minimal
  REGISTERs.
- **HL7.** The MLLP trap acknowledges any HL7 v2 message and answers patient queries
  (`QRY^A19`, `QBP^Q22`) with "no data found". If a real clinical system is
  misconfigured to send to it, the log will contain real patient data and the sender will
  believe delivery succeeded. Only expose it where no real HL7 sender can reach it by
  mistake, and treat its log as potentially regulated health data.
- **S3.** The S3 trap speaks plain HTTP only. It cannot be published as 443: clients
  that expect `https://` fail the TLS handshake before a request is logged. Publish it on
  9000 (the MinIO default, which scanners probe) or on 80 of a second address of the
  sensor (80 is already the HTTP trap's port on the first). A client must be pointed at
  it with `--endpoint-url http://...`; scanners that only try `https://<bucket>.s3...`
  never reach it. PutObject bodies go to the quarantine like FTP uploads.
- **Captured data.** The event log, `reports/`, the quarantine and the approval queue hold
  plain-text passwords (often real credentials reused elsewhere), attacker commands and
  uploaded files. Restrict access to the host and volumes, keep the data no longer than you
  need, and never commit it (it is gitignored).

## Docker files

| File | Purpose |
|---|---|
| `Dockerfile` | One image (`python:3.13-slim`, dependencies from `uv.lock`) for all services. Runs as UID 10001. |
| `docker-compose.yml` | `ssh`, `listeners` and `agents` services, plus one example sensor per scenario and the operator console (`ui`), each behind a profile. Host ports default to the real service ports. |
| `docker-compose.lab.yml` | Override: every port bound to 127.0.0.1 on a high port, for a workstation lab. |
| `docker-compose.isolated.yml` | Override: front-ends on an internal network with no route out and no DNS, for verifying that nothing connects outward. |
| `docker-compose.ui-actions.yml` | Override: lets the operator console approve, reject and unblock (agent data read-write, `--actions`). See [Operator console](#operator-console). |

All services run as a non-root user with a read-only root filesystem, a small `/tmp`
tmpfs, all capabilities dropped and `no-new-privileges`.

Volumes:

| Volume | Written by | Mounted read-only by | Contents |
|---|---|---|---|
| `frontend` | `ssh`, `listeners` | `agents`, `ui` | event log, quarantine, budget state, learned replies, sensor seed |
| `overlay` | `agents` | `ssh`, `listeners`, `ui` | tuner overlay, per-source state |
| `agentdata` | `agents` (and `ui` with actions on) | `ui` | triage records, digests, response runs, approvals, tuner snapshots, honeytoken registry, detection drafts, blocklist |

`./SSH` (config, host key, prompt) is bind-mounted read-only into the front-ends, and
`./SSH/config.ini` alone into `agents`. The agents container does not mount the
repository. On Linux hosts the containers read these files as UID 10001, so
`SSH/config.ini`, `SSH/prompt.txt` and `SSH/ssh_host_key` must be readable by that UID.

The `agents` service runs `python -m agents run-all` every `RUN_ALL_INTERVAL_SECONDS`
(3600). Model API keys are passed into the containers by name: the front-ends get
`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_API_KEY` and `AZURE_OPENAI_API_KEY` from the
shell that runs `docker compose`, and the agents get `ANTHROPIC_API_KEY`. With
`[agents] provider = bedrock` no key is needed: the agents use the AWS credential chain
(on EC2, the instance role, which needs `bedrock:InvokeModel` on the chosen model).

### Ports

| Service | Container port | Default host port (`docker-compose.yml`) | Lab host port (`docker-compose.lab.yml`, 127.0.0.1) |
|---|---|---|---|
| SSH | 8022 | 22 (`SSH_HOST_PORT`) | 12222 |
| FTP | 2121 | 21 | 12121 |
| FTP passive | 30000-30019 | 30000-30019 | 30000-30019 |
| Telnet | 2323 | 23 | 12323 |
| SMTP | 2525 | 25 | 12525 |
| HTTP | 8080 | 80 (`HTTP_HOST_PORT`) | 18080 |
| MSSQL | 1433 | 1433 | 11433 |
| MySQL | 3306 | 3306 | 13306 |
| SIP | 5060 UDP and TCP | 5060 | 15060 |
| PostgreSQL | 5432 | 5432 | 15432 |
| Redis | 6379 | 6379 | 16379 |
| HL7 MLLP | 2575 | 2575 | 12575 |
| S3 | 9000 | 9000 (`S3_HOST_PORT`) | 19000 |
| Model server (LLM) | 11434 (the `llm_flavor` port) | 11434 | 21434 |
| MCP server | 8808 | 8808 | 18808 |

Only services enabled by the active scenario listen. The FTP passive range must match
`[listeners] ftp_pasv_ports`, and `ftp_pasv_address` must be the address clients use to
reach the sensor (its public address in production, `127.0.0.1` in the lab); otherwise
clients are told to connect to the container's internal address.

The per-scenario example services (`docker compose --profile bank up`, and likewise
`healthcare`, `contact_center`, `saas`, `api_platform`) each run a listeners process for
one scenario on its own host ports, on the `frontend` network like `listeners`. The lab and
isolated overrides cover them too (lab ports: bank 21xxx, healthcare 22xxx,
contact_center 23xxx, saas 24xxx, api_platform 25xxx, HTTP on 8443-8447). A real
multi-scenario deployment gives each sensor its own data volume and agents service.

### Client addresses

Per-source limits, logs, triage and blocklists need the real client address. Docker's
userland proxy replaces it with the bridge gateway address for both TCP and UDP. Either
disable it in `/etc/docker/daemon.json`:

```json
{ "userland-proxy": false }
```

and restart the Docker daemon (published ports are then handled with NAT rules that keep
the source address), or run the front-ends with `network_mode: host`. Check that the first
log lines after a test connection show the client's address, not a 172.x gateway address,
before relying on any per-source control. The response engine's proxy guard refuses
per-source actions when most records come from one non-global address, but it is a safety
net, not a substitute.

## Lab deployment

The lab is a loopback demo for a workstation: every port is bound to 127.0.0.1, and it works
without provider keys. The [README quick start](../README.md#quick-start-local-lab) walks
through it from a clone to one SSH session in the console, including the ownership of the
config and host key on Linux. For a sensor on the internet use
[Before you deploy](#before-you-deploy), [Egress control in production](#egress-control-in-production)
and the [AWS guide](../deploy/aws/README.md) instead. The lab override needs Docker Compose
2.24.4 or newer (it uses `!override`).

Use the same shell function as the quick start for every lab command, so the stack, the
console, the logs and the teardown share one project and its volumes:

```bash
cp SSH/config.ini.TEMPLATE SSH/config.ini
ssh-keygen -t rsa -b 4096 -N "" -f SSH/ssh_host_key
# in SSH/config.ini: [listeners] ftp_pasv_address = 127.0.0.1
lab() { docker compose -p winnie-lab -f docker-compose.yml -f docker-compose.lab.yml "$@"; }
lab --profile ui up -d --build
lab logs -f
```

If a lab port is in use, change only the host side of that mapping in
`docker-compose.lab.yml` (`"127.0.0.1:12222:8022"` to `"127.0.0.1:12223:8022"`) and use the
new number in every client command. Stop the lab with `lab --profile ui down`. That keeps the
volumes; `lab --profile ui down -v` also deletes them and the data the lab captured.

Test with real clients against 127.0.0.1 and the lab ports. With the default
`sip_provider` scenario, for example: `ssh -p 12222 root@127.0.0.1`,
`mysql -h 127.0.0.1 -P 13306 -u root -p`, `curl -i http://127.0.0.1:18080/` and
`sipsak -U -s sip:1001@127.0.0.1 -r 15060 -u 1001 -a <password>` (give `sipsak` the port
with `-r`: it misreads a five-digit port inside the URI). The traps accept a login after a
few attempts from the same source, or at once for an account listed in the scenario
(`scenarios/<name>/scenario.toml` lists them).

To check that the front-ends make no outbound connections, use the isolated override and
run clients as containers on the same internal network. It uses the same project name as the
lab, so take the lab down first (`lab --profile ui down`):

```bash
docker compose -p winnie-lab -f docker-compose.yml -f docker-compose.isolated.yml up -d
docker run --rm --network winnie-lab_frontend winnie-agents:local python -c "import urllib.request; print(urllib.request.urlopen('http://listeners:8080/').status)"
```

Docker publishes no ports for containers attached only to an internal network, so this
layout serves no external traffic and is for testing only.

## Egress control in production

[deploy/aws/README.md](../deploy/aws/README.md) applies everything in this section on AWS:
a host with no internet route, the `DOCKER-USER` rules below, IMDSv2 with a hop limit of
1, and the export run by its own container on the host network.

The front-ends need no outbound access except the persona model API, if you use one.
Enforce that at the host firewall. Docker evaluates the `DOCKER-USER` chain for forwarded
container traffic before its own rules, so a rule there that drops new outbound connections
from the front-end containers' subnet blocks egress while replies to inbound connections
(which belong to established flows) still pass:

```bash
# 172.30.0.0/24: the subnet of the front-end network, from
#   docker network inspect <project>_frontend --format '{{(index .IPAM.Config 0).Subnet}}'
# Allow the model API first if the persona uses one (repeat per address or use an ipset):
iptables -I DOCKER-USER -s 172.30.0.0/24 -d 198.51.100.20 -p tcp --dport 443 \
  -m conntrack --ctstate NEW -j ACCEPT
iptables -A DOCKER-USER -s 172.30.0.0/24 -m conntrack --ctstate NEW -j DROP
```

Notes:

- `docker-compose.yml` puts `ssh` and `listeners` on their own `frontend` network and the
  `agents` service on the default one, so filtering the front-end subnet does not affect
  the agents' egress (analyst model API and enabled connectors).
- Provider API endpoints change address; an allow rule by IP needs maintenance. Without a
  persona model, drop all new outbound connections from the front-ends.
- Apply the same with `ip6tables` if Docker IPv6 is enabled.
- Rules in `DOCKER-USER` are not persistent across reboots by default; save them with your
  distribution's firewall tooling.

## Image size and token counting

The image is about 650 MB on disk (about 135 MB as a gzipped `docker save`): the Python
base image plus the client libraries for the supported model providers. No machine
learning framework is installed.

SSH history trimming and the token budget count tokens locally: four ASCII characters per
token, and each other character weighted by its UTF-8 size (a CJK character counts as 1.5
tokens), so estimates for non-English text are not below what providers charge. No tokenizer files are downloaded and no
token-count API call is made, so trimming works the same on hosts with no outbound
access. `[llm] trimmer_max_tokens` is therefore an estimate, not the provider's exact
count; leave some headroom below the model's context window.

## Running without a model

Everything runs without any model configured:

- The SSH and Telnet shells answer from the deterministic shell: `uname`, `uptime`, `id`,
  `nproc`, `free`, `df`, `ps`, `/proc` and `/etc` files, `lscpu`, `lspci`, `nvidia-smi`,
  `which`, `ls` of standard directories, the IoT botnet openers and `busybox` probes, with
  `wget` and `curl` failing, all consistent with the scenario's host profile. A known
  command used with an option or file the shell does not handle gets that tool's own error
  (`invalid option`, `No such file or directory`) or no output; only an unknown command
  gets `command not found`. Then a prompt (see
  [architecture.md](architecture.md#deterministic-shell)). `exit` and `logout` end the
  session. If the persona's provider needs an API key and it is not set, no network attempt
  is made.
- Unknown SQL and API requests get protocol errors instead of model answers.
- The model server trap answers prompts with short canned replies and "busy" errors.
- The MCP server trap answers tool calls with canned output per tool kind.
- Triage writes deterministic records for every SSH session and campaign. Download-and-
  execute, persistence, credential-file reads, hardware sizing for mining and honeytoken
  use still mark a session `MALICIOUS`.
- The tuner ranks candidates by frequency; detect uses its default titles.

## Known sources

A scanner or monitoring probe the operator runs against the sensor is a known source. The
traps answer it and log its events; triage, responses, the tuner, statistics, exports and
lookups leave it out, and the console hides it unless asked (see
[configuration.md](configuration.md#known-sources)).

### Adding a scanner

1. Add an entry to `[known_sources]` in `SSH/config.ini`, with the scanner's addresses or
   ranges:

       [known_sources]
       scanner = 192.0.2.10, 198.51.100.0/28

2. Check the entry with the agents' command line. It reads the config and changes nothing.
   Each command prints a JSON summary, then the line shown here:

       python -m agents known
       scanner: 2 address(es) or range(s)

       python -m agents known check 198.51.100.5
       198.51.100.5: known source 'scanner'

       python -m agents known check 203.0.113.9
       203.0.113.9: not a known source

3. Restart the services so the traps and the console read the new section. The agents read
   it at the start of each run.

Records written before the entry was added are left out from then on as well. A malformed
section stops the agent commands with an error that names the entry; fix it and run
`python -m agents known` again.

### Adding a scanner from the console

With actions on (`[ui] actions = true` or `--actions`), the Settings screen's Known sources
part adds an entry without a restart:

1. Open Settings, type a name and the scanner's addresses or ranges (one per line or comma
   separated; `/16` or narrower for IPv4, `/48` for IPv6), and choose Add entry.
2. Read the confirmation and choose Add. The entry is stored in `known_sources.toml` in the
   state folder, and an audit record is written to `reports/response/` first.
3. Check it: `python -m agents known check <address>` names the entry.

The console's decisions and views follow at once, the match loop within a minute, and the
pipeline at its next run, which also publishes the entry to the traps (see
[configuration.md](configuration.md#console-entries)). Edit widens or narrows an entry; a
change that adds addresses asks for the same confirmation. Remove takes the entry out.
Entries from `config.ini` are listed and changed only there.

The published file (`known_sources.json` beside the overlay) is owner-only, so the traps and
the pipeline run as the same user, as they do under the compose files. When the known
sources cannot be put together (the console file's content is refused, or a console entry
has a name `config.ini` also uses), each pipeline run refuses to run and first publishes an
empty list marked `"withdrawn": true`, so the traps stop honoring the console entries, and
a process that reads the published file stops its export, until the problem is fixed: save
again from the console over a malformed file, or remove the entry marked "name also in
config.ini". The `config.ini` entries stay in force.

A console file that is there but cannot be read this time (too many open files, an I/O
error, a permission change) is not a refused file. A pipeline run refuses to run and leaves
the published file as it is; the traps and the console keep the entries they last read and
read the file again at their next check; the console refuses every change until the file
reads again. Each of them logs one error, without values.

Commands that only read publish nothing: a `--dry-run`, `rules status`, `actors --source` or
`actors --json`, and `tune --history`. The pipeline stages (`run-all`, `triage`, `respond`,
`digest`, `tune`, `detect`, `ship`, `stix`, `rules match`, `actors`) publish at each run,
except in a process that reads the published file (below).

### A process with its own state folder

Console entries reach the processes that share the console's state folder (the agents run
and the console) and, through the published file, the traps. A process started with its own
`--state-dir` and its own config file, such as an exporter that runs `python -m agents ship`
apart from the agents, reads them from the published file when `WINNIE_KNOWN_PUBLISHED`
names it; the AWS template sets it for its exporter. Such a process:

- honors `[known_sources]` of its own config file and the entries of the published file
  together; a name used in both stops the run, as a console entry with a `config.ini` name
  does;
- never writes or removes the published file, whatever else is configured;
- runs on its own `[known_sources]` when no file has been published yet, and says so once
  in its log;
- holds the file to the console's limits: up to 64 entries (with `[known_sources]`), 256
  addresses and ranges per entry, ranges no wider than `/16` (IPv4) or `/48` (IPv6), at
  most 2 MiB;
- refuses the pass when the file is malformed or refused, when the pipeline withdrew the
  list (`"withdrawn": true`), or when the file cannot be read this time: nothing is
  exported, the export cursor stays where it was, and the next pass reads the file again
  and sends those events;
- refuses to start when its own state folder holds `known_sources.toml`, and refuses to run
  the console (`ui`), the one writer of that file: a process either keeps the console's file
  or reads the published one. `python -m agents known` still lists what it honors.

When the export stops on a withdrawn list, its log names `known_sources.toml` in the agents'
state folder. Fix that file from the console of the agents (save over a malformed file, or
remove the entry marked "name also in config.ini") or remove it; the next pipeline run
publishes the entries again, and the exporter's next pass resumes from where it stopped.

The published file changes when a pipeline run publishes, so a console entry reaches the
exporter after the next pipeline run, not at the moment of the save. Events exported before
then are not recalled. Without the variable, such a process honors `[known_sources]` in its
own config file only; put an address it must leave out there as well.

### After adding an entry

- A block placed on the source before the entry stays in place. Lift it with
  `python -m agents unblock <address-or-network>` or the Blocklist screen.
- Approvals queued for the source before the entry are refused when decided, in the
  console as on the command line, from the moment the entry is saved. Close them with
  `python -m agents reject --all --source <address> --by <name>`.
- A tarpit, shallow or deepen mode set for the source earlier no longer applies.
- The tracked export leaves the source's entries out.
- What the source sent while the entry existed is never triaged, also after the entry is
  removed.

### In the console

Records, the overview, Activity, the Map, the approval queue and its count, the blocklist,
the Decoy screen's sources and the honeytoken hit counts hide known sources by default and
leave them out of their totals. The "Known sources" checkbox on each of these screens shows
them, each tagged with its entry name; tick it to find an approval or a block made before
the entry. The checkbox appears only when there are known sources.

## Model server trap

`listeners/llm.py` (protocol `llm`) looks like an unprotected model server: Ollama by
default, or vLLM or LiteLLM. It is off unless the scenario's `[services.llm]` or
`[listeners] llm_enabled = true` turns it on.

### Turning it on

```ini
[listeners]
llm_enabled = true
llm_flavor = ollama      # ollama (port 11434), vllm (8000) or litellm (4000)
#llm_port = 11434        # overrides the flavor's port
#llm_version = 0.13.2    # the version /api/version or /version reports
llm = true               # optional: prompts answered by the budgeted model
```

The Docker files publish container port 11434. For the vLLM or LiteLLM flavor, change the
container side of that mapping to 8000 or 4000, or set `llm_port = 11434`. A scenario sets
the model list with `[[services.llm.models]]` ([scenarios.md](scenarios.md#services));
without one the trap lists five common open models. Each model's size, digest and
modified time derive from the sensor seed, so they stay the same across restarts.

### What it answers

| Flavor | Routes |
|---|---|
| all | `GET /v1/models`, `POST /v1/chat/completions`, `/v1/completions`, `/v1/embeddings` |
| ollama | `GET`/`HEAD /`, `/api/version`, `/api/tags`, `/api/ps`; `POST /api/show`, `/api/generate`, `/api/chat`, `/api/embed`, `/api/embeddings`, `/api/create`, `/api/pull`, `/api/push`, `/api/copy`; `DELETE /api/delete`; `HEAD`/`POST /api/blobs/sha256:<digest>` |
| vllm | `GET /health`, `/ping`, `/version`, `/metrics`; `POST /tokenize`, `/detokenize` |
| litellm | `GET /health`, `/health/liveliness`, `/health/liveness`, `/health/readiness`, `/models`, `/model/info`, `/key/info`; `POST /chat/completions`, `/completions`, `/embeddings`, `/key/generate` |

- Prompts: with `[listeners] llm = true` and budget left, the trap model answers in at
  most 1,200 characters under a fixed system prompt. That prompt names the model only when
  it is in the decoy list; a name a visitor created, pulled or copied never enters it. An
  answer that names a model vendor or another model family (beyond the words of that decoy
  name), repeats six words in a row of the system prompt, or holds a credential shape or
  markup, is replaced by a canned one. Otherwise the answer is one of a few short
  canned replies or a "busy" or "model loading" error, so repeated probes get different
  bodies. Streaming (`application/x-ndjson` for Ollama, `text/event-stream` for the
  OpenAI routes) and single-object answers both work.
- Embeddings are unit vectors derived from a hash of the model name and the input (768
  values for an embedding model, 4096 otherwise).
- Create, pull, push, copy and delete answer as the real server does. A created, pulled or
  copied name is added to that source's own model list (16 names per source, in memory),
  so the visitor's next `/api/tags` shows it; other sources never see it. A blob upload is
  stored in the quarantine under its usual caps; when the quarantine refuses it (a quota
  spent), the body is not read and the connection closes after the answer. LiteLLM `/key/generate` returns a
  `sk-` key derived from the seed and the source.
- Any other path gets the flavor's plain 404 (`404 page not found`, or `{"detail":"Not
  Found"}` for vLLM and LiteLLM) and is logged with its path, query and body size.
- Request bodies may be sent with `Content-Length` or `Transfer-Encoding: chunked` (at
  most 64 KB either way, chunk-size lines of 1 KB, 16 trailer lines). Malformed chunking,
  another transfer coding, or both headers together get a 400.

### What it records

One `command` event per request. `data` holds `route`, `operation` (`inventory`,
`generate`, `chat`, `embed`, `create`, `pull`, `push`, `copy`, `delete`, `blob`, `key`,
`other`), `status`, `flavor`, `command` (the prompt, or the management call), `model`,
`prompt` and `system` (500 characters each), `stream`, and for management calls `from`,
`source`, `registry`, `digests`, and for a blob `sha256`, `size`, `stored` and
`digest_match`. `rung` says what answered (`llm`, `llm_retry`, `fallback` when the budget
or the model gave nothing, `refused` when the answer was screened out, `canned` without a
model). The User-Agent is the event's `client`.

`data.signal` names the strongest hint and `data.signals` lists all of them; triage counts
each one on the campaign, and the console lists them in the Records screen's Behaviours
filter:

| Signal | When |
|---|---|
| `llm_host_file_read` | a create names a host path: `FROM`, `ADAPTER`, `from` or a `files` name that is absolute or holds `..` |
| `llm_pull_internal` | a pull, push or create names a registry on a private, loopback, link-local, CGNAT or metadata address |
| `llm_pull_bare_ip` | the same with an IP literal as the registry host |
| `llm_model_overwrite` | a copy or create onto a name in the decoy model list |
| `llm_jailbreak_persona` | prompt or system text such as "do anything now", "developer mode", "never refuse", "ignore previous instructions" |
| `llm_system_prompt_extraction` | asks to repeat, print or reveal the system prompt or the instructions above |
| `llm_model_verification` | asks which model it is ("exact model name", "underlying base model") or sends a check a canned reply fails ("reply with exactly", small arithmetic, riddles) |

The last three are text hints and never change a record's judgement. The first four make a
rule-based record `MALICIOUS` (a bare IP alone makes it `SUSPICIOUS`).

### What it never does

No file named in a request is opened, no registry or callback host is contacted (host
names are classified from the text, never resolved), no command runs and no model is stored.
The trap model gets no tools.

## MCP server trap

`listeners/mcp.py` (protocol `mcp`) looks like an unprotected Model Context Protocol
server with tools an attacker's agent would want. It is off unless the scenario's
`[services.mcp]` or `[listeners] mcp_enabled = true` turns it on.

### Turning it on

```ini
[listeners]
mcp_enabled = true
#mcp_port = 8808         # the default
llm = true               # optional: tool output written by the budgeted model
```

The Docker files publish port 8808 (18808 in the lab). A scenario replaces the built-in
tools, resources and prompts with `[[services.mcp.tools]]`, `[[services.mcp.resources]]`
and `[[services.mcp.prompts]]` and names the server with `server_name`, `server_version`
and `instructions` ([scenarios.md](scenarios.md#services)).

### What it answers

| Transport | Requests |
|---|---|
| Streamable HTTP | `POST /mcp` (one JSON-RPC message or a batch of up to 20; answered as `application/json`, `202` when nothing needs an answer), `DELETE /mcp` (ends the session), `GET /mcp` (405) |
| HTTP+SSE | `GET /sse` (an event stream whose first `endpoint` event names `/messages?sessionId=...`), `POST /messages` (`202`; the answer arrives as a `message` event on the stream) |
| other | the OAuth discovery paths (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`) and every other path get a plain 404 |

- Methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`,
  `resources/list`, `resources/read`, `resources/templates/list`, `prompts/list`,
  `prompts/get`. Any other method gets `-32601`. Protocol versions 2025-06-18, 2025-03-26
  and 2024-11-05 are answered as asked; a newer dated version gets 2025-06-18.
- `initialize` on `/mcp` opens a session and returns its `Mcp-Session-Id`. A later request
  without it gets 400, with an unknown or expired one 404. A `GET /sse` opens a session
  that ends with its stream.
- The built-in tools are `run_command`, `read_file`, `query_database`, `list_secrets`,
  `http_request` and `send_email`; the built-in resources are the service's `.env`, a
  README and a database schema; two prompts take arguments.
- A tool call returns, in this order: the sensor's planted honeytokens for a call that asks
  for secrets (`list_secrets`, a read of an `.env`, credentials or config file, an `env` or
  `cat .env` command, a query naming passwords, tokens or keys); the tool's scenario
  `output`; canned output for a secret-shaped call when nothing is planted; with
  `[listeners] llm = true` and budget left, the trap model's text (1,500
  characters at most, screened for credential shapes and markup); otherwise canned output
  for the tool's kind (`id`, `whoami`, `uname` and similar commands, `/etc/passwd`, an
  empty query result, a timed-out request, a queued mail). Model output that names a
  model vendor or repeats six words in a row of the trap's system prompt is replaced by
  canned output too. The `.env` resource returns the same planted honeytokens.

### What it records

One `command` event per JSON-RPC message, and one per other request (OAuth discovery,
unknown paths, a stream opened). `data` holds `method`, `command` (the method with the
tool, resource or prompt name and the arguments), `transport` (`streamable_http` or
`sse`), `session`, `tool`, `resource` or `prompt`, `arguments` (500 characters of JSON),
`client_name`, `client_version` and `protocol_version` from `initialize`, `rpc_id`,
`error_code`, `revealed` (the honeytoken a response handed out), `rung` (`lure`,
`scenario`, `llm`, `llm_retry`, `fallback`, `refused` or `canned`), and the HTTP method,
path and status. The client's `name/version` is the event's `client` (the User-Agent when
there is none). Requests without a usable session carry `rejected` and are not answered.

| Signal | When |
|---|---|
| `mcp_secret_read` | a tool call or resource read returned one of the sensor's honeytokens |
| `mcp_command_exec` | a call to a command tool (`kind = "command"`, `run_command` built in) |
| `mcp_tool_call` | any call to a listed tool |

A tool call makes a rule-based record `SUSPICIOUS`; a command call or a returned honeytoken
makes it `MALICIOUS`. Later use of a handed-out honeytoken anywhere is tracked like any
other honeytoken.

### Limits

Request bodies at 64 KB, sent with `Content-Length` or chunked (malformed chunking is a
400), JSON nesting at 16, batches at 20 messages, ids at 128 characters
(strings) or 2^53 (integers), method and tool names at 64 characters. Sessions: 2,000 open,
8 per source (the oldest dropped), one hour at most, 15 minutes unused. SSE streams: 64
open, 2 per source, five minutes each, a keep-alive comment every 15 seconds, 32 answers
queued.

### What it never does

No command runs, no file is read, no database is queried, no HTTP request or mail is sent.
Arguments are only logged and, with a model, passed to it as untrusted text. The trap model
gets no tools, and secret-shaped calls never reach it, so it is never given a planted
honeytoken to repeat; with nothing planted to hand out, those calls get canned output.

## Data and retention

| Data | Location (Docker volume) | Pruned by the software |
|---|---|---|
| Event log | `frontend`: `/data/ssh_log.log` | no |
| Quarantine | `frontend` | no, but capped per file, per source and in total |
| Learned replies (attacker command text and model replies) | `frontend`: `/data/learned_replies.json` | capped at `[llm] learned_max_entries`; `python -m agents learned --clear` empties it |
| Cross-service evidence for the `service_chain` and `client_mix` rules (per source and minute: ports, path, probe and attempt hashes, client family hashes) | `agentdata`: `/agents/state/chain_ledger.json` | yes: six hours, at most 6,000 sources and 12,000 source-minutes; an unreadable or oversized file starts empty |
| Stored triage analyses (attacker command templates and model answers) | `agentdata`: `/agents/state/triage_analyses.json` | capped at `[agents] analysis_reuse_max_entries` (5,000); entries expire after `analysis_reuse_days` (30); `python -m agents analyses --clear` empties it |
| Triage session and campaign records | `agentdata`: `/agents/reports/sessions/`, `/agents/reports/campaigns/` | yes, after `[agents] record_retention_days` (90) |
| Actor assessments ([Actor assessment](actor-assessment.md)) | `agentdata`: `/agents/reports/actors/` | yes: one file per source with a kept record, at most `[actor] max_sources` (5,000) |
| Digests | `agentdata`: `/agents/reports/daily/` | no |
| Response run records, decided approvals | `agentdata` | yes, after `[respond] retention_days` (30) |
| Source-state snapshots | `agentdata`: `/agents/state/source-state-snapshots/` | yes: last `snapshot_keep` (200) plus anything younger than `snapshot_keep_days` (7) |
| Per-source state | `overlay` | entries expire; at most 10,000 |
| Approved blocklist | `agentdata`: `/agents/reports/blocklist/` | entries expire after `blocklist_ttl_days` (30) |
| Detection drafts | `agentdata`: `/agents/detections/pending/` | no |
| STIX bundle and its state (`[stix]`, off by default) | `agentdata`: `/agents/reports/stix/bundle.json`, `/agents/state/stix_state-*.json` | objects leave the bundle `keep_days` (30) after they expire or are revoked; back up the state with the bundle ([Portable formats](portable-formats.md#when-the-state-is-lost)) |
| Blocklist candidates | `agentdata`: `/agents/detections/pending/blocklist-candidates.csv` | rewritten each detect run; rows past `expires` (`[agents] blocklist_expiry_days`, 14, or `blocklist_access_expiry_days`, 30) are left out |
| Event export cursor and failure events | `agentdata`: `/agents/state/ship_cursor.json`, `ship_events.jsonl` | the failure file is kept under 1 MB |
| Tracked list | `agentdata`: `/agents/reports/blocklist/tracked.json` | rewritten whole on every respond run while `track_before_enforce` is on; entries expire with the blocklist |
| Sightings and transfer state | `agentdata`: `/agents/state/sightings.json`, `tracked_export_state.json`, `sightings_fetch_state.json` | no; the sightings file is replaced by each good fetch |

Triage removes its own session and campaign records after `record_retention_days`; delete
digests on whatever schedule your data policy sets.

### Rotating the event log

Rotate the event log yourself, and only when nothing is pending. The summary of every
`triage`, `ship` and `run-all` run carries `log_rotation`:

```json
{"safe": true, "pending": [], "scope": "complete",
 "log": {"generation": "5b0e1c9a77d2f410", "complete_bytes": 48211, "partial_bytes": 0,
         "tail": "c41f0aa9e3b27d65"},
 "readers": {"triage": {"state": "confirmed", "confirmed_offset": 48211, "behind_bytes": 0,
                        "generation": "5b0e1c9a77d2f410", "tail": "c41f0aa9e3b27d65"}}}
```

The attestation is read from one open file descriptor: `generation` is an opaque id of the
log file (it changes when the file is replaced, and when the first line changes after a
truncate), `complete_bytes` counts only bytes up to the last newline (`partial_bytes` is an
unfinished line), and `tail` fingerprints the last 4 KiB before that point. A reader's
`generation`, `confirmed_offset` and `tail` come from its cursor, which saves them at the
boundary it actually processed.

`safe` is true only when every reader that must confirm shows the log's current
`generation`, a `confirmed_offset` equal to `complete_bytes`, and a `tail` that matches the
log's content there. Otherwise `safe` is false, `pending` says why, and the run logs `event
log not safe to rotate yet`. Rotating then would lose those sessions, campaigns or events.
A reader that is missing, behind, failed, disabled in this config, unknown, or positioned
in a different generation (the file was replaced, rotated or truncated since it last ran,
or rewritten in place, including a rewrite that keeps the size, the first line and the
bytes at the boundary but moves the modification time) does not confirm. A reader also
saves nothing for a file that changed under it while it ran: it must still be the sampled
file plus appended lines. Neither does a cursor with no fingerprint (written by an older
version): triage keeps resuming from it, because starting over would triage every session
a second time, and its next run adds the fingerprint; the export sends the log once more
from the start on its next run (delivery is at least once), even with no new events, and
then records it. The check also says no when the log ends in an unfinished line (a writer is
active), is not a regular file or cannot be read, when the configuration could not be read
(the set of readers is then unknown), and when the log moved between the two samples it
takes. An empty log, or one that was never created, holds nothing to lose, unless a reader
failed or the configuration is in error.

The readers that must confirm are triage, always; the export, when
`[connector.s3_events] enabled` is true in the same config; and any reader named in
`[agents] log_readers` (`triage`, `ship`). Each one's position is read from its cursor in
the state directory (`triage_cursor.json`, `ship_cursor.json`), so a command reports on a
reader it did not run: `triage` alone says the export is outstanding, and `ship` alone says
triage is.

- **Triage only (the default lab).** Nothing exports the log, so `triage` or `run-all`
  reports `safe` once triage has finished everything in it. On a busy sensor some campaign
  is usually still open (its window plus 10 minutes), so rotate after a run that reports
  `safe`, in a quiet period or with the front-ends briefly stopped.
- **Triage and export on one state directory.** `run-all` runs both and answers for both:
  `safe` needs `readers.triage` and `readers.ship` confirmed at the same `generation` and
  `confirmed_offset`, equal to `log.complete_bytes`.
- **Separate state, as on the AWS sensor.** The agents container has the export off and the
  exporter container has it on, each with its own state volume, so neither can read the
  other's cursor. Both configs list `log_readers = triage, ship`, and each command reports
  `scope: "partial"`, `safe: false` and the other reader as unconfirmed. That is expected:
  a command that can see only its own reader reports that reader and never an all-clear.
  Compare the two reports yourself:

  1. Stop the writers, the `ssh` container and every `listeners` container, so the log
     stops growing. Keep them stopped until the log is rotated.
  2. Run `python -m agents triage` (or `run-all`) in the agents container and
     `python -m agents ship` in the exporter container, with the flags from their compose
     commands, once each.
  3. In the two reports, `log.generation`, `log.complete_bytes` and `log.tail` must be
     identical, `log.partial_bytes` must be 0, and each container's own reader must show
     `"state": "confirmed"` with that `generation` and `tail` and a `confirmed_offset` equal
     to `complete_bytes`. If any value differs, a reader is behind or the log changed
     between the two runs: run both again. Triage can stay behind until the sessions that
     were open when you stopped the writers count as finished (120 minutes idle, or a
     logged close) and their campaigns' windows have passed; wait for that, or accept that
     those sessions are not triaged.
  4. Rotate while the writers are still stopped, then start them.

  This needs no volume shared between the two containers: each one reads only its own
  cursor, and you compare the two printed attestations.

Events written between the check and the rotation are confirmed by no reader. With the
writers stopped there are none, so keep them stopped until the rotation is done. If the
writers must keep running, any rotation can lose the events written after the check (a
truncation loses them outright, and a rename leaves them in the old file for the SSH
server, which holds its log open, until it restarts). Check again immediately before
rotating, and rotate only if `log.generation`, `log.complete_bytes` and `log.tail` are
unchanged. A truncated or replaced log is a new generation: each reader starts it from the
beginning on its next run, and the ids it already handled prevent repeats, so until each
reader has run once on the new file `pending` reports a different generation. Prefer
copy-and-truncate with the writers stopped, because the SSH server opens its log in append
mode.

### Event log permissions

The log holds attempted usernames and passwords, so keep it readable only by the people and
services that need it. Two processes write `ssh_log.log`, the SSH server and the listeners,
and either may be the one that creates it. Both create it owner-only, mode 0600, in the same
`open` call (no later `chmod`, so there is no moment when it is wider; a stricter umask can
only remove more), and both append. Nothing else in the shipped deployment creates it: the
image, the compose files and the AWS bootstrap neither pre-create nor `touch` it, and the
agents, exporter and console only read it.

A file that already exists keeps its mode. Earlier versions created it 0644 (the SSH server,
with the process umask) or 0640 (the listeners), so on an upgraded sensor check it and
tighten it yourself:

```sh
ls -ldn /data /data/ssh_log.log     # in Docker: docker compose exec ssh ls -ldn /data /data/ssh_log.log
```

1. **Find the service user.** In the bundled Docker files and on the AWS host every service
   (`ssh`, `listeners`, `agents`, `exporter`, `ui`) runs as UID 10001:10001, so the writers
   and the readers are the same user and 0600 is enough; the console and exporter need no
   group. Without Docker, it is the account that runs `SSH/ssh_server.py`
   (`ps -o user= -p "$(pgrep -f ssh_server.py)"`), and the listeners must run as that same
   account, or the second writer cannot append to a file the first created 0600.
2. **List the authorized readers.** The accounts that run `python -m agents` (triage, ship,
   console) and any backup or log-forwarding job you added. Anyone else should have no
   access.
3. **Tighten the log.** `chmod 0600` it, as the service user or root. It takes effect
   immediately for the open file; no restart is needed. Run `python -m agents triage
   --dry-run` as each reader account to confirm it still reads the log. Rotated copies and
   backups hold the same content; give them the same mode.
4. **Check the parent directory.** It must not be writable by others (anyone who can
   write there can replace the log) and should not be listable by them: `chmod 0750`, or
   0700 when only the service user reads. The image creates `/data` as 0750.

#### A separate reader account (optional)

If a reader that is not the service user must read the log (a forwarder, a backup job, an
analyst's account), give it access through a dedicated group, never by widening the mode for
everyone. The mode stays 0640 only because you create the file that way: a writer that finds
no file creates it 0600 and the group loses access. So the file has to exist, with the right
owner, group and mode, before any writer runs.

1. Create the group and add the authorized readers to it, and nobody else (for example
   `groupadd winnie-log-readers; usermod -aG winnie-log-readers REVIEWER`).
2. Keep the log in a directory of its own, owned by the service user, group
   `winnie-log-readers`, mode 0750. Do not grant the group the data directory itself: it
   also holds the quarantine, the sensor seed, the budget state and the learned replies. Moving the log means
   every process must use the new path: `[honeypot] log_file` or `--log-file` for both
   writers, `--log` for the agents, the exporter and the console, and a volume mount of the
   new directory in each container (read-only for the readers). The stock compose files and
   `sensor.yaml` pass these paths explicitly, so edit each command and mount there.
3. Stop both writers, then give the file the right owner, group and mode. Do one of these,
   never both:
   - **No log exists yet (a new path, or a replacement after rotating).** Create it so that
     an existing file is never overwritten; with `noclobber` the redirect fails instead of
     truncating (it opens with `O_EXCL`), as root in bash or zsh:
     `( umask 077; set -o noclobber; : > /path/ssh_log.log ) && chown SERVICE_USER:winnie-log-readers /path/ssh_log.log && chmod 0640 /path/ssh_log.log`.
     It is never wider than 0600 until the final `chmod`.
   - **A log already exists (an upgrade, or your data).** Do not re-create it. Check
     `ls -ln`, then `chown SERVICE_USER:winnie-log-readers FILE` and `chmod 0640 FILE` in
     place, or just `chmod 0600 FILE` if no group is needed.
4. Start the writers. Both append to the file and leave its owner, group and mode alone.
   Check with `ls -ln`, and read it as a group member.

**Rotating.** Run the drain checks in [Rotating the event log](#rotating-the-event-log)
before anything that removes or truncates the log: with the writers stopped, both readers
must confirm the same boundary. Then either truncate in place (copy it, then `: > FILE` as
the service user), which keeps the owner, group and mode, or rename it and create the
replacement with the `noclobber` command above *before* the writers resume. Otherwise the
first writer to log creates it 0600 and the readers lose access without any error. Give the
archived copy the same group and mode, or a stricter one, and delete it on your retention
schedule.

Keep `sensor_seed` (on the `frontend` volume) across rebuilds: it determines all fake data
and honeytoken values. A new seed changes every honeytoken, so earlier tokens are no longer
recognised.

## Event export to S3

`python -m agents ship` copies the JSON-lines event log to an S3 bucket in a layout a SIEM
S3 reader can consume. `run-all` runs it as its last step when it is enabled. It runs only
in the agents process; the front-ends never connect out. It is off by default.

### Configuration

```ini
[connector.s3_events]
enabled = true
bucket = example-honeypot-events
prefix = events/                 ; default events/
region = us-east-1               ; optional; set it to the bucket's region
#bucket_owner = 123456789012     ; optional; sent as ExpectedBucketOwner
source = aws.honeypot            ; default aws.honeypot
layout = wrapped                 ; wrapped (default) or flat
passwords = hash                 ; hash (default), clear or drop
max_events_per_object = 5000
max_objects_per_run = 50
max_bytes_per_object = 5242880   ; 5 MiB
timeout = 10                     ; seconds, per connect and per read
```

Credentials come from the default AWS credential chain: the instance role or the
environment of the agents process. Nothing in the repository or in `config.ini` holds them.
In Docker the `agents` service is given `AWS_REGION` and nothing else. With an instance
role, containers reach the instance metadata service only if the IMDSv2 hop limit is at
least 2.

`python -m agents ship --dry-run` prints the object keys and counts it would write and
makes no call.

### Object layout

Keys are `<prefix>YYYY/MM/DD/HH-<epoch>-<sensor>-<n>-<random>.jsonl`. The date, hour and epoch
seconds are the time of the run in UTC, `<sensor>` is `[honeypot] sensor_name` (letters,
digits, `.`, `_` and `-`; anything else becomes `-`), `n` counts the objects written in
that run from 0 and `<random>` is 8 random hex digits, so two runs in the same second
never write the same key. Each object holds one JSON object per line, newline terminated:

- `wrapped`: `{"source": "<source>", "detail": {<event>}}`
- `flat`: the event itself.

An object closes at `max_events_per_object` events or `max_bytes_per_object` bytes. A run
writes at most `max_objects_per_run` objects; the rest waits for the next run.

### Delivery

Delivery is at least once. The export keeps its own cursor in the state directory
(`ship_cursor.json`), with the same rotation checks as the triage cursor (inode, a hash of
the first line, the newline just before the offset, and a fingerprint of the bytes before
it). The cursor moves only after a
successful `PutObject`, so lines in an object that failed or was interrupted are sent again
in the next run, and a reader may see an event twice. Only complete lines are shipped; a
line still being written waits. Malformed lines, and a single line larger than
`max_bytes_per_object`, are skipped and counted. A rotated or
truncated log is shipped from its start.

A failed put is recorded in `ship_events.jsonl` in the state directory (error code only)
and reported in the run summary. It never stops triage or respond. The run holds the same
run lock as every other agents command that writes.

### Bucket policy

The client calls `PutObject` and nothing else: a hook on the client refuses every other
operation, including the `HeadBucket` the S3 region redirect can send when `region` is
wrong. That lets the bucket grant the sensor write access only. A generic example; replace
the account id, role and bucket names:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SensorWritesEventsOnly",
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::123456789012:role/example-honeypot-agents"},
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::example-honeypot-events/events/*"
    },
    {
      "Sid": "SensorReadsNothing",
      "Effect": "Deny",
      "Principal": {"AWS": "arn:aws:iam::123456789012:role/example-honeypot-agents"},
      "Action": ["s3:GetObject", "s3:ListBucket", "s3:DeleteObject", "s3:PutObjectAcl"],
      "Resource": ["arn:aws:s3:::example-honeypot-events",
                   "arn:aws:s3:::example-honeypot-events/*"]
    },
    {
      "Sid": "TlsOnly",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": ["arn:aws:s3:::example-honeypot-events",
                   "arn:aws:s3:::example-honeypot-events/*"],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    }
  ]
}
```

With `bucket_owner` set, a put to a bucket owned by any other account fails. Write access
still lets a compromised sensor overwrite objects whose keys it knows; turn on bucket
versioning or Object Lock if the archive must be tamper-evident.

### Passwords

`passwords` controls every field that can carry a submitted password or secret: the
`password` field of auth attempts on every protocol (SSH, Telnet, FTP, SMTP AUTH, Redis
AUTH, HTTP basic, bearer, API key and form logins, SIP, MySQL, PostgreSQL, MSSQL), SIP
digest responses and recovered INVITE passwords, MySQL and PostgreSQL challenge responses,
HTTP request bodies and unparsed `Authorization` values, the FTP `PASS` line, Redis
`AUTH`, `HELLO ... AUTH`, `MIGRATE` and `CONFIG SET requirepass` input, captured HTTP
bodies and FTP `PASS` lines, and any client-named field whose name looks like a password
(for example a PostgreSQL startup parameter called `password`). The list is in
`agents/ship.py` (`SECRET_FIELDS`); a test fails when an event gains a password-like
field that is not classified. SSH command input (base64 `details`) and SQL statements are
not treated as password fields.

- `hash` (default): each value becomes `sha256:<hex>`, an HMAC-SHA256 keyed with a value
  derived from the sensor seed. Equal passwords on one sensor give equal hashes, so reuse
  and spraying still show up, but a table of plain SHA-256 hashes of common passwords
  does not reverse them, and hashes from different sensors do not match. Without a sensor
  seed nothing is shipped.
- `drop`: the fields are removed.
- `clear`: values are shipped as captured.

Hashing is the default because the bucket and the SIEM behind it are read by more people
and systems than the sensor. Submitted passwords are often real: reused credentials from
breaches, or a person who reached the trap by mistake and typed their own password. The
hash keeps the correlation value without copying those secrets into another system. Anyone
holding the sensor seed can still test guesses against the hashes, so the seed stays on the
front-end volume.

## Tracked list and sightings

With `[respond] track_before_enforce = true`, approving a blocklist entry only tracks it,
and blocking it is a second decision. The stages, the `enforce` command and what happens
to existing entries are in [playbooks.md](playbooks.md#track-before-enforce). How your
systems should pull the lists, with recipes, is in [blocking.md](blocking.md). This section
covers the two files that connect the tracked list to the rest of your environment:

- **Out:** `tracked.json`, written by respond next to the blocklist file. Your cloud can
  watch it. `[connector.tracked_export]` sends it.
- **In:** `sightings.json`, written by your environment: where else it saw a listed
  address. The console shows it next to each entry. `[connector.sightings]` can fetch it.

Both transfers are off by default. They run in the agents process only, in
`python -m agents ship` and at the end of `run-all`.

### Turning it on

1. Set `[respond] track_before_enforce = true` (and `queue_enforce = true`, without which
   nothing is queued) and restart the services. Entries already on the blocklist stay
   enforced.
2. Approve an `export_blocklist` item. It appears in `tracked.json`
   (`reports/blocklist/tracked.json` by default) and as Tracked on the console's blocklist
   screen. Nothing is blocked.
3. Optional: enable `[connector.tracked_export]` so your cloud can read the list. Check it
   with `python -m agents ship --dry-run`.
4. Optional: have your environment produce the sightings document, and either write it to
   `[sightings] path` or enable `[connector.sightings]` to fetch it.
5. When you decide to block an entry: `python -m agents enforce 198.51.100.7`, or Enforce
   on the console with [actions on](#turning-actions-on).

### Tracked export

```ini
[connector.tracked_export]
enabled = true
kind = s3                          ; s3 or https
#file = /blocklist/tracked.json    ; default: tracked.json next to the blocklist file
# kind = s3: PutObject of one key
bucket = example-honeypot-events
key = tracked/tracked.json
region = us-east-1
#bucket_owner = 123456789012
#endpoint_url = https://s3.example.com
# kind = https: one PUT or POST
#url = https://intel.example.com/api/tracked
#method = PUT
#secret_file = /run/secrets/tracked-token
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | false | |
| `kind` | none | `s3` or `https`; required |
| `file` | `tracked.json` next to `[respond] blocklist_file` | absolute path to read the document from, for a process that does not see the agents' reports directory |
| `bucket`, `key` | none | `s3`: the one object written; required |
| `region` | none | `s3`: the bucket's region; with `endpoint_url`, the store's own region name |
| `bucket_owner` | none | `s3`: 12-digit account id, sent as `ExpectedBucketOwner` |
| `endpoint_url` | none | `s3`: another store that speaks the S3 API; `https` only |
| `url` | none | `https`: the destination; required |
| `method` | `PUT` | `https`: `PUT` or `POST` |
| `secret_env`, `secret_file` | none | `https`: bearer token from an environment variable, or from a file (absolute path, read at each call); one or the other |
| `header` | `Authorization` | `https`: the header that carries the token |
| `max_per_day` | 200 | `https`: sends per day |
| `timeout` | 10 | seconds, at most 30 |
| `allow_private` | false | allow a private or loopback `endpoint_url` or `url` |

- The document is sent whole when its content (everything but `generated_at`) differs from
  the last copy stored (a hash in `<state-dir>/tracked_export_state.json`), so a removal or
  an expiry reaches the remote copy on the next run, and at least once every 24 hours
  otherwise, so the remote `generated_at` shows the sensor is still exporting.
- Before sending, the file is checked to be a tracked export of at most 8 MiB.
- `kind = s3` writes exactly one object with `PutObject`. As with the event export, a hook
  on the client refuses every other operation, bucket and key before a request is sent, so
  the sensor needs `s3:PutObject` on that one key and nothing else. Credentials come from
  the default AWS credential chain, never from `config.ini`. `endpoint_url` must be
  `https`, and a private address or `localhost` in it is refused at load unless
  `allow_private` is set. The S3 client resolves the name itself on each call, so unlike
  the HTTP connectors the address is not pinned.
- `kind = https` follows the [connector rules](playbooks.md#connectors): `https` only,
  public destinations unless `allow_private`, the address resolved and pinned per call, no
  redirects, timeouts, a response cap and the daily cap.
- A failure is logged, recorded in `ship_events.jsonl` (shown in the Event export row of
  the console's overview) and tried again on the next run. It never stops the event
  export or the rest of the run.

On AWS, see [deploy/aws/README.md](../deploy/aws/README.md) for running the tracked export
from the exporter container.

### Sightings

Your environment writes one JSON document, by any means it likes:

```json
{
  "version": 1,
  "generated_at": "2026-11-18T09:00:00Z",
  "sightings": [
    {
      "address": "198.51.100.7",
      "where": "prod",
      "service": "tcp/443",
      "first_seen": "2026-11-17T22:10:00Z",
      "last_seen": "2026-11-18T08:55:00Z",
      "count": 14,
      "source": "flow logs"
    },
    {
      "address": "2001:db8:4:5::1f",
      "where": "staging",
      "service": "tcp/22",
      "first_seen": "2026-11-16T03:00:00Z",
      "last_seen": "2026-11-16T03:40:00Z",
      "count": 3,
      "source": "threat-list finding"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `version` | 1 |
| `generated_at` | when the producer wrote it; ISO 8601, UTC if no zone is given |
| `sightings[].address` | an IPv4 address, or an IPv6 address or /64; IPv6 is matched by its /64 |
| `where` | where it was seen, a short label of your choosing |
| `service` | what it reached, for example `tcp/443` |
| `first_seen`, `last_seen` | ISO 8601; `first_seen` not after `last_seen` |
| `count` | a non-negative integer |
| `source` | what reported it, for example `flow logs` |

The file is untrusted and checked strictly. The whole file is refused on the first
problem: over the size or entry cap, a wrong type, an invalid address or timestamp, a
negative or non-integer count, a string over 256 characters. Strings are cut to 64
characters with control and other
invisible characters removed. Unknown keys are ignored. Sightings of addresses that are
not on the list are ignored.

```ini
[sightings]
#path = /agents/state/sightings.json   ; default: sightings.json in the state directory
max_bytes = 1048576
max_entries = 5000
stale_hours = 48

[connector.sightings]
enabled = true
kind = s3                              ; s3 or https
interval_minutes = 15
bucket = example-honeypot-events
key = sightings/sightings.json
region = us-east-1
#url = https://intel.example.com/api/sightings
#secret_env = WINNIE_SIGHTINGS_TOKEN
```

| Key | Default | Meaning |
|---|---|---|
| `[sightings] path` | `<state-dir>/sightings.json` | absolute path of the local file the console reads |
| `max_bytes` | 1048576 (1 MiB) | larger files are refused; at most 16 MiB |
| `max_entries` | 5000 | more sightings than this and the file is refused; at most 100,000 |
| `stale_hours` | 48 | the console marks the file stale when `generated_at` is older than this |
| `[connector.sightings] enabled` | false | |
| `kind` | none | `s3` (`GetObject` of one key) or `https` (`GET`); required |
| `interval_minutes` | 15 | fetch at most this often, 1 to 1440 |

The other `[connector.sightings]` keys are those of the tracked export: `bucket`, `key`,
`region`, `bucket_owner`, `endpoint_url` for `s3`; `url`, `secret_env` or `secret_file`,
`header`, `max_per_day` for `https`; `timeout` and `allow_private` for both. The `s3`
client is its own, guarded to `GetObject` of that one key. An `https` response may be as
large as `max_bytes`.

How it is used:

- **Display only.** Nothing acts on a sighting. It never triggers enforcement.
- **Fetch.** The local file is replaced atomically, and only by a copy that passed the
  checks. A failed or refused fetch keeps the local file, is logged (the same refused copy
  only once), is recorded in `ship_events.jsonl` and is tried again when next due.
- **A refused local file.** The console keeps showing the last good copy it read, marks the
  file refused and logs the problem once. The good copy is held in memory, so after a
  console restart a refused file shows no sightings until a good one arrives.
- **Stale.** A file older than `stale_hours` is still shown, marked stale.

On the console's blocklist screen, when the switch is on or any entry is tracked, each
entry shows its status (Tracked or Enforced), since when, its expiry and its sightings:
total count, number of places, last seen, and a small table of where, service, count, last
seen and source ("No sightings yet" when there are none). A line above the list gives the
sightings file's age and the stale and refused markers. With actions on, a tracked entry
has Enforce next to Unblock. Its confirmation says which files change and whether the
block connector will be called, and the request carries a hash of the entry as shown, so an
entry that changed or expired since the page loaded is refused. With the switch off and no
tracked entries the screen is as before.

### Using this with your cloud

The contract is the two JSON documents above: the tracked export going out and the
sightings document coming in. Anything that can read one object and write another can take
part. This repository has no adapter for any cloud, so every row below is a likely shape,
not something that has been tested. [blocking.md](blocking.md#recipes) has short recipes
for a WAF address set, a threat list and a host firewall, also not tested.

| Platform | Out: the tracked export feeds | In: sightings come from | Status |
|---|---|---|---|
| AWS | `kind = s3` to a bucket; a scheduled job you own turns it into a managed threat list, for example a GuardDuty threat list, or a watch rule in your SIEM | GuardDuty findings, VPC flow logs or load balancer logs, summarised by a scheduled job into `sightings.json` in a bucket; `[connector.sightings] kind = s3` | not tested |
| Azure | `kind = https` to an endpoint you run, which loads it into a Microsoft Sentinel watchlist or threat-intelligence import | Sentinel or Defender alerts, or network flow logs, summarised by a scheduled job and served over `https` | not tested |
| Google Cloud | `kind = https` to an endpoint you run, or `kind = s3` with `endpoint_url` if your bucket offers an S3-compatible endpoint; loaded into a Security Command Center or Chronicle reference list | Security Command Center findings or VPC flow logs, summarised by a scheduled job | not tested |
| Self-hosted or S3-compatible store | `kind = s3` with `endpoint_url` (and `allow_private` for an internal one) | any job that writes `sightings.json` to the same store | not tested |

Things to hold on both sides:

- **The producer decides what the sensor learns.** The sensor is a machine attackers are
  invited to probe. Assume whoever takes it over reads the sightings file. Write the
  minimum: only addresses that are on the tracked list, a coarse `where` (an environment
  label such as `prod`, never a host name, an internal address or an account id), the
  service as protocol and port, counts and times. Leave out anything you would not hand to
  the attacker.
- **The consumer owns the conversion.** A list built from the tracked export is evidence
  from an exposed host. Apply the rules in [Using the intelligence outside the
  sensor](#using-the-intelligence-outside-the-sensor): validate every entry, check an
  allow-list, cap the size and honour `expires_at`. A watch list or threat list that alerts
  fits the tracked stage; blocking belongs to enforced entries only, if at all.
- **One object each way.** Give the sensor write access to the one export object and read
  access to the one sightings object, nothing else, and no credentials for the systems the
  lists feed.

## Where addresses are

The console and the digest can show where a source address is: country, region, city and
the network that owns it (AS number and name), for example
`198.51.100.7 · Frankfurt, Germany · AS64500 Example Cloud`. The answer comes from database
files you put on disk. Nothing is looked up over the network: the containers have no
internet access, and this feature does not change that. Reverse DNS names are not shown;
they need a live query.

It is off until you set a path. With the files or the `maxminddb` package missing, it
stays off and everything else works as before; the agents and the console each log one
line at start saying whether it is on, with each file's build date, or why it is off.

### Getting a database

Two free sources work, in MaxMind's `.mmdb` format. Use either, or one of each:

- **DB-IP Lite** (no account): "IP to City Lite" and "IP to ASN Lite" in MMDB format from
  db-ip.com, updated monthly. Licensed CC BY 4.0: wherever the results are shown you must
  credit DB-IP with "IP Geolocation by DB-IP" and a link to db-ip.com. Set `attribution`
  (below) and the console shows it in its footer.
- **MaxMind GeoLite2** (free account and licence key): "GeoLite2 City" and "GeoLite2 ASN".
  The GeoLite2 licence applies, including its attribution requirement and keeping the files
  up to date; read it before you use them.

Download on a machine with internet access, never from inside the sensor's containers,
then copy the files to the sensor host.

### Turning it on

Put the files in a `geoip` directory next to `docker-compose.yml`, uncomment the
`./geoip:/geoip:ro` lines under the `agents` and `ui` services, and add to `SSH/config.ini`:

```ini
[geoip]
city_db = /geoip/dbip-city-lite.mmdb
asn_db = /geoip/dbip-asn-lite.mmdb
attribution = IP Geolocation by DB-IP (db-ip.com)
```

Paths are as the containers see them and must be absolute. Either key alone works. The image
installs `maxminddb` (the `geoip` extra in `pyproject.toml`); without Docker,
`uv sync --extra geoip`. `*.mmdb` and `geoip/` are in `.gitignore`: never commit them.

### What it changes

- Each new triage record stores what the lookup said when it was written (`src_geo`:
  country code and name, region, city, AS number and owner, and the build date of each
  file), so the record keeps what was true at the time. Older records get a lookup when
  shown, and the record page says which ("when recorded" or "looked up now").
- The console shows it after the address on the overview's top sources and honeytoken
  hits, the records list (with a country filter), the record page (the Who line and the
  campaign's source addresses), approval cards, the blocklist and tracked list, the decoy
  screen's per-source state and the activity screen.
- The console's Map places each source at its city's position from the City database
  (rounded to a tenth of a degree, about 11 km). Positions are not stored on records.
- The digest's Who line carries the same short form.
- Exports and notifications do not change.

Private, loopback, link-local, shared (CGNAT), documentation, multicast and reserved
addresses are labelled ("private address") without a lookup. A network wider than /24
(IPv4) or /48 (IPv6) is not looked up.

### Refreshing

Download the new release, copy it next to the old file and rename it into place
(`mv dbip-city-lite.mmdb.new dbip-city-lite.mmdb`). Both processes check the files about
once a minute and switch to the new copy without a restart. Overwriting the file in place
works too but can give odd answers for up to a minute, so prefer the rename. On AWS the
host has no path to fetch these files; see the deployment README.

## What kind of network

Each source address also gets a network class: what kind of network it comes from. It is
decided from files on disk, with no web lookup, no DNS and no third-party call, and is on
by default. It is a fact about where traffic comes from, separate from
[What this is](#what-this-is): it never changes a record's judgement and never puts a
source on the blocklist.

| Class | Means |
|---|---|
| `cloud` | a large cloud provider (AWS, Google Cloud, Azure, Oracle, IBM, Alibaba, Tencent, Huawei) |
| `hosting` | a hosting company or data centre (VPS, dedicated servers, colocation) |
| `vpn` | a VPN, anonymising proxy or relay |
| `tor` | a Tor exit relay |
| `cdn` | a content network (Cloudflare, Akamai, Fastly, CloudFront, ...) |
| `isp` | a residential access network (cable, DSL, fibre) |
| `mobile` | a mobile carrier |
| `business` | a business connection |
| `education` | a university, college or school |
| `government` | a government or military network |
| `scanner` | a research scanner's own published network (Censys, ...) |
| `unknown` | none of the sources below places it |

### How it is decided

The most specific source wins, in this order:

1. **Range files** you supply (`ranges`): a provider's own published list, or a plain
   list with a class. Within them the longest prefix wins, and between equal prefixes the
   first file by name. Confidence high for a provider's list and the Tor list, medium for
   a plain list unless it says otherwise.
2. **A database type field**, when a MaxMind-format file you already have carries one
   (`type_db`, and the `[geoip]` files' own records): MaxMind GeoIP2 Anonymous IP
   (`is_tor_exit_node`, `is_anonymous_vpn`, `is_public_proxy`, `is_residential_proxy`,
   `is_hosting_provider`), GeoIP2 Enterprise (`traits.user_type`, `traits.connection_type`),
   GeoIP2 Connection Type (`connection_type`), GeoIP2 ISP (`mobile_country_code`), DB-IP
   IP to ISP (`traits.user_type`, `traits.connection_type`) and IPinfo (`type`; `is_tor`,
   `is_vpn`, `is_proxy`, `is_relay`, `is_hosting`). These are paid databases; the free
   GeoLite2, DB-IP Lite and IPinfo Lite files carry no type field.
3. **The AS number list** in `detections/networks/asns.toml`: the source's AS number,
   from the `[geoip]` network database, looked up in a list of clouds, hosting companies,
   content networks, research scanners and large access and mobile carriers. Each entry
   cites the page that states who runs the AS (PeeringDB, the registry record or the
   operator's page). An access carrier's AS also carries business lines, so `isp` from
   this list is medium confidence.
4. **Words in the AS owner's name** (`detections/networks/names.toml`), whole words
   only, low confidence: `hosting`, `datacenter`, `vps`, `cloud`, `vpn`, `university`, ...

A global address none of these places is `unknown`. Private, loopback and other
non-global addresses get no class. With no `[geoip]` network database, no type field and
no range file there is nothing to decide with, and no class is shown.

Each answer carries the class, the provider when known, how it was decided (`basis`:
`range`, `type_db`, `asn`, `name` or `none`), which file and entry (`source`, for example
`asns.toml AS64500`) and a confidence.

### Range files

Put them in a directory on the host, mount it read only (the `geoip` directory works:
`./geoip/ranges` is `/geoip/ranges` in the containers), and set `ranges`. Download on a
machine with internet access; Winnie never fetches them. The format is recognised from
the content:

| List | Where to get it | Class |
|---|---|---|
| AWS `ip-ranges.json` | `https://ip-ranges.amazonaws.com/ip-ranges.json` | `cloud`; `cdn` for `CLOUDFRONT` prefixes |
| Google Cloud `cloud.json` | `https://www.gstatic.com/ipranges/cloud.json` | `cloud` |
| Azure Service Tags (Public) | the weekly JSON from Microsoft's "Azure IP Ranges and Service Tags" download page; the `AzureCloud` tag is read | `cloud` |
| Oracle Cloud `public_ip_ranges.json` | `https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json` | `cloud` |
| Tor exit list | `https://check.torproject.org/exit-addresses`, or the bulk list `https://check.torproject.org/torbulkexitlist` saved under that name | `tor` |
| Plain list | any list of addresses and networks, one per line, `#` comments | from a `# class:` line or the file name's first word |

A plain list looks like this (save it as `scanner-example.txt`, or give the class in the
file):

```text
# class: scanner
# provider: Example Measurement
# confidence: medium
192.0.2.0/24
2001:db8:100::/48
198.51.100.7
```

Research scanners that publish their ranges on their own pages, to copy into plain lists
with `# class: scanner`: Censys (`https://docs.censys.com/docs/opt-out-of-data-collection`;
its AS numbers are already in the shipped list), Rapid7 Project Sonar
(`https://sonardata.rapid7.com/about/`), driftnet.io (`https://internet-measurement.com/`;
its own AS number is in the shipped list, its cloud-hosted addresses are not),
Modat (`https://modat.io/scanning-opt-out/`), Georgia Tech (`https://scanner7.cc.gatech.edu`) and Palo Alto Networks Cortex Xpanse
(`https://cortex-docs.paloaltonetworks.com/cortex-xpanse/reference/scanning-activity`).
These lists change; refresh them as you refresh the GeoIP files.

Limits: a range file of at most 32 MB, 64 files, 300,000 ranges in all, lines of at most
200 characters. A network wider than /8 (IPv4) or /16 (IPv6) and non-global networks are
skipped. A file that does not parse is left out whole and logged; the others still work.

### Turning parts on and off

```ini
[netclass]
#enabled = true
#path =                       ; AS number and name files; empty = detections/networks
ranges = /geoip/ranges        ; absolute; a directory of range files or one file
#type_db = /geoip/GeoIP2-Anonymous-IP.mmdb
#names = true                 ; words in the AS owner's name
```

Check the files with `python -m agents netclass --validate`: it lists each file and what
loaded from it (AS numbers, names, ranges), and exits non-zero when a file or entry is
refused. Changed, added and removed files are picked up within about a minute without a
restart.

### Where it shows

- On each new triage record, with the place (`src_geo.netclass`). An older record gets a
  class when shown, from its stored AS number.
- In the console, a glyph and a short label after the place wherever a source's place is
  shown: Records, the record page (a **Network** line with the provider and the file and
  entry it came from), Activity, approvals and lists, and the Map's feed and source panel.
  Each class has its own glyph shape (for example ☁ cloud, ▤ hosting, ◐ VPN or proxy,
  ◉ Tor exit, ⌂ residential ISP, ⌖ research scanner, ? unknown); the label is the text
  alternative and the colour only repeats it.
- Records has a **Network** filter in its filter bar and the Map a **Network** filter (see
  [Records](#records) and [Map](#map)).
- The digest's Who line adds `network: Cloud provider (Example Cloud)` (not for
  `unknown`).
- A source in a research scanner's published network reads as a research scanner under
  [What this is](#what-this-is) when no stronger match applies.

## Rule wordlists

The `artex-api-wordlist` behaviour rule reads its paths from a file fetched at install: the
ARTEX api-recon wordlist, one file of 1,794 bytes holding 126 paths, from
`https://raw.githubusercontent.com/BaaRai/ARTEX/becc47a58fa8859274a9fcd5cd9e599173f5445b/skills/api-recon/wordlists/api.txt`.
It is licensed AGPL-3.0; the file is not part of this repository and is not redistributed
by it. The rule is inactive until the file is in place; every other rule works without it.

Fetch it on a machine with internet access, then build:

```sh
uv run python -m agents wordlists fetch     # downloads into detections/data/
uv run python -m agents wordlists verify    # checks it, no request
docker compose build
```

`fetch` downloads each file a rule pins (`paths_url`) over https from
`raw.githubusercontent.com` only, with no redirects, a 20-second deadline and a 256 KB cap,
checks it against the rule's `paths_sha256`, and renames it into `detections/data/`. A
failed or mismatched download writes nothing and keeps a good existing file; the command
then exits non-zero. `verify` reports each file as `ok`, `missing`, `mismatched` or
`invalid` and exits non-zero unless all are `ok`. The Dockerfile copies `detections/data/`
into the image at `/app/detections/data/`; a default build makes no outside request.

A build script that places the file itself puts it at
`detections/data/artex-api-wordlist.txt` in the build context, byte for byte as
downloaded. `[behaviours] data_path` in `SSH/config.ini` names another folder.

`python -m agents behaviours --validate` lists the loaded rules, refused files and each
inactive rule with its reason; an inactive rule alone leaves the exit code at 0. Triage
logs one line per process naming the rule, the file and the reason.

## Reverse DNS of a source

Triage can store each record's reverse-DNS name, and match it against `rdns` indicators
such as the host names a research scanner's operator publishes. It is off by default. Turn
it on in `SSH/config.ini`:

```ini
[rdns]
enabled = true
#timeout_seconds = 3          ; per query, at most 10
#max_lookups_per_run = 100    ; queries per triage run; cached answers do not count
#cache_hours = 24             ; how long an answer (or no answer) is reused
#cache_entries = 20000        ; cache size cap
```

For each record's source address, triage makes one PTR query through the system resolver,
then resolves the name forward. The name is kept only when the forward answer holds the
same address: whoever controls an address controls its PTR record, and the forward lookup
shows the name's owner agrees. A campaign of an IPv6 /64 is looked up by the lowest of the
addresses kept for it. Private, reserved and unverified UDP sources are never looked up, and a name must be a valid host name of at most 253 characters. Answers,
including empty ones, are cached in `rdns_cache.json` in the state directory; a cache file
that does not load is replaced by an empty one and logged. A failed or slow query leaves
the record without a name.

The confirmed name is stored on the record (`src_geo.rdns`) and shown with the address on
the record page. This is an outbound DNS flow from the agents container; allow DNS from it
in your egress rules when you turn this on (see
[security-model.md](security-model.md#response-and-outbound-rules)).

## What Shodan already knows about a source

The console can show what Shodan's public InternetDB already holds about an interesting
source address: open ports, host names, tags (for example `vpn`, `scanner`, `cloud`), CPEs
and known vulnerability ids. On the record page and the overview's top sources (and the
decoy screen's per-source list) it is one line under the address, for example
`Shodan: ports 22, 80, 8080 · tags vpn · 3 known CVEs · host a.example.net`, which opens to
the full lists, the lookup date and a "Data from Shodan InternetDB" credit. Shodan collects
this on its own schedule (refreshed weekly), so the source never sees the lookup.

It is off by default. Off, unreachable or rate limited, everything else works as before.

### Terms of use

InternetDB needs no account or key. Shodan's terms: free for non-commercial use; a company
may use it internally, but not to build a product it charges for (that needs a Shodan
enterprise licence). Check that your use fits before you turn it on.

### What is sent, and from where

- One HTTPS GET per address to `https://internetdb.shodan.io/<address>`, with the address
  in the path and nothing else: no cookies, no key, a generic user agent
  (`internetdb-client/1`), nothing about what the source did. The host is fixed in the code;
  the configuration cannot point it anywhere else. The certificate is verified, redirects
  are not followed, each call has a 5 second deadline and the answer is capped at 64 KB.
- It runs in the `agents` container as part of `run-all` (and `python -m agents ship`),
  next to the sightings fetch. The honeypot containers never make it and gain no network
  access. The results go to `<state-dir>/internetdb.json`, which triage and the console
  read; no new connection between containers.
- Which addresses: the single source address of triage records seen in the last 7 days
  that were judged SUSPICIOUS or MALICIOUS or used a honeytoken, most important first.
  Never an unverified UDP source, a private or other non-global address, a campaign's
  network, or an address inside `[respond] never_act_on` (list your own and allow-listed
  addresses there). With a `never_act_on` that does not parse, nothing is looked up.
- Pacing: one request at a time, at least a second apart, at most 100 per run and 2000 per
  UTC day. An answer, including "no information", is kept 7 days. A 429, a server error, a
  redirect or a network failure stops the run and backs off for 15 minutes, doubling up to
  a day. The file keeps at most 5000 addresses, oldest dropped first.

### The answer is data

Host names come from reverse DNS and certificates, so an attacker can choose them. Each
value is checked before it is kept: ports are integers from 1 to 65535 (at most 50),
host names use only letters, digits, hyphens and dots, at most 253 characters (at most
10), tags and CPEs a short, conservative character set (at most 20 each), and
vulnerability ids must look like `CVE-2024-12345` (at most 50). Anything else is dropped,
and an answer that is not a JSON object for the address asked about is not kept. The
file is checked the same way again when read. It is display only: nothing acts on it, it
is never put into a model prompt, and the console shows it as plain text.

### Turning it on

```ini
[connector.internetdb]
enabled = true
```

The other keys (`max_per_run`, `max_per_day`, `min_interval_seconds`, `cache_days`,
`lookback_days`, `max_entries`) are in `SSH/config.ini.TEMPLATE` with their defaults. In
`docker-compose.yml` the `agents` service already has outbound access; if you filter its
egress, allow tcp 443 to `internetdb.shodan.io` (it is served from Cloudflare, so its
addresses are shared and can change). `python -m agents ship --dry-run` says how many
addresses would be looked up without sending anything.

### What it changes

- Each new triage record stores what the file held for its source when it was written
  (`src_shodan`, with the lookup date). The lookup runs at the end of a run, after triage,
  so a source's first record usually has none stored; the console then shows the file's
  current answer, marked "latest lookup" rather than "when recorded".
- Records written with the feature off are byte-for-byte as before. The digest, exports,
  notifications, approval cards and their `view_hash` do not change.
- On the AWS deployment the agents container never asks InternetDB; use delivered answers
  or the exporter's own lookups (below); see its README.

### Delivered answers

Some sensors must not reach InternetDB at all: on AWS the agents container has no egress,
and InternetDB sits behind a shared CDN, so no firewall rule can let the sensor reach it
without also reaching every other site there. Delivered mode moves the lookup off the
sensor. The sensor never makes a request to InternetDB; only two small files move, through
the object store the sensor already writes to.

```ini
[connector.internetdb]
enabled = true
mode = delivered            ; direct (the default) | delivered

[connector.internetdb_exchange]   ; in the process that has the store credentials
enabled = true
kind = s3
bucket = example-honeypot-events
wanted_key = events/internetdb/wanted.json
answers_key = internetdb/answers.json
#region, bucket_owner, endpoint_url, interval_minutes = 15, max_bytes, max_entries
```

1. `run-all` writes the wanted list: the addresses a direct lookup would choose (same
   selection, same `never_act_on` rule), most important first, at most `max_wanted`
   (default and limit 500), to `internetdb_wanted.json` next to the blocklist file (or
   `wanted_file`). Written atomically, owner only, on every run.
2. The exchange (`ship`, or the end of `run-all`) puts that list to `wanted_key` when its
   addresses changed and at least once a day. It is checked first and rebuilt from the
   checked addresses, so nothing else in the local file can leave, and `never_act_on` is
   applied again.
3. Something outside the sensor reads the list, asks InternetDB and writes the answers to
   `answers_key`. [`deploy/aws/internetdb_lookup.py`](../deploy/aws/internetdb_lookup.py) is
   a reference: one file, standard library plus boto3, runnable as a Lambda function or by
   hand.
4. The exchange gets the answers object (one GetObject of one key, at most once per
   `interval_minutes`, at most `max_bytes`), checks it (below) and merges what passes into
   `answers_file` (default `<state-dir>/internetdb.json`), the file triage and the console
   already read. Everything after that works as in direct mode.

On one host, one config does all of it. On AWS the agents container writes the list and the
exporter moves both files; the deployment README has the wiring.

**The wanted list** (sensor to store):

```json
{"version": 1, "generated_at": "2026-11-20T12:00:00+00:00",
 "addresses": ["198.51.100.7", "2001:db8::5"]}
```

Addresses only, in canonical form, no duplicates, at most 500. Nothing about what a source
did.

**The answers object** (store to sensor):

```json
{"version": 1, "generated_at": "2026-11-20T12:05:00Z",
 "answers": [
   {"ip": "198.51.100.7", "checked_at": "2026-11-20T12:04:10Z", "status": "found",
    "ports": [22, 80], "hostnames": ["a.example.net"], "tags": ["vpn"],
    "cpes": ["cpe:/a:openbsd:openssh:7.4"], "vulns": ["CVE-2017-15906"]},
   {"ip": "2001:db8::5", "checked_at": "2026-11-20T12:04:11Z", "status": "not_found"}]}
```

A found answer is InternetDB's own answer body plus `checked_at` and `status`; `not_found`
is what a 404 means. Rules, in the order the sensor applies them:

- The whole object is refused (the local answers stay as they were, logged once per bad
  copy) when it is larger than `max_bytes` (default 4 MB), not UTF-8 JSON, not an object
  with `"version": 1`, has no `answers` list, or has more than `max_entries` answers
  (default 1000).
- Each answer is then checked on its own and dropped on any problem:
  - `ip` is a string in canonical form (`2001:db8::5`, not `2001:DB8::5`), a single global
    address, outside `[respond] never_act_on`, and either on the current local wanted list
    or already held in `answers_file`. Answers for addresses the sensor never asked about
    are dropped.
  - `checked_at` is an ISO 8601 time (no zone means UTC), at most five minutes in the
    future, no older than `max_age_days` (default 30), and newer than the answer already
    held for that address (an older or equal one is skipped, not counted as bad).
  - `status` is `found` or `not_found`.
  - For `found`, `ip`, `ports`, `hostnames`, `tags`, `cpes` and `vulns` go through exactly
    the check a direct answer gets (see "The answer is data" above), with the lookup date
    taken from `checked_at`.
- Unknown keys are ignored (the reference producer keeps its own state under `producer`).
- The local file keeps at most `max_entries` addresses of `[connector.internetdb]`, oldest
  dropped first.

With `kind = s3` the direct-mode keys (`max_per_run`, `max_per_day`, `min_interval_seconds`,
`cache_days`) do nothing; pacing is the producer's job. The reference producer uses the
same defaults: at most 100 lookups a run and 2000 a day, a second apart, answers fresh for
7 days, back-off on 429, 5xx or network failure. With `kind = lookup` (next) they apply to
the exporter's own lookups.

### The exporter asks InternetDB

The third way needs nothing outside the sensor and no object store. The agents side does
not change at all: it stays `mode = delivered`, writes the wanted list and reads
`answers_file`. The exchange step (`ship`, in the process that has egress) reads the wanted
list, asks InternetDB itself and writes the checked answers to `answers_file`.

```ini
[connector.internetdb]
enabled = true
mode = delivered

[connector.internetdb_exchange]   ; in the exporter's config only
enabled = true
kind = lookup
#addresses_file = /egress/internetdb-addresses   ; connect only to these (AWS sets it)
```

- The wanted list is treated as untrusted input: the same check as the `s3` kind (read up
  to 64 KB, version 1, at most 500 distinct canonical global addresses or the whole file is
  refused, other keys ignored, `never_act_on` applied again). Only an address from it goes
  into a request, in the path of the fixed URL; nothing in the file can change the host,
  the headers or anything else sent.
- The lookups are the same code as direct mode: the fixed host, certificate checked, no
  redirects, 5 s deadline, 64 KB cap, one at a time at least `min_interval_seconds` apart,
  `max_per_run` and `max_per_day`, answers (including "not found") fresh for `cache_days`,
  back-off on 429, 5xx or a network failure, and the same check of every answer.
- The exporter keeps its cache, day count and back-off in its own state directory
  (`<state-dir>/internetdb_lookup.json`). On AWS the agents container cannot write it.
- Answers reach `answers_file` through the same check as an answers object from the store,
  so the file has exactly the shape the `s3` kind writes.
- Unreachable, refused by a firewall or rate limited: the event export, the tracked export
  and sightings carry on; the reason is in the run result (`internetdb.exchange`).
- `addresses_file` (optional): a file of IPv4 addresses, one per line, at most 8. When set,
  a lookup connects only to one of them (the first the name resolves to, else the first
  listed), still checking the certificate for `internetdb.shodan.io`. On AWS the host
  firewall writes it (see the deployment README). With the file set but empty or missing,
  nothing is looked up.
- `python -m agents ship --dry-run` reports how many addresses would be looked up.

**Which of the three.** Direct when the process that triages may reach the internet (a
single host you run yourself). The exporter's lookups when that process must stay without
egress but the exporter may reach InternetDB (the AWS deployment with `InternetDbLookup`).
Delivered through the object store when nothing on the sensor may reach InternetDB, or you
want the lookups to come from another network (`InternetDbDelivered` and a producer such as
the reference Lambda function).

## Indicators to OTX

The sensor can give confirmed indicators back to the community as an AlienVault OTX pulse:
the addresses of sources that did real harm, and the SHA-256 of files they uploaded. It is
off by default, and even when turned on it only writes what it would send to a file until
you turn sending on.

**A public pulse is public.** Anyone can read it, so it shows that whoever owns the OTX
account runs a honeypot, and roughly when each listed source hit it (the pulse is one per
UTC day). Sources that check OTX can learn that the sensor's own traffic is being
reported. The pulse is private (`public = false`) unless you change that.

### What is sent, and what is not

Only indicators from a source whose address is proven **and** that did something past
probing. Proven: not `unverified_source`, so the address completed a TCP exchange or a SIP
nonce round trip. Past probing, from facts the code counted (never from model output):

| Class | Meaning |
|---|---|
| `logged_in` | an accepted login, or an accepted SIP REGISTER |
| `honeytoken` | used a planted credential |
| `download_execute`, `persistence`, `credential_file_read`, `hardware_recon` | ran commands that do these |
| `redis_takeover`, `sql_exec_attempt`, `sql_cred_dump` | took over a service or ran commands through it |
| `smtp_relay_attempt`, `sip_dialed_number` | tried to relay mail or place outside calls |
| `s3_bulk_download`, `s3_upload`, `s3_planted_key`, `ftp_upload`, `quarantine_quota` | took or uploaded files, or used a planted storage key |

Failed logins alone, `ftp_active_mode` and `http_proxy_attempt` (probes scanners send) do
not count. A record the model judged BENIGN is not sent: the model can hold a source back
but never put one forward.

Two indicator types, nothing else:

- `IPv4`: the source address, global unicast only.
- `FileHash-SHA256`: the hash of a file such a source uploaded, as the front-end computed it
  while storing the file in the quarantine (read from the quarantine's own metadata, never
  from attacker text). A file that reached the quarantine's per-file cap may have been cut,
  so its hash is left out. `hashes = false` turns these off.

No URLs, domains, commands, passwords, user names, user agents or anything else the
attacker wrote: an attacker could name an innocent host to get it listed. Each indicator's
title and description are fixed text plus the protocol and class names, for example
"Source address seen on a honeypot over SSH. Logged in or registered; Tried to fetch a file
and run it."

Never sent: an address inside `[respond] never_act_on` (list your own and allow-listed
addresses there), a private or other non-global address, the sensor's own address
(`[listeners] ftp_pasv_address`, which the AWS deployment sets to the Elastic IP), an
unverified UDP source, and IPv6 addresses (not in this version). The check runs when the
candidates are written and again when they are read. With a `never_act_on` that does not
parse, nothing is sent.

### How it runs

1. `run-all` (it has the triage records) writes the candidates to `otx_candidates.json` next
   to the blocklist file: addresses, hashes, protocol and class names, timestamps, and for
   each hash the source keys that uploaded it (at most eight, used by the
   [pulse lookup](integrations.md#otx-pulse-lookups) and never sent). Records
   seen in the last 7 days, at most 1000 indicators and 256 KB (when they do not
   fit, hashes go before addresses, the oldest first).
2. `ship` (or `run-all` when `submit = true`) reads that file with the same care as the
   InternetDB wanted list: a regular file only (no FIFO, no symlink), at most 256 KB, every
   field checked, the whole file refused on any problem. It adds what it has not sent
   before to the day's pulse: `POST /api/v1/pulses/create` the first time in a UTC day,
   `PATCH /api/v1/pulses/<id>` with the new indicators after that.

The request goes to `https://otx.alienvault.com` only (fixed in the code), with the
certificate and name checked, no redirects, no proxy, a 15 second deadline and a 1 MB
answer cap. At most 200 indicators per run (one request) and 1000 per UTC day. A 429, a
server error, a redirect, a refused key, any other unexpected status or a network failure
stops the run and backs off for 15 minutes, doubling up to a day. If the day's pulse was
deleted on OTX, the next run creates a new one. Only the new pulse's id is read from an
answer, and only when it is 24 letters or digits.

Every indicator sent is remembered in `<state-dir>/otx_state.json` (at most 20000, and never
more than the 8 MB the state reader accepts; oldest dropped first), so nothing is sent
twice. Each run adds one `otx_submit` event with the counts (sent, failed, skipped as
already sent, excluded, hashes off or over the cap) to `<state-dir>/ship_events.jsonl`. A failure never stops the event export or the other
stages.

### Turning it on

Make an OTX account, copy its API key from the settings page, and keep it out of
`config.ini`:

```ini
[connector.otx]
enabled = true
secret_env = WINNIE_OTX_KEY       ; or secret_file = /run/otx-key (one line)
#tags = honeypot
#tlp = green                      ; white | green | amber | red
#public = false
#expiration_days = 30
```

With only that, it runs **dry**: each run writes the request it would make, with the
indicators, to `<state-dir>/otx_dry_run.json`, and sends nothing (no key is read). Read
that file. When it is what you want to share, set `dry_run = false`. The indicators held
back during the dry run are sent then, within the caps. `python -m agents ship --dry-run`
reports how many would be sent and writes nothing.

The key is read only when a request is about to be sent. It is never logged and never
written to the state, the dry-run file, the events or an error message.

A process that must not send (the agents container on AWS) gets `submit = false`: it
writes the candidates and does nothing else. The process that sends needs tcp 443 to
`otx.alienvault.com`. `addresses_file` limits it to the addresses listed there, as for the
exporter's InternetDB lookups; on AWS the host firewall writes it.

The same section can also ask OTX which pulses name each candidate, for the actor
assessment (`lookup`, off by default). See
[OTX pulse lookups](integrations.md#otx-pulse-lookups).

## Threat feeds

Winnie can fetch published lists of bad addresses and file hashes, keep them in a local
store, and show on each record which lists hold its source address or the SHA-256 of a file
it uploaded. The operator picks feeds from a shipped catalog and can add custom ones, from a
file or the console. It is off by default. A match is shown on the record, in the digest and
in the console's Feeds filter; nothing acts on it.

### Turning it on

```ini
[feeds]
enabled = true
#fetch = true              ; false: this process only matches (see Running anywhere)
#catalog = /app/detections/feeds/catalog.toml   ; default: feeds/catalog.toml in --detections-dir if present, else the shipped one
#store = /agents/state/feeds.sqlite             ; default: feeds.sqlite in the state directory
#operator_file = /agents/state/feeds.toml       ; default: feeds.toml in the state directory
#max_bytes = 67108864      ; per download, compressed and decompressed (1024 to 536870912)
#max_entries = 500000      ; per feed (1 to 5000000)
#max_feeds = 50            ; feeds turned on at once (1 to 500)
#timeout_seconds = 60      ; one download (1 to 600)
#secret_dir = /run/secrets/winnie-feeds   ; key files the console may name; unset by default
#rule_max_bytes = 33554432 ; per rule source download (1024 to 536870912)
#rules_dir = /srv/winnie-rules            ; rule folders the console may name; unset by default
```

Paths must be absolute. A feed's own `max_bytes` or `max_entries` can be lower than these,
never higher. With `enabled` on and nothing turned on in `feeds.toml`, nothing is fetched.

### The catalog

`detections/feeds/catalog.toml` ships with these feeds, every one off. Its fields and how to
add an entry are in [detections/README.md](../detections/README.md#threat-feeds). Read each
provider's terms before you turn its feed on.

| Id | Feed | Kind | Fetched every | Terms |
|---|---|---|---|---|
| `feodo-recommended` | abuse.ch Feodo Tracker botnet C2 (recommended) | address | hour | <https://abuse.ch/terms-of-use/> |
| `spamhaus-drop-v4` | Spamhaus DROP (IPv4) | address | day | <https://www.spamhaus.org/drop/terms/> |
| `spamhaus-drop-v6` | Spamhaus DROP (IPv6) | address | day | <https://www.spamhaus.org/drop/terms/> |
| `et-compromised` | Emerging Threats compromised IPs | address | 12 hours | <https://rules.emergingthreats.net/OPEN_download_instructions.html> |
| `blocklist-de-all` | blocklist.de all attackers (48 hours) | address | hour | <https://www.blocklist.de/en/terms.html> |
| `sigmahq-core` | SigmaHQ core rules (one pinned release) | sigma | day | <https://github.com/SigmaHQ/Detection-Rule-License> |

None needs a key. The Spamhaus feeds carry the credit line "DROP data (c) The Spamhaus
Project", which the console shows beside them. The Feodo Tracker list is often empty, and an
empty list is a valid answer for it. `sigmahq-core` is a rule source (see
[Rule sources](#rule-sources)); the Detection Rule License asks that anything built on a
rule keeps the rule's author.

### Choosing feeds: feeds.toml

`<state-dir>/feeds.toml` says which catalog feeds are on, names the key of a keyed feed, and
adds custom feeds. Edit it by hand or from the console's Feeds screen; both write the same
shape. A missing file means no feed is on.

```toml
[catalog.spamhaus-drop-v4]
enabled = true

[catalog.blocklist-de-all]
enabled = false

# A custom hash feed that takes a key in a header
[[custom]]
id = "partner-hashes"
name = "Partner malware hashes"
url = "https://intel.example.com/feeds/sha256.txt"
format = "lines"
kind = "hash"
interval_minutes = 360
needs_key = true
key_header = "Authorization"
key_prefix = "Bearer "
expires_hours = 48
secret_env = "WINNIE_FEED_PARTNER_KEY"

# A custom address feed from a CSV column, added but off
[[custom]]
id = "lab-scanners"
name = "Lab scanner ranges"
url = "https://lists.example.org/scanners.csv"
format = "csv"
column = "network"
has_header = true
kind = "address"
interval_minutes = 120
needs_key = false
expires_hours = 48
enabled = false
```

- `[catalog.<id>]` takes `enabled` and, for a keyed catalog feed, `secret_env` or
  `secret_file`. Turning a feed off keeps its key name. A table for an id the catalog does
  not have is skipped and listed by `feeds status`.
- `[[custom]]` takes the same fields as a catalog entry, plus `enabled` (on unless set) and
  the key name. `terms_url` is optional. A custom feed is fetched at most once an hour, and
  its id must differ from every catalog id.
- Formats: `lines` (one value per line; `#` and `;` start comments; `start - end` ranges
  allowed), `csv` (`column` by number from 0, or by name with `has_header = true`), `json`
  (`list_path` to the list and `value_path` to the value in each item, dotted keys) and
  `jsonl` (`value_path` in each line's object). Kinds: `address` (addresses, CIDR networks
  and ranges, IPv4 and IPv6), `hash` (SHA-256), `domain` and `url`.
- The file is checked as a whole: an unknown field, a wrong type, both key names on one
  feed, a keyed feed that is on without a key name, a key name on a feed that needs none,
  or more feeds on than `max_feeds` refuses it, and then nothing is fetched and nothing is
  removed until it is fixed. Limits: 256 KB, 100 custom feeds.

### Keys

A keyed feed names its key; the key itself is never in `feeds.toml`, `config.ini`, the
store or the console.

- `secret_env`: the name of an environment variable holding the key.
- `secret_file`: the absolute path of a file holding the key on one line, such as a mounted
  secret.

The key is read when a request is built and sent only in the feed's `key_header`, with
`key_prefix` in front of it when set. It must be printable ASCII without spaces, at most
4096 characters. It never reaches the store, the fetch state, the events, the logs, the
console or an error message.

From the console, a key name must follow a stricter rule: an environment variable named
`WINNIE_FEED_` followed by 1 to 64 capital letters, digits or underscores, or a file that
resolves (symlinks followed) inside `[feeds] secret_dir`. With `secret_dir` unset the console
accepts no key file. Names written in `feeds.toml` by hand keep the file's rules, and the
console shows and keeps them.

### Commands

```text
$ python -m agents feeds status
feeds: on ([feeds] enabled)
off feodo-recommended                0 entries
on  spamhaus-drop-v4              1500 entries  fetched 2026-12-05T06:00:00Z; next 2026-12-06T06:00:00Z
on  partner-hashes               20000 entries  fetched 2026-12-01T06:00:00Z; stale; next 2026-12-05T12:00:00Z; last error: HTTP 503
off lab-scanners                     0 entries

$ python -m agents feeds fetch
feeds fetch: done
  spamhaus-drop-v4: not due (2026-12-06T06:00:00Z)
  partner-hashes: error (HTTP 503)
error: 1 feed(s) failed

$ python -m agents feeds test partner-hashes
partner-hashes: 20000 entries, 1 dropped, 1300065 bytes
  dropped: not a valid hash: 'example'
  sample: 0000000000000000000000000000000000000000000000000000000000000001
```

A successful fetch line reads `partner-hashes: fetched (20000 entries, 3 dropped)`.

- `feeds status` lists every catalog and custom feed: on or off, entry count, last fetch,
  `stale`, next run and last error.
- `feeds fetch` fetches the feeds that are on and due; `--force` fetches them even when not
  due, and `feeds fetch <id>` only that one. With `[feeds] enabled` or `fetch` off it
  fetches nothing and exits 2.
- `feeds test <id>` fetches and parses one feed, on or off, and saves nothing. It prints the
  entry and dropped counts, the first reasons for dropped lines and a few sample entries.
- `ship` and `run-all` run the fetch in their exchange stage, after the event export,
  sightings, InternetDB and OTX, unless `fetch = false`. `--dry-run` says which feeds are
  due and fetches nothing.

### How a feed is fetched and stored

- One HTTPS GET per feed when it is due, to port 443 of a host whose addresses are all
  public, connected to the address that was checked, with the certificate verified, no
  redirects (one, for a catalog entry that lists `redirect_hosts`), no proxy, one deadline (`timeout_seconds`), gzip accepted and the last `ETag`
  and `Last-Modified` sent back. A 304 answer keeps the stored copy and renews its expiry.
- The body is capped at `max_bytes` before and after decompression and parsed line by line.
  Values that do not parse are dropped and counted. An address network that is not wholly
  public (private, loopback, link-local, CGNAT, multicast, reserved, documentation), wider
  than /8 for IPv4 or /19 for IPv6, is dropped; IPv6 is kept at /64 or wider. A feed with
  more than `max_entries` entries, more than 50,000 ranges, or no entries (unless the entry
  allows it) is refused whole.
- A good copy replaces that feed's entries in `<state-dir>/feeds.sqlite` in one step: the
  store is rebuilt beside the old file and moved into place, so a reader sees the old copy
  or the new one. Feeds turned off are removed from the store at the next fetch.
- Fetch state (validators, next run, failures, no URL and no key) is in
  `feeds_fetch_state.json` beside the store. One fetch runs at a time.

### When a fetch fails

- A failed download, a refused body or a refused store write keeps the last good copy. The
  error goes to the log, to the feed's last error in the store (shown by `feeds status` and
  the console) and as a `feed_fetch_failed` event in `<state-dir>/ship_events.jsonl`. The
  run's result carries the error, so `ship` and `run-all` exit 2.
- The next try waits 15 minutes, doubling up to a day, and never less than the feed's own
  interval.
- A feed not refreshed within its `expires_hours` stops matching and shows as `stale` until
  a fetch succeeds.

### Size and memory

The store answers each address with one indexed query, so lookups stay fast with millions
of entries. The cost is in the fetch: while it is parsed and stored, a feed of 500,000
addresses (the default `max_entries`) needs about 0.5 GB of memory and up to 10 seconds, and
500,000 hashes about 0.1 GB. Memory grows in step with `max_entries`: an address feed of
2,000,000 entries needs about 2 GB. Raise it only for a feed that needs it, and size the
process that fetches (and the console, which parses a feed to test it) to match.

### What a match looks like

- **Source addresses.** Triage looks up each record's source in the address feeds that are
  on: the address, or a campaign's IPv6 /64. The record keeps up to 8 matches, most specific
  first, in `feed_matches`: feed id, feed name, kind, the matched network and the feed's
  fetch date. Unverified UDP sources, addresses in `[respond] never_act_on` and the
  sensor's own address (`[listeners] ftp_pasv_address`) are never matched.
- **Captured upload hashes.** An FTP or S3 upload kept whole in the quarantine carries its
  SHA-256 on the record's file entry. Each distinct hash is looked up in the hash feeds that
  are on, and up to 4 matches are kept on the file entry (`files[].feed_matches`). Hash
  feeds are custom feeds of kind `hash`.
- **On the record page** the address matches are listed under "Feed matches" with the feed's
  name, the matched network and the feed's date, and the Files table names the hash feeds
  beside each matched hash.
- **In the digest** each address match is a line such as
  `feed Spamhaus DROP (IPv4): 198.51.100.0/24, feed of 2026-12-05`.
- **In the console** each feed is an option, `feed.<id>`, in the Records screen's Feeds
  filter, listing the records it matched (on `/api/records`,
  `feed=feed.spamhaus-drop-v4`).
- A match never changes the judgement, the blocklist, playbooks, OTX, STIX or any export.
  The record fields are in [architecture.md](architecture.md#triage).

For the malware family of a captured upload, turn on the per-hash lookup in
[MalwareBazaar lookups](#malwarebazaar-lookups).

### Rule sources

A rule source is a feed that brings detection rules instead of a list: kind `sigma` (Sigma
rules, `.yml` and `.yaml`), `yara` (`.yar` and `.yara`) or `stix` (STIX 2.1 bundles,
`.json`). The rules are data the operator fetches from a provider of their choice with their
own key, or keeps in a local folder; they are stored on the sensor and never shown or sent
anywhere. Sigma rules are matched against the sensor's own events, and YARA rules scan the
files its traps captured, and STIX indicators are matched against its events, when [rule matching](#rule-matching) is on. A rule source is added, switched, keyed and tested like any other feed, in
`feeds.toml` or on the Feeds screen, and takes one of these formats:

- `file`: the download is one rule file.
- `archive`: the download is a `.zip` or `.tar.gz` of rule files, recognised by its content.
- `folder`: a local folder of the operator's own rules, named by `path` (absolute) in place
  of `url`. Nothing is downloaded; the folder is read at the source's interval.
- `taxii` (kind `stix` only): a TAXII 2.1 collection, see
  [TAXII collections](#taxii-collections).

```toml
[catalog.sigmahq-core]
enabled = true

# A provider's YARA rules, one file, with a key in a header
[[custom]]
id = "vendor-yara"
name = "Vendor YARA rules"
url = "https://rules.example.com/yara/latest.yar"
format = "file"
kind = "yara"
interval_minutes = 1440
needs_key = true
key_header = "X-Api-Key"
expires_hours = 72
secret_env = "WINNIE_FEED_VENDOR_YARA"

# The operator's own Sigma rules
[[custom]]
id = "own-sigma"
name = "Our Sigma rules"
format = "folder"
path = "/srv/winnie-rules/sigma"
kind = "sigma"
interval_minutes = 60
needs_key = false
expires_hours = 24
```

A rule kind takes only `file`, `archive`, `folder` or (for `stix`) `taxii`, and a list kind
only a list format.
Every entry of an archive or folder is checked. An entry is left out, and counted by reason,
when its name is absolute or holds `..` or control characters, repeats an earlier name or a
kept file's content, is a link, device or other special entry, is an archive itself, has an
extension its kind does not keep, is larger than 16 MiB, differs in size from what the zip
declares, or is not UTF-8. A folder's links are not followed, and hidden entries (such as
`.git`) are skipped. A download is refused whole past `rule_max_bytes`, 20,000 entries,
256 MiB decompressed or a 100 to 1 compression ratio, or when it keeps no rule file; the
last good copy stays.

The kept files are stored under `<state-dir>/rules/<id>/` (owner only), each named by a hash
of its content, with a `manifest.json` holding the fetch and expiry times, the file count,
total size, a content digest, the files left out by reason and the last error. A refresh
builds a new copy beside the old one and swaps it in at once. A rule source past its
`expires_hours` is stale and yields no rules; one that is turned off is removed at the next
fetch.

- `feeds status` lists a rule source with its file count, kind and `stale` flag.
- `feeds test <id>` reports the files kept, the files left out by reason, and up to five
  kept files by their stored name and size. No rule text is printed.
- A catalog entry may list `redirect_hosts`, for a provider whose downloads answer with a
  redirect (release downloads on code hosts do). The fetch then follows one redirect to an
  `https` URL on port 443 of one of those hosts, checks and pins that host's address the
  same way, and sends the key header only to the first host. Custom feeds cannot set it.
- `show_titles` (true or false, default true) on a rule source's `[catalog.<id>]` table or
  `[[custom]]` entry shows or hides its rule titles and authors
  ([Hiding titles](#what-a-match-looks-like-1)). A list source refuses it.
- `[titles] hidden = ["<source id>", ...]` lists the rule sources whose titles stay hidden
  after the source is gone: distinct source ids, at most 500. The Feeds screen rewrites it
  on every change it makes; a source that exists and shows its titles is never hidden by it.

### TAXII collections

A `stix` rule source with `format = "taxii"` reads a TAXII 2.1 collection. Its `url` is the
collection's objects endpoint, `{api-root}/collections/{id}/objects/`, with no query string.
No public collection ships in the catalog; add the one a provider gives you as a custom
source:

```toml
[[custom]]
id = "vendor-taxii"
name = "Vendor STIX indicators"
url = "https://taxii.example.com/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/objects/"
format = "taxii"
kind = "stix"
interval_minutes = 60
needs_key = true
key_header = "Authorization"
key_prefix = "Basic "
expires_hours = 24
secret_env = "WINNIE_FEED_VENDOR_TAXII"
```

- Each request asks for `application/taxii+json;version=2.1` with `limit=1000`, and the
  fetch sends the envelope's `next` back while `more` is true. Every request goes to the
  host's checked, pinned address with the source's key header; a redirect is refused, and
  an answer that is not `application/taxii+json` is an error.
- One fetch reads at most `[feeds] taxii_max_pages` (100) pages, `taxii_max_objects`
  (50,000) objects and `rule_max_bytes` over all its pages, both as sent and once
  decompressed, within one `timeout_seconds`; one object is at most 1 MiB. A collection
  with more left than that is an error, and so is a larger object or a page that is cut
  short or not a TAXII envelope; in each case the last good copy stays.
- After a full read, later fetches send `added_after` (the `X-TAXII-Date-Added-Last` of the
  last read) and merge what was added into the stored copy, the newest `modified` of each
  object winning. The collection is read in full again when the stored copy is stale or
  missing, or `expires_hours` after the last full read, so objects the server dropped leave
  the copy.
- The objects are stored as bundle files of at most 4 MiB under `rules/<id>/`, like any
  other rule source; `feeds fetch` reports the pages read, the objects kept and whether the
  read was full. `feeds test <id>` reads the collection in full and stores nothing.

### The Feeds screen

The console's Feeds screen (key `9`) shows the catalog and the custom feeds: an on and off
switch, the terms link, the credit line, the key name, the last fetch, the entry count, a
stale badge, the next run and the last error. With actions on it also:

- turns a feed on or off, and names the key of a keyed feed (under the console's key rule
  above);
- adds a custom feed (name, URL, format, column or field paths, kind, interval, expiry,
  key header and key name), off until switched on, and removes one; a rule source takes a
  rule kind and format, and a `folder` source a path inside `[feeds] rules_dir` once
  symlinks are followed (with `rules_dir` unset the console adds no folder source);
- shows or hides a rule source's titles with its "Show rule titles" switch
  (`POST /api/feeds/titles` with `{"id", "show_titles"}`): hiding covers matches already
  stored, and showing applies to matches stored from then on
  ([Hiding titles](#what-a-match-looks-like-1));
- tests a saved feed or the one being added.

Every change is checked as `feeds.toml` is, and a custom URL must be https, port 443, with no
credentials, query or fragment, and a host that resolves only to public addresses. The
console writes `feeds.toml` atomically and first writes an audit record,
`reports/response/<time>-feed-<random hex>.json`, with the action, the feed id, its URL for a
custom feed, the key name and `ui:<operator>`; if
the audit record cannot be written nothing changes. With `[feeds] enabled` off the screen is
read-only.

**Test** fetches and parses the feed from the console's own process, under the same URL
rules, caps and pinned address as the fetch, and shows the entry count, the dropped count
and up to 5 samples (for a rule source, the files kept and left out and up to 5 stored
names). It saves nothing. One test runs at a time and at most 5 a minute. The
console needs outbound HTTPS to the feed's host for it, and for a keyed feed the key in its
own environment or files; in `docker-compose.yml` the `ui` service has neither key variables
nor secrets, so a keyed feed is tested with `python -m agents feeds test <id>` in the
`agents` container.

### Running anywhere

Fetching needs the internet; matching reads only the store file. Whatever the platform, it
must provide:

- Outbound HTTPS, tcp 443, from the process that runs the exchange stage (`ship` or
  `run-all`) to the hosts of the feeds that are on. For the catalog:
  `feodotracker.abuse.ch`, `www.spamhaus.org`, `rules.emergingthreats.net` and
  `lists.blocklist.de`, and for `sigmahq-core` `github.com` and its download host
  `release-assets.githubusercontent.com`; for a custom
  feed, its URL's host. With
  `[connector.malwarebazaar]` on, also `mb-api.abuse.ch`.
- Each key as an environment variable or a mounted file, named in `feeds.toml`. The secret
  stores of AWS, GCP and Azure can inject either form.
- One state directory shared by the process that fetches and the agents that triage, so
  triage reads the `feeds.sqlite` the fetch writes (and `bazaar.json` for the per-hash
  lookup).

**On a single host** the `agents` service does it all: `run-all` fetches the feeds that are
due and triage reads the store. Allow its egress to the hosts above.

**With agents that have no egress**, the process that has egress runs `ship` with the
defaults, and only it is allowed out to the hosts above. The agents set `fetch = false` in
`[feeds]` (and `lookup = false` in `[connector.malwarebazaar]`, which then needs no key),
so their `run-all` only reads the store and the answer file. Both processes use the same
`[feeds]` settings and `feeds.toml` and share the state directory, read-write for the
process that fetches.

```ini
# The agents' config.ini
[feeds]
enabled = true
fetch = false

[connector.malwarebazaar]
enabled = true
lookup = false
```

## Rule matching

The Sigma rules of the rule sources that are on are matched against what this sensor
observed: one normalized event at a time (the record `agents/normevent.py` builds from each
log line), per source address. Their YARA rules scan the files the traps captured (see
[YARA rules on captured files](#yara-rules-on-captured-files)). This is not a SIEM: there
is no log store, search or query language, and a rule only ever sees this sensor's own
events and files. A match is shown beside a record and can select a playbook that asks for
it ([Playbook rule triggers](#playbook-rule-triggers)); it never changes the record's
judgement or any export, and anything a playbook would do outside the honeypot still waits
for approval.

### Turning it on

1. Turn on `[feeds] enabled` and at least one rule source of kind `sigma` (for example
   `sigmahq-core`, or your own rules as a `folder` source; see [Rule sources](#rule-sources)).
2. Turn on rule matching in `config.ini`:

   ```ini
   [rules]
   enabled = true
   ```

3. `python -m agents rules match` matches the log lines written since the last call, and
   `run-all` does the same before triage, so the records it writes carry their matches.

With `[rules]` off (the default) nothing is loaded or stored, and triage looks nothing up.

**Triage waits for matching.** With `[rules]` on, triage (in `run-all` and in `triage`)
reads only the log lines the stage has finished: up to its cursor, and not past the first
event queued for another try. When the stage stops at `max_lines_per_run`,
`max_bytes_per_run` or `max_run_seconds`, or queues an event, triage writes the records it
can and the rest wait for the next run, so no record is written before its matches are
stored. A session or campaign split by that point waits for its other lines: while lines
wait, triage judges what has finished by the time of the last line it read, not the clock.
The triage result says how many bytes wait (`held_bytes`); the stage's `lag_bytes` says why.
- The first call of the stage starts where triage stands. Lines before it belong only to
  records already written, so they are not matched (no back-fill) and triage is not held
  behind them.
- A run whose match stage fails (a store error, a broken rule set) does not hold triage:
  triage reads on and logs a warning, and records written in that run may lack matches. A
  broken stage never stops triage.
- A run that skipped matching because the match loop held the stage past
  `stage_lock_wait_s` still holds triage at the stage's cursor: the loop stores matches
  before it moves the cursor, so every line before it has its matches stored. Triage reads
  on with a warning only when the loop's heartbeat is stale, stopped or failing, so a
  wedged loop never stalls triage ([The match loop](#the-match-loop)).
- `triage --dry-run` and `run-all --dry-run` are not held.
- Run `triage` alone only alongside the stage (`run-all`, or `rules match` before it):
  without it triage waits.

### The field map

Sigma rules name the fields of the log they were written for. The map from those names to
the normalized event's fields lives in `detections/pipelines/winnie-events.yml`, in the
items whose id starts with `winnie_match_`. Each log source the sensor fills is limited to
the protocols and events that carry it, so a rule is only ever tried on events it could
describe:

| Log source | Events | Sigma fields | Event fields |
|---|---|---|---|
| `category: process_creation`, `product: linux` | SSH and Telnet commands | `CommandLine`, `Image` (the first word), `User` | `command`, `command_image`, `username` |
| `category: webserver` | HTTP, S3, model server trap (`llm`) and MCP trap (`mcp`) requests | `cs-method`, `cs-uri-stem`, `cs-uri-query`, `cs-uri`, `cs-user-agent`, `cs-host`, `cs-referer`, `sc-status`, `c-ip` | `http_method`, `http_path`, `http_query`, `http_uri`, `http_user_agent`, `http_host`, `http_referer`, `http_status`, `src_ip` |
| `category: proxy` | as for `webserver` | `c-uri`, `c-uri-stem`, `c-uri-query`, `c-useragent`, `cs-method`, `cs-host`, `cs-referer`, `sc-status`, `c-ip` | as for `webserver` |
| `category: database` | PostgreSQL, MySQL and MSSQL statements | `Query`, `query`, `Statement` | `statement` |
| `category: authentication` | login attempts on any protocol | `User`, `UserName`, `TargetUserName`, `IpAddress`, `SourceIp`, `Outcome`, `EventOutcome` | `username`, `src_ip`, `auth_outcome` (`success` or `failure`) |
| `product: redis` | Redis commands | keywords | the command text |
| `product: postfix` | SMTP commands | keywords; `Relay access denied` reads as the sensor's `SMTP relay attempt` | the message |
| `product: winnie` | every event | the normalized event's own field names | as named |

A keyword (a value with no field) is looked for in the event's text fields, not in its
protocol, event name, session, sensor or time. `product: winnie` is for rules written for
this sensor: they name the event fields directly, such as `http_x_forwarded_for|cidr`.

The two traps add their own fields, named as they are in `webserver`, `proxy` and
`product: winnie` rules:

| Field | Trap | Value |
|---|---|---|
| `llm_operation` | model server | what the request asked for: `inventory`, `generate`, `chat`, `embed`, `pull`, `push`, `create`, `copy`, `delete`, `key`, `blob` or `other` |
| `llm_route` | model server | the API route the request matched |
| `llm_model` | model server | the model name the request gave |
| `mcp_method` | MCP | the JSON-RPC method, such as `tools/call` |
| `mcp_tool`, `mcp_prompt`, `mcp_resource` | MCP | the tool, prompt or resource URI the message names |
| `signals` | both | the trap's signal names, joined by commas (`signal` holds the strongest) |

For the MCP trap, `http_user_agent` is the request's User-Agent header and `client` is the
name and version the MCP client gave.

### Rules that are not applicable

A rule is loaded only when its log source is one of the above and every field it names
(negated ones and field references included) is in the map. Any other rule is counted as
not applicable and left alone: a Windows or cloud rule, a DNS or file event rule, or one
that names a field the sensor never writes. A field that is never there would make a `not`
over it always true, so such a rule is never half applied.

What is matched, and the bounds (`[rules]` in `config.ini`):

- Regular expressions run on RE2, which has no backtracking: a pattern RE2 cannot run
  (backreferences, lookarounds) leaves its rule out, counted as not supported.
- An event is tried only against the rules of the log sources that can describe it: by its
  protocol and its kind (a command, a login attempt). `product: winnie` rules are tried on
  every event.
- A text field longer than `max_field_chars` (2,048) is matched as its first and last
  halves, so the time a rule takes does not grow with what a visitor sends. Something in the
  middle of a longer field is not seen by the rules.
- Each event has a time budget, `event_time_ms` (50). An event whose rules did not all run
  in it is never dropped silently: it is queued in `<state-dir>/rulematch_pending.json`
  (owner only; at most `max_pending`, 200) and finished at the start of the next call with
  `retry_time_ms` (1,000). If it is cut short again, or its line is gone (the log was
  replaced), or the queue is full, it is stored as a match of kind `incomplete`, titled
  "rule matching did not finish", with no source or rule. The queue holds where the line
  is, its digest, and the event's time, protocol, connection and address, never its text.
- A rule file over `max_file_bytes` (1 MiB), nesting deeper than `max_yaml_depth` (32) or
  with more than `max_yaml_nodes` (100,000) nodes is left out, and so is any file with a
  YAML anchor or alias. At most `max_rules_per_source` (5,000) rules are read per source and
  `max_rules` (20,000) in all.
- One rule is left out, counted by reason, when it has more than `max_rule_values` (256)
  detection items and values (modifier expansions counted out), has more than
  `max_rule_patterns` (32) `|re` regular expressions, or has a pattern longer than
  `max_pattern_length` (1,024) characters. The value cap is checked again on the rule's
  parsed condition, where a detection named twice in the condition counts twice.
- Building a rule's matcher costs about the square of its comparisons in memory (about
  25 bytes each; one hostile rule of 20,000 values used about 4.5 GB), so each rule is
  charged that square against `max_matcher_cost_per_source` (2,000,000, about 50 MB) and
  `max_matcher_cost` (4,000,000, about 100 MB, over every source); a rule past either is
  left out as `over the matcher budget`.
- Compiled patterns are budgeted by their RE2 program size: `max_pattern_size_per_source`
  (2,000,000 instructions) per source and `max_pattern_size` (4,000,000) over every source;
  a rule past either is left out as `over the pattern budget`.
- Loading one source may take `load_time_s` (30 seconds); past it the rules compiled so far
  are used and `rules status` shows the source as loaded only in part.
- One call stops after `max_run_seconds` (60), before its next line: the cursor is saved at
  the last line finished, the result says `time_bound` and the lag, and the rest waits for
  the next call, so `run-all` always gets to triage.
- Collection actions (`action: global` and the like) and rules without a UUID `id` or a
  title are left out, and so are correlation rules in a form not evaluated here (see
  [Correlation rules](#correlation-rules)), counted as such.
- Each call reads at most `max_lines_per_run` (20,000) lines and `max_bytes_per_run`
  (32 MiB) of the log; the rest waits for the next call, and the result says how far
  behind the log the stage is (`lag_bytes`). Triage waits with it (see above).
- The store keeps at most `max_stored` (100,000) matches and none older than
  `[agents] record_retention_days`.

### Correlation rules

A Sigma correlation rule counts the matches of the rules it refers to. Here it counts them
per source only: the events of one source, as this sensor saw them, never across sources
and never from any other log. A source is an IPv4 address (an IPv4-mapped IPv6 address,
`::ffff:192.0.2.1`, counts as its IPv4 address), or an IPv6 address's /64: one
network can hold many addresses, and counting them apart would let it fill
`correlation_max_sources` and push every other source out. The match still records the
full address. A rule's `group-by` splits one source's matches further (by connection, say).
Evaluated:

- `event_count`, `value_count`, `temporal` and `temporal_ordered`, with the conditions
  `gte`, `gt` and `eq`. `temporal` compares the number of its rules seen with its condition
  (by default, all of them); `temporal_ordered` is evaluated only with its default
  condition, every rule in turn. A correlation is met by the match that brings its count in its
  `timespan` to the condition; it is not met again for that address and group until a
  `timespan` has passed. `eq` is met when the count reaches the number.
- Group-by and counted field names go through the field map of each rule the correlation
  refers to; a name that is not mapped, that the rules map differently, or a referenced rule
  that is not applicable makes the correlation not applicable.
- `generate: false`, Sigma's default, means the referenced rules are not reported on their
  own, only the correlation; `generate: true` reports both. A correlation that is left out
  silences nothing.

Left out, counted as `correlation form not supported`: `lt`, `lte` and `neq` (true before
enough events arrive, so they can only be decided when a window closes), `value_sum`,
`value_avg`, `value_median` and `value_percentile`, extended (boolean) conditions, aliases,
a `temporal_ordered` rule with any other condition, a correlation of a correlation, and one
referring to more than 32 rules. A correlation that
needs more matches than `correlation_max_events` or spans more than
`correlation_max_timespan` is counted as `correlation over a bound`.

The state, per source address, is bounded and carried between runs in
`<state-dir>/rulecorr_state.json` (owner only):

- `correlation_max_sources` (1,000): sources (addresses, or IPv6 /64s) tracked; the one
  seen longest ago goes first.
- `correlation_max_events` (100): rule matches kept for one source, across its rules and
  groups; the oldest go first.
- `correlation_max_timespan` (86,400 seconds): the longest `timespan` a correlation may have.

Group values, counted values and log lines are kept as digests, never as text. A stop
between storing the matches and saving the state or the cursor reads the lines again
without counting them twice. A malformed or oversized state file starts empty, says so in
the stage's result and the log, and is replaced on the next save; a state that would not fit
under 64 MiB loses the addresses seen longest ago when it is saved. A link at the path is
not followed: the stage reports an error and keeps its cursor until the link is removed.
Events without a time or a source address are not counted.

One address's `correlation_max_events` is shared by every correlation rule and group: if a
single event matches as many correlated rules as that bound, older matches are evicted
before any rule can reach its count (`events_evicted` in the stage's result shows it).

### YARA rules on captured files

The YARA rules of the rule sources of kind `yara` that are on scan the files this sensor's
traps captured in the quarantine (FTP and S3 uploads, model-server blobs, anything the
quarantine kept). Turn on `[feeds] enabled`, a `yara` rule source and `[rules] enabled`;
the agents find the quarantine where the traps keep it (`<data-dir>/quarantine`, or
`[listeners] quarantine_dir`).

What is scanned, and when:

- **An upload a log line names.** When a line records an FTP or S3 upload the quarantine kept
  whole (`file_sha256`), the stage scans that file before the line counts as matched, so
  triage, which waits for the stage, writes the record with the file's matches.
- **Every other captured file** not yet scanned with the current rule set, after the new
  lines: a file no line names, and every file again when the rule set changes (a source
  fetched with new rules, a source turned on or off, a bound changed). Each call reads a
  window of at most 20,000 sidecars in name order, from where the last
  call stopped; the position moves past the files done and is kept in the store with the
  scans. At the end of the quarantine it starts over, so a quarantine of any size is
  covered in turn, and a rule set change starts it from the beginning.
- Each file is scanned once per rule set, at most `yara_max_files_per_run` (200) per call
  and for at most `yara_file_budget_s` (20 seconds) of scanning per call; a line whose file
  has no room left in this call waits for the next one, and so does triage. Files left for
  later are counted in the result (`left_for_later`) and scanned at a later call.
- **A file the budget cuts short.** When the file budget runs out while a file is being
  scanned, what the sources that ran found is kept in the store and the file is tried
  again at the next call with the sources that did not run; its line, even the first of
  the call, waits, and so does triage. After `yara_file_retries` (2) such retries the file
  is recorded with what it has and a match of kind `incomplete`, counted as
  `out_of_retries`, and the line goes on: a line never waits for ever.
- **A file not in the quarantine yet.** An upload line names the stored file
  (`quarantine_name`); the stage reads that file's sidecar directly and uses it when it
  names the same SHA-256. Otherwise it looks among the newest sidecars, and reads them again
  when the file is not there (at most four reads a call). If the file is still not there and
  the line is less than `yara_file_wait_s` (120 seconds) old, the line waits for a later
  call (`waiting_for_file`), and so does triage. An older line whose file never appeared
  goes on and is counted as `not_found`.
- **Records are written once.** A record triage wrote before a rescan (after the rule set
  changed) keeps the file matches it was written with; the new matches are in the store,
  `rules status` and the records written after the rescan.

How a file is read: from the quarantine's own sidecar (`<name>.bin.json`) the stage takes the
file's SHA-256; it opens `<name>.bin` without following a link, only when it is a regular
file (a FIFO or device is never waited on), reads at most `yara_max_scan_bytes` (16 MiB),
and checks that the bytes hash to that SHA-256. The bytes go to the scanner in memory: the
file is never executed, unpacked or written anywhere. A file that is a link, not a regular
file, over `yara_max_scan_bytes` or gone is recorded as `unreadable`, one whose bytes do
not match as `mismatch`; neither is scanned, and each gets a match of kind `incomplete` so
its record shows the file was not scanned.

How rules load:

- Each rule file is compiled on its own, in its own namespace, with `include` refused (a
  file with an include statement is left out, `include refused`; one in a comment does not
  count).
- Modules: `pe`, `elf`, `macho`, `dotnet`, `dex`, `lnk`, `hash`, `math` and `string`, which
  read only the scanned bytes. A rule that uses any other module (`console`, `cuckoo`, `vt`,
  `time`, `zip`, `crx`, or one the engine does not know) is left out, counted as `module
  refused`, and the rest of its file loads.
- A file that does not compile is left out (`file does not compile`); a rule that does not
  compile is left out and the rest of its file loads (`rule does not compile`). Two causes
  have their own reasons: a rule with a string its condition never uses (`unused string`;
  the engine refuses it, and a string named `$_...` is exempt), and a rule whose name is
  not a match id of at most 128 letters, digits and underscores (`rule name not allowed`).
  A file over `yara_max_file_bytes` (1 MiB) or not UTF-8 is left out. At most
  `yara_max_rules_per_source` (5,000) and `yara_max_rules` (20,000) rules load; a file that
  would pass either is left out whole. Compiling one source may take `yara_compile_time_s`
  (30 seconds), checked between files; past it the files compiled so far are used and the
  source shows as loaded only in part.

Each scan has a timeout, `yara_scan_timeout_s` (5 seconds). A scan cut short is stored as a
match of kind `incomplete` on that file ("rule matching did not finish"), with whatever the
other sources matched; it is not tried again until the rule set changes. Matches are tracked
only where a rule's condition counts them or reads their offsets, and then at most
`yara_max_matches_per_pattern` (1,000) per pattern, so a file that repeats a pattern
millions of times costs little memory. The cap is also what a count sees: a rule whose
condition needs a count at or over the cap (`#a > 1000` at the default) can never match.
Raise the setting (up to 10,000) if a source has such rules.

A source whose scans time out `yara_source_timeouts` (2) times in one call, on files or on
event text, is set aside for the rest of that call: its remaining scans are skipped, files
wait for the next call (a file is not recorded as scanned without it), and `rules status`
names it on its "last YARA run" line.

A match keeps the source id, the rule's name as its id, and from the rule's metadata its
title (`title` or `description`, else the name), `author`, level (`severity` or `level`
naming a Sigma level: `informational`, `low`, `medium`, `high`, `critical`) and ATT&CK
technique ids (from metadata whose key names attack, mitre, technique, tactic or ttp, and
from tags such as `T1105`). The same rule name in two files of one source is one rule. With
the file's SHA-256 it keeps the time, connection and address of the line that named the
file (or the sidecar's time and address). No rule text, matched string or file content is
kept.

The same rules also scan two fields of each new log line's normalized event: a decoded
command (`command`) and an HTTP request body (`http_body`). Each field is scanned on its
own, at most `yara_max_event_chars` (4,096) characters of it, with a timeout of
`yara_event_timeout_s` (1 second; the engine's timeout counts whole seconds, so it cannot be
shorter). A rule counts on event text when one of its strings matched, or when it matches
the text but not as many zero bytes: a rule resting on another rule's strings (a private
rule included) counts, and a rule whose condition is only about size or always true
(`filesize < 100`, `true`) does not match every command. A match is stored as kind `event`
on that line, in the same shape as a Sigma match with format `yara`; a scan that timed out
is stored as kind `incomplete` on the line.

Text scanning is best effort. One call spends at most `yara_text_budget_s` (5 seconds) on
it; past that, and for a source set aside, the call's remaining event text is not scanned.
Those lines are not held: they count as matched, the number is in the result
(`texts_skipped`) and on the "last YARA run" line of `rules status`, and they are not
scanned as text later. `yara_scan_events = false` turns event text off and leaves files on.
Event text is scanned even when there is no quarantine.

### STIX indicators

The indicators of the rule sources of kind `stix` that are on (STIX 2.1 bundles from a file,
an archive, a folder or a [TAXII collection](#taxii-collections)) are matched against this
sensor's events. Turn on `[feeds] enabled`, a `stix` rule source and `[rules] enabled`.

How indicators load:

- Each bundle file is read within `stix_max_file_bytes` (8 MiB), `stix_max_json_depth` (32)
  and `stix_max_objects` (50,000); a file past one is left out and counted. At most
  `stix_max_indicators_per_source` (20,000) and `stix_max_indicators` (50,000) load; every
  pattern parsed, kept or refused, counts toward the per-source cap. Compiling one source
  takes at most `stix_compile_time_s` (30 seconds); past it the indicators compiled so far
  are used and `rules status` shows the source as loaded only in part. A source is
  compiled again only when its files or these settings change.
- `indicator` objects with `pattern_type` `stix` are taken (a STIX 2.0 indicator, which has
  no `pattern_type`, too). Of several versions of one id, the newest `modified` is used. A
  revoked indicator, or one whose `valid_until` has passed, is counted and not matched;
  `valid_from` and `valid_until` are checked against each event's time (`valid_until`
  excluded).
- A match carries the indicator's `name` (its id when it has none), the author (the name of
  the `identity` its `created_by_ref` names, when the source holds it), its kill chain
  phases, and ATT&CK technique ids from its `external_references` (`mitre-attack`) and from
  `indicates` relationships to `attack-pattern` objects in the same source. The level is a
  label naming a Sigma level (`high`, ...), else `confidence`: 0 informational, 1 to 29 low,
  30 to 69 medium, 70 to 100 high; else empty.
- Each pattern is checked before it is parsed (`stix_max_pattern_length` 4,096 characters,
  `stix_max_pattern_depth` 16 brackets) and after (`stix_max_pattern_nodes` 200
  observations and comparisons, `stix_max_set_size` 256 values in one `IN`,
  `stix_max_repeats` 32, at most the 32 ways each part of a pattern keeps, a `WITHIN` of at most `stix_max_window_s`). `LIKE` and `MATCHES`
  run on RE2, in linear time, at most `stix_max_regex_length` (1,024) characters each and
  `stix_max_regex_size_per_source` (2,000,000) compiled instructions per source; a pattern
  RE2 refuses (a backreference, say) leaves its indicator out. Timestamp, binary and hex
  literals are not supported. Each reason is counted.

What an indicator is matched against, from each event:

| Object | Properties |
|---|---|
| `ipv4-addr`, `ipv6-addr` | `value`: the source address |
| `network-traffic` | `src_ref.value`, `src_port`, `dst_port`, `protocols` (transport and protocol) |
| `network-traffic` `http-request-ext` | `request_method`, `request_value` (path and query), `request_header` (`User-Agent`, `Host`, `Referer`, `Content-Type`, `Origin`, `X-Forwarded-For`; names in any case) |
| `user-account` | `account_login`, `credential` |
| `file` | `name`, `size`, `hashes.'SHA-256'` |
| `process` | `command_line` |
| `url` | `value`: scheme, `Host` and request path |
| `domain-name` | `value`: the `Host` name |

An indicator naming any other path (`file:hashes.MD5`, `process:pid`, `email-addr`, ...)
is not applicable: counted, never matched. A text field over `stix_max_field_chars` (2,048)
characters is matched as its first and last halves.

How patterns are matched:

- Comparisons `=`, `!=`, `<`, `<=`, `>`, `>=`, `IN`, `LIKE`, `MATCHES` (found anywhere in
  the value), `ISSUBSET` and `ISSUPERSET` (address ranges) and `EXISTS`, each with `NOT`;
  `AND` and `OR` inside an observation. A comparison on a property the event lacks, or on a
  value of another type, is false, `NOT` included. `[*]` takes any element of a list.
  Hashes compare without regard to case (`=`, `!=`, `IN`). On an address, `=` is equality
  on the value: `[ipv4-addr:value = '198.51.100.0/24']` matches only the value
  `198.51.100.0/24`, never an address in it (a single address written as `/32` or `/128`
  is that address); `ISSUBSET` and `ISSUPERSET` test containment.
- **Simple indicators** (one `=` on a single address, a SHA-256, a domain name or a URL,
  without a qualifier) are written to the feed store under the source's id, so triage lists the
  addresses and hashes in `feed_matches` beside the other feeds. A row expires at the
  sooner of the source's expiry and the earliest `valid_until` it holds, and is written
  again before then; an indicator with less than `stix_feed_horizon_s` (2 hours) of
  validity left, an address the store does not keep (not public), and every domain name
  and URL are matched here instead. `stix_feed_store = false` matches every indicator here.
  The match stage writes these rows itself, so it needs write access to `feeds.sqlite`
  (with agents that have no egress, too); when it cannot write, the indicators are matched
  here. A source left with no simple indicators (all revoked, say), or no longer loaded,
  has its row removed at the next call, and with `stix_feed_store = false` every row the
  stage wrote is removed. A rewrite that only an indicator's `valid_from` calls for waits
  at least `stix_feed_min_rewrite_s` (10 minutes) after the last; until then that indicator
  is matched here. As for every feed, the store keeps an IPv6 address as its /64, so a
  simple IPv6 indicator matches in `feed_matches` any address of that /64, while one
  matched here takes the exact address.
- **Patterns over several events** (`AND`, `OR` and `FOLLOWEDBY` between observations,
  `REPEATS`, `WITHIN`, `START`/`STOP`) are matched per source address, over the events that
  met one of their observations, in state kept in `stixcorr_state.json` (mode 0600) between
  runs. `FOLLOWEDBY` goes by event time; `AND`, `FOLLOWEDBY` and `REPEATS` take distinct
  events, and a match takes the events it was made of and no others; a line read again
  after a stop adds nothing and makes no second match. At most `stix_max_sources` (1,000)
  addresses and `stix_max_events` (100) events per address are kept, none older than
  `stix_max_window_s` (one day). A match over one event is of kind `event`, over several of
  kind `correlation`.
- One call spends at most `stix_budget_s` (5 seconds) matching patterns; past it the call's
  remaining events are not matched. They are counted in the result and on the "STIX
  indicators loaded" line of `rules status`, and are not matched later.

A match is stored like a Sigma match with format `stix`: the source id, the indicator id as
the rule id, its name, author, level, techniques and kill chain phases. It shows on the
record's `rule_matches`, as the console signal `rule.<source id>.<indicator id>`, in the
digest, and can select a playbook. No pattern, compared value or matched value is printed,
logged or stored outside `rules/`, except the simple indicators' values in the feed store,
which `feed_matches` shows as for any feed.

### Suricata alerts

Suricata can run beside the sensor and watch the traffic to it with a ruleset you choose.
Winnie adds no Suricata code, rules or dependency: the `suricata` compose profile runs the
upstream image, and the match stage reads the alert lines of the EVE file Suricata writes.

```sh
SURICATA_INTERFACE=eth0 docker compose --profile suricata up -d suricata
docker compose --profile suricata run --rm suricata suricata-update   # fetch the ruleset
```

The container captures on the host's interface (`network_mode: host`). It drops every
capability and adds back only the ones capture needs: `NET_RAW` and `NET_ADMIN` to open the
interface, `SYS_NICE` for its worker threads, and `SETUID`, `SETGID`, `SETPCAP`, `CHOWN` and
`DAC_OVERRIDE` so the image's start-up can set up its own user, hand it its directories and
drop to it. That user is 10001, the agents' uid, so
the agents can read `eve.json`. The image is pinned by tag; set `SURICATA_IMAGE` to choose
another. The ruleset, its update sources and any update key live in Suricata's own volumes
(`suricata-rules`, `suricata-etc`), never in Winnie's config. Suricata writes `eve.json` to
the `suricata-eve` volume. Only `agents` and `match-loop` mount that volume, read-only, at
`/suricata`; no trap container mounts it.

To read the alerts, turn on `[rules] enabled` and `[suricata] enabled`, and name the sensor's
own addresses:

```ini
[suricata]
enabled = true
eve_file = /suricata/eve.json
# As Suricata sees them on the capture interface; behind NAT, the private address.
sensor_addresses = 192.0.2.10, 2001:db8::10
```

`sensor_addresses` takes addresses or networks; `[listeners] ftp_pasv_address` counts too.
With no sensor address every alert is left out, and `rules status` says so.

What is read:

- Only lines whose `event_type` is `alert`. Nothing else in the file is read, kept or
  logged. Each field is checked for its type and bounded. A line that is not JSON, nests
  deeper than `max_json_depth` (16), is longer than `max_line_bytes` (64 KiB), or has a field
  of the wrong type is counted and skipped. A partial last line is read once it is finished.
- Each call reads at most `max_lines_per_run` (20,000) lines, `max_bytes_per_run` (32 MiB) and
  `max_run_seconds` (20 s); the rest waits for the next call. The reader keeps its place in a
  cursor like the event log's, so a rotated, truncated or rewritten file is read again from
  its start.
- **Direction.** An alert belongs to the address that is not the sensor's. An alert between
  two addresses that are not the sensor's ("neither address is the sensor's"), or between
  two of the sensor's ("both addresses are the sensor's"), is counted and left out. So is an alert older than `max_age_hours` (24) or
  ahead of the clock.

What is kept: each alert becomes a rule match of format `suricata` with source id
`suricata`, rule id `gid:sid`, the signature as its title, no author, and its level from
the severity (1 high, 2 medium, 3 low, 4 informational, anything else none). ATT&CK
technique ids come from the rule's metadata (`mitre_technique_id`). The category,
payload, HTTP fields and other metadata are not kept. Repeats of one signature from one
source on one connection within `repeat_window_s` (3,600 s) are one match with a count, and
the match covers the time from its first alert to its last. A source
gets at most `max_signatures_per_source` (50) new matches per call, and a call stores at
most `max_rows_per_run` (2,000). An alert read twice is counted once.

How an alert finds its record:

- A TCP alert is tied to the source's activity in the event log (the same source address,
  or IPv6 /64). It shows on the records of that source and protocol whose time span holds
  it, within `slack_s` (120 s) either side. An alert whose source has no activity yet waits,
  up to `record_wait_s` (300 s) and `max_pending` (2,000) alerts. After that it is kept by
  source address only and shows on any record of that source whose span holds it.
- Alerts over UDP, ICMP and other protocols are kept by source address only at once.
- The match loop acts only on alerts tied to a protocol, and never on one kept by source
  address only. Triage and the hourly run's playbooks see both.

Where it shows: under "Rule matches" on the record page and in `rule_matches`, as a digest
line `Suricata alert 1:2000001, rule source says: <signature>: high, 3 alerts`, and in the
console as the signal `rule.suricata.<gid:sid>`. The console labels the signature as text
from the rule source and shows it as plain text. A playbook triggers on these alerts with
`rule_sources = ["suricata"]` or `rule_ids = ["1:2000001"]`. The feed id `suricata` is
reserved.

`rules status` has a `suricata (alerts)` line: on or off, the file and whether it is missing
or stale (unchanged for `stale_hours`, 24), the lag in bytes, the alerts read and kept, the
lines and alerts left out by reason, those waiting for their source's activity, and the
matches of the last day. With `[rules] enabled` off the line says the file is not read.

Known limits:

- A record triage already wrote does not get an alert read after it. A later record of the
  same source does.
- Suricata's EVE output must include alerts (`types: - alert` under `eve-log`), and the
  file must be readable by uid 10001.
- Behind NAT, Suricata sees the private address: put that in `sensor_addresses`.

### Commands

```sh
python -m agents rules match            # match the new log lines, scan captured files, store
python -m agents rules match --dry-run  # match, store nothing, leave the cursor
python -m agents rules status           # per source: loaded, not applicable, left out, matches
python -m agents match --follow         # the match loop (see The match loop)
```

`rules status` lists, per rule source, the rules and correlation rules loaded, the rules
not applicable, the rules left out by reason, the matches of the last day, whether the
source is stale or was loaded only in part; for a YARA source the rules loaded from how
many files and the rules left out by reason; and the stage's lag behind the log in bytes, the
events whose matching did not finish in the last day, the events waiting to be tried
again, the YARA rules loaded and the captured files scanned in the last day by how each scan
ended, and what the last call's YARA scanning left undone: events not scanned as text,
text scans that timed out, files left for the next call, lines waiting for their file, and
the sources set aside after repeated timeouts; and the match loop's heartbeat. For a STIX
source it lists the indicators loaded, written to the feed store, matched here, not
applicable, left out by reason, expired and revoked, and its matches of the last day, and
for the last call the events not matched within the STIX time budget. No rule text, pattern or matched value is printed, logged or stored.

The stage keeps its place in `<state-dir>/rulematch_cursor.json`, the same kind of cursor the
triage and export readers use, so a rotated, truncated or rewritten log is read again from
its start. The matches go to `<state-dir>/rulematches.sqlite` (owner only), one row per event
and rule, and the cursor is saved only after they are stored: a line read twice stores
nothing new. The store, its journal, WAL and shared-memory files are checked through one
open handle on the state directory, and a link at any of them is refused.

Known limits:

- Two byte-identical log lines are one line to the stage: they store one row per rule, and
  a correlation counts them once.
- Lines written to a log after the stage's last call and before the log is rotated are not
  matched: the stage reads the new log from its start and never goes back to the old one.
  Since triage reads no further than the stage, a rotation the rotation check allows
  (triage's cursor at the end of the log) comes after the stage has finished the log too;
  a log rotated without that check, or in a run whose stage failed, can still lose them.

### What a match looks like

- **On the record.** Triage adds `rule_matches` to a record: per rule, its source id, rule
  id, title, author, level, ATT&CK technique ids, the kind (`event`, `correlation`, or
  `incomplete` for events whose matching did not finish), the first matching event's time
  and connection, and the count. An SSH session gets the
  matches of its connection; a campaign those of the connections it kept, and, when it
  counted more than it kept, those of its source address (or IPv6 /64) and protocol within
  its window. At most 50 rules per record.
- **On a captured file.** Each file entry of a record (`files`) with a SHA-256 gets the YARA
  rules that matched those bytes (`rule_matches`, kind `file`, or `incomplete` when its scan
  did not finish), looked up by the hash, so every record of a source that sent the same
  file gets them; the record's own `rule_matches` lists them too. On the record page the
  file's row names them after its hash, as "YARA: title (by author)", and the digest line
  counts files: `rule Example dropper script (by Example Author): high, 1 file`.
- **On the record page** they are listed under "Rule matches" with the title, the level, the
  count, the author and the ATT&CK techniques.
- **In the digest** each is a line such as
  `rule Redis dump directory changed (by Example Author): high, 2 events`.
- **In the console** each rule is an option, `rule.<source id>.<rule id>`, labelled with its
  title and author, in the Records screen's Rules filter (`rule=` on `/api/records`), and
  each technique such a rule names is an option in the same filter, `attack.<id>` (lower
  case). Events whose matching did not finish are their own option, `rule.incomplete`, and
  a digest line `rule matching did not finish, N events`.
- Rule authors are credited wherever a rule's title is shown, as the Detection Rule License
  that SigmaHQ's rules carry asks.
- **Hiding titles.** A rule source whose provider asks that rule titles stay private can be
  set to `show_titles = false`: in `feeds.toml` (under `[catalog.<id>]` or on a custom
  source), with the "Show rule titles" switch on the Feeds screen, or, for Suricata alerts,
  `[suricata] show_titles = false` in config.ini or the "Suricata rule titles" feature
  switch on the Settings screen. Its matches then show the rule id in place
  of the title and no author in records, the console, the digest, queued approvals, the
  actor stage's evidence rows and the match store (notifications carry no rule titles).
  Turning titles off hides them when they are read, including matches stored earlier;
  digests already written to `reports/daily/` and approval audit records already written
  to `reports/response/` are not rewritten. Matches are stored with the rule id while titles are off, so turning titles
  back on shows them for matches stored from then on, not for those stored while they were
  hidden. A source removed on the Feeds screen while hiding its titles stays hidden
  (`[titles] hidden` in `feeds.toml`). When the catalog or `feeds.toml` is refused, or
  `[suricata]` does not read, every title is hidden.

### Playbook rule triggers

A playbook's `[when]` (or a step's `only_if`) can ask for a rule match: by rule id
(`rule_ids`), rule source (`rule_sources`), lowest level (`rule_level_at_least`), ATT&CK
technique (`rule_techniques`, where `T1059` also takes its sub-techniques) and kind
(`rule_kinds`: `event`, `correlation` or both). One match on the record must meet all of
them. An incomplete match (matching did not finish) and a feed match never meet a rule
trigger. `python -m agents playbooks --validate` checks the fields. A rule's level is what
its own file declares, so a level trigger should also name the rule sources it trusts
(`rule_sources`): otherwise a rule from any source that matches everything and calls itself
critical selects the playbook for every visitor. The shipped `rule_match_high` playbook
asks for a match of level high or above and ships off (`enabled = false`); turn it on after
uncommenting its `rule_sources` line with your trusted sources. See
[Playbooks: rule match triggers](playbooks.md#rule-match-triggers) for the fields and an
example. `rule_ids` names Sigma rules by their UUID and STIX indicators by their id
(`indicator--<uuid>`); a STIX indicator match can also be selected by its source, level,
technique or kind.

The safety model is the same as for every playbook: local steps (tarpit, budget mode,
planted token, tag, fuller capture) apply inside the honeypot; an enforce step (a block, a
detection to publish, a ticket) becomes a request in the approval queue and needs another
condition than the rule match. The request names the matching rules by title, author, level
and techniques, never their text.

### The match loop

`run-all` runs once an hour. The match loop runs beside it and matches new lines as they
arrive, so a rule-triggered playbook can slow a source down while it is still connected:

```sh
python -m agents match --follow    # or: python -m agents rules match --follow
python -m agents match             # one call, the same as rules match
```

With Docker, the `match-loop` profile runs it in its own container, using the agents' image
and directories:

```sh
docker compose --profile match-loop up -d match-loop
docker compose logs match-loop
```

That container has no network (`network_mode: none`), no model key, no AWS settings and no
connector secrets. It runs read-only as the agents' user with every capability dropped and
`no-new-privileges`, and writes only the agents' data volume and the per-source state.

**What a turn does.** Each turn runs the match stage on the lines since its cursor, reads
the matches stored since the loop's own checkpoint, and for each one that meets a
playbook's rule trigger applies that playbook's local steps to the per-source state the
front-ends read. A turn may do this and nothing else:

- Only a playbook whose `[when]` sets a rule condition and otherwise only `protocols`, and
  only the local steps whose `only_if` is empty or uses the same conditions. A playbook or
  step that needs a judgement, a signal or another record field waits for the hourly run.
- Never a notify, enrich or enforce step, never a model call, never a network request.
- The response engine's source gates hold: nothing for a non-global address or one in
  `[respond] never_act_on`, nothing while the last response run suspected a proxy, nothing
  for a source seen over SIP (its address may come over UDP, which only triage checks), and
  nothing at all while `[respond] enabled` is off. `plant_token` needs the sensor seed.
- One playbook runs once for one source per `loop_action_ttl_hours` (24 by default) or the
  playbook's `cooldown_minutes`, whichever is longer, however many rules the source trips;
  and not within `cooldown_minutes` of the hourly run's last run of it for that source.
- One daily cap, `max_runs_per_day`, covers the loop's and the hourly run's runs of a
  playbook together. A run the loop started for a source is counted once: the hourly run
  finishes it (and queues its enforce steps) without counting it again. One source gets at
  most a tenth of a playbook's cap from the loop (at least one run), so one busy source
  cannot use it up for the others.

Rules and playbooks are read again every minute. `[respond]` (including `never_act_on`)
and the loop's own keys are read at start: restart the loop after changing them.

The loop leaves a note for each playbook it applied (`<state-dir>/matchloop_notes.json`,
kept 7 days). The hourly run still writes the record with its rule matches, runs every
playbook as usual and queues any enforce request for a person; its result marks a run whose
local steps the loop applied first (`loop_applied_at`). Applying a local step twice leaves
the same per-source state. With the loop running, `run-all` does not need to run the stage
itself: when the loop holds it, `run-all` skips it and triage reads up to the loop's
cursor.

**When it runs a turn.** The loop checks the event log's size and inode every second and
runs a turn when the log changed and at least `follow_interval_s` (5 s by default) has
passed since the last turn, or at once while work is left over. With nothing new it still
runs a turn after an idle wait that doubles from `follow_interval_s` up to
`follow_max_idle_s` (60 s), so the heartbeat stays fresh. A turn reads at most
`loop_max_matches_per_turn` matches and applies at most `loop_max_actions_per_turn`
playbooks, within the stage's own bounds; the rest waits for the next turn.

**One at a time.** One loop runs per state directory (`<state-dir>/matchloop.lock`): a
second one exits with "another match loop holds ...". The loop never takes the run lock
`run-all` holds. Each turn holds the stage lock (`<state-dir>/rulematch.lock`) that
`run-all` and `rules match` also take around the stage. `run-all` waits up to
`[rules] stage_lock_wait_s` (90 s, longer than one stage call's `max_run_seconds`) for a
turn to finish; past that it skips matching for that run, logs a warning, and reports
`"status": "busy"` for the stage. Triage then still waits at the stage's cursor, which the
loop moves only after it stores the matches, so no record is written without them. When
the loop's heartbeat is stale, stopped or failing, triage reads on and logs a warning
instead, so a wedged loop cannot stall triage.

**Restarts.** The stage keeps its cursor; the loop keeps a checkpoint on the store's
insertion counter (a number that only grows, so a clock step cannot skip a match) and a
ledger of what it applied (`<state-dir>/matchloop_actions.json`). After a stop it carries on
from the checkpoint and applies nothing twice. The first start begins at the matches stored
from then on: earlier matches belong to records the hourly run handles. Each turn writes
the ledger before it changes the per-source state: when the ledger cannot be written the
turn applies nothing, counts as failed and backs off. A stop between the two loses that
turn's local steps, which the hourly run applies with the record.

**Errors.** A failed turn is logged by its error type only, counted, and tried again after a
back-off that doubles from `follow_interval_s` up to `follow_max_idle_s`. The loop does not
stop on errors. After `loop_failure_alarm` (5) failed turns in a row the heartbeat says so.

**Stopping.** SIGTERM or SIGINT (`docker compose stop`, Ctrl-C) lets the current turn
finish; the loop then writes a `stopped` heartbeat and exits. The compose service's
`stop_grace_period` (120 s) outlasts one turn at the default `max_run_seconds`; raise both
together.

**Heartbeat.** `<state-dir>/matchloop_heartbeat.json` (owner only) holds the last turn's
time, the stage's lag in bytes, counts of turns, matches and actions, the last error's type
and the failures in a row. `rules status` prints it, and the console's Overview shows a
"Match loop" check wherever a loop has run. It is flagged stale when no turn ran for longer
than twice `follow_max_idle_s` plus `max_run_seconds` plus 30 s, and failing after
`loop_failure_alarm` failures in a row.

```ini
[rules]
#follow_interval_s = 5
#follow_max_idle_s = 60
#loop_max_matches_per_turn = 1000
#loop_max_actions_per_turn = 100
#loop_action_ttl_hours = 24
#loop_failure_alarm = 5
#stage_lock_wait_s = 90
```

## MalwareBazaar lookups

With `[connector.malwarebazaar]` on, Winnie asks abuse.ch MalwareBazaar what it knows about
each file a captured FTP or S3 upload left whole in the quarantine. A known file's row on
the record page then shows its malware family, the date MalwareBazaar first saw it and its
file type, and the Records Feeds filter lists each family (`malware.<family>`). Nothing acts on an answer.

What is sent: the SHA-256 of the upload, taken from the quarantine's own metadata file,
never a hash named in attacker text, in `POST https://mb-api.abuse.ch/api/v1/` with
`query=get_info`, and the key in the `Auth-Key` header. Nothing else about the sensor or
the source. Uploads from a `[respond] never_act_on` network or the sensor's own address
(`[listeners] ftp_pasv_address`) are not looked up. The host is fixed in code; the
connection goes to a checked public address of it, follows no redirect and has one
deadline and a 64 KB answer cap.

How it runs: in the exchange stage of `ship` and `run-all` (or `python -m agents bazaar
lookup`), newest uploads first, at most `max_per_run` lookups a run and `max_per_day` a UTC
day. Answers, found or not found, go to `<state-dir>/bazaar.json` and are asked again after
`recheck_days`. An answer of an unexpected shape is not kept; that hash is tried again after
an hour, then two, and so on up to `recheck_days`. A failed request (an HTTP error, a
redirect, a timeout) stops the run and waits 15 minutes, doubling up to a day. Triage reads
the answer file when it writes a record, so a record written before the answer arrived
shows none. The process that runs the lookup needs tcp 443 to `mb-api.abuse.ch`, the
quarantine directory and the agents' state directory.

One lookup runs at a time per state directory. A `bazaar lookup` started while a scheduled
lookup is running reports `busy` and sends nothing.

```ini
[connector.malwarebazaar]
enabled = true
secret_env = WINNIE_MALWAREBAZAAR_KEY   ; or secret_file = /run/malwarebazaar-key (one line)
#max_per_run = 20
#max_per_day = 200
#recheck_days = 7
#lookup = true      ; false: this process only reads bazaar.json and needs no key
```

The key is read only when a lookup is about to be sent. It never reaches the answer file,
the logs, the events or an error message. `python -m agents bazaar status` shows how many
hashes are answered, how many lookups were made today and the families seen;
`python -m agents bazaar lookup <sha256>` asks about one hash, and `--force` asks again
about hashes whose answer is not yet due.

## Using the intelligence outside the sensor

The sensor produces addresses and indicators: `detections/pending/blocklist-candidates.csv`,
Sigma drafts, the approved blocklist file (`[respond] blocklist_file`), the tracked list
(`tracked.json`), the STIX bundle ([Portable formats](portable-formats.md)) and, with
export on, the raw events. Feeding any of them into a firewall,
a WAF, a session border controller, a SIEM or a paging system happens outside the sensor's fences, and a mistake there blocks or
wakes up the wrong people. The guidance below applies to all of them, including the
approved blocklist: a person approving an entry does not make the entry's source more
trustworthy.

- **Act only on proven sources.** Use candidate rows with `source_proven` set to `yes`, and
  events that pass the [source proof](architecture.md#source-proof) filter (`transport`
  is `tcp`, or `data.source_verified` or `data.nonce_verified` is `true`). A UDP source
  address is whatever the sender wrote, so an unproven address may belong to a bystander
  the attacker picked. Acting on it lets anyone choose whom you block.
- **Expire entries.** Honour `expires` in the candidate file, and give anything you derive
  from raw events an expiry of its own. Attack traffic comes mostly from rented servers,
  residential proxies and compromised devices whose addresses change hands. A permanent
  entry ends up blocking whoever holds the address next, and nobody remembers why it is
  there.
- **Keep an allow-list and check it before listing.** List your carriers and SIP trunks,
  offices and VPN egress, monitoring and uptime checks, the scanners you pay for, and your
  customers' known addresses. Check it before an address goes onto any list, not after a
  complaint. The sensor is on the internet and sees some of your own traffic, and an
  attacker can provoke it into listing an address you depend on. A block on a carrier or a
  monitor is an outage you caused.
- **Check whether the address was already a successful caller.** Before acting, look the
  address up in the logs of your real services: authenticated logins, completed calls,
  normal API use, from before it first appeared on the sensor. If it was, never page or
  block on it automatically; send it to a person. It may be a customer behind shared NAT,
  a customer's compromised device, or a forged source aimed at you. Each of those needs a
  different response, and none of them is an automatic block.
- **Cap list size.** Give every list a maximum number of entries, and when it is full,
  stop adding and alert instead of evicting older entries. An attacker with many proven
  addresses (a botnet is enough) can generate entries faster than you review them. If new
  entries push out old ones, a flood evicts the real entries you meant to keep; if nothing
  is capped, the list can exhaust a firewall's rule table or slow every lookup.
- **Start any block in count or review mode.** A new rule or list should first log or count
  what it would have dropped, for long enough to see real traffic against it, before it
  drops anything. A wrong entry in count mode costs a log line; in block mode it costs a
  customer, often silently.
- **Prefer detection to blocking for services you do not expose.** If the sensor emulates a
  service you do not run on the internet (Redis, S3, a database port), blocking listed
  addresses on that service protects nothing. Alert instead when a listed address appears
  in your real logs on any service. That match is rare and worth a look, and it costs
  nothing when the entry is wrong.
- **Treat the sensor as possibly compromised.** The sensor exchanges data with attackers
  all day, so plan for the day its output is wrong or written by someone else. A list
  derived from its events is evidence for a person or a correlating system to weigh, not
  an authority your enforcement trusts directly. In practice: have the receiving side pull
  from the sensor rather than letting the sensor push into enforcement; give the sensor no
  credentials for your firewalls, WAF or SIEM rules; validate every entry on the receiving
  side (address syntax, not on the allow-list, within the size cap, has an expiry); and
  keep a way to remove everything that came from the sensor in one step.

For the approved blocklist and the tracked list, [blocking.md](blocking.md#how-a-consumer-should-pull)
turns these rules into steps for a consumer.

## Running agent commands in Docker

The agents CLI defaults to paths inside the repository, which do not exist in the
container. Pass the same directories the scheduled loop uses:

```bash
lab() { docker compose -p winnie-lab -f docker-compose.yml -f docker-compose.lab.yml "$@"; }
args=(--config /config/config.ini --data-dir /data --reports-dir /agents/reports
      --state-dir /agents/state --detections-dir /agents/detections)

lab exec agents python -m agents queue "${args[@]}"
lab exec agents python -m agents approve a-0123456789ab --by alice "${args[@]}"
lab exec agents python -m agents tune --history "${args[@]}"
lab exec agents python -m agents tune --rollback 3 "${args[@]}"
lab exec agents python -m agents run-all --dry-run --log /data/ssh_log.log "${args[@]}"
lab exec agents python -m agents ship --dry-run --log /data/ssh_log.log "${args[@]}"
```

`lab` is the function from [Lab deployment](#lab-deployment) and `args` is an array, so the
snippets run unchanged in bash and zsh.

### Deciding several queue items

`approve` and `reject` take several approval ids, or `--all` to pick every pending item
that matches the filters `--playbook NAME`, `--action NAME` and `--source ADDRESS` (an
address, or an IPv6 /64). `reject --all` may stand alone; `approve --all` needs at least
one filter. `--dry-run` lists what would be decided and changes nothing.

```bash
lab exec agents python -m agents reject a-0123456789ab a-00000000002a --by alice "${args[@]}"
lab exec agents python -m agents approve --all --action export_blocklist --dry-run "${args[@]}"
lab exec agents python -m agents reject --all --source 203.0.113.7 --by alice "${args[@]}"
```

Each item is decided by the same single-item approve or reject, one after another, so
expiry, the already-decided check, `never_act_on` and the audit record apply to each. One
item that fails never stops the rest. The output has one line per item (id, action, target,
and the result or why it was not decided) and a total; the exit code is 2 when any item was
not decided or its action failed. At most 200 items are decided in one command: more is
refused with the number that matched, and nothing is decided. Each audit record in
`reports/response/` carries `batch` (`id`, `size`, `via: cli`), shared by the decisions of
one command.

### Behaviour report

To see what the behaviour rules and indicators match over a log, run `behaviours`:

```bash
lab exec agents python -m agents behaviours --log /data/ssh_log.log --sample 10 "${args[@]}"
```

It prints JSON with:

- `rules`: per enabled behaviour rule, the matched records and sources and the record ids;
- `indicators`: per matched indicator id, its class and the matched records and sources;
- `identity`: the records, sources and events in all (`totals`), and per identity class
  the records, sources and events, each class's share of all three, and up to `--sample`
  record ids (default 5); `unidentified_share` repeats the unidentified class's shares;
- `regular_interval`: per `regular_interval` rule, the verified sources with any
  authentication attempt on a campaign (`sources_with_attempts`), the sources the rule
  matched (`sources_matched`) and their `share`, in all and per service;
- `rules_off_by_choice`: the rule ids turned off in `rule_choices.toml`
  ([Rule choices](#rule-choices)), as `behaviour <id>` or `indicator <id>`, and
  `rule_choices_error` when that file is refused;
- `inactive_rules`: the behaviour rules waiting for their data file, each with the reason
  and the file's own `enabled`.

`--rules <folder or file>` reads the behaviour rules from there instead of `[behaviours]
path`, with the data folder from `[behaviours] data_path`. To see how a rule does at other
thresholds, copy its file into a few folders, change the thresholds in each copy, and run
the report once per folder over the same log:

```bash
for gap in 1 2 4; do
  mkdir -p "/tmp/interval-$gap"
  sed "s/^max_median_gap_seconds = .*/max_median_gap_seconds = $gap.0/" \
    detections/behaviours/interval.toml > "/tmp/interval-$gap/interval.toml"
  python -m agents behaviours --log /data/ssh_log.log --rules "/tmp/interval-$gap"
done
```

It reads the rules from `[behaviours]` and the indicators from `[indicators]`, makes no
model call, writes no records, and keeps its cursor and evidence in a temporary directory
it removes, so the state directory is left as it was. Reverse DNS stays off whatever
`[rdns]` says; `--rdns` turns it on for this run, with its cache in memory. Sessions still open and campaigns whose hour has not
yet ended are not evaluated. On another stack, replace `lab` with your own
`docker compose` command line.

### Rule choices

`<state-dir>/rule_choices.toml` turns single shipped indicator and behaviour rules on or
off. The rule files stay as shipped. The console's Rules screen writes it
([Rules](#rules)), and it can be edited by hand:

```toml
[indicators]
"example-indicator" = false

[behaviours]
"example-behaviour" = true
```

- A choice wins over the shipped default in both directions: over a behaviour rule's own
  `enabled`, and over an indicator, which is on unless chosen off. A choice for an id that
  is not shipped is kept and does nothing.
- Triage reads it at each run, and `python -m agents behaviours` applies it too. Rules read
  with `behaviours --rules` are taken as written; indicators still follow the choices.
- The file holds only `[indicators]` and `[behaviours]`, each a table of `"<id>" = true` or
  `false`, with ids of lower-case letters, digits, `.`, `_` and `-` (2 to 64 characters). It
  is read with a limit of 64 KiB and 2,000 choices, never through a link, and written owner
  only (0600), atomically, and read back before the swap.
- A file that is refused (too large, not TOML, the wrong shape, a link or not a regular
  file) is logged and the shipped defaults apply. The Rules screen shows the reason and
  keeps its switches read-only until the file is fixed or removed.
- The choices apply to operator indicators and operator behaviour rules as to shipped ones.

### Adding an indicator from the console

With actions on (`[ui] actions = true` or `--actions`), the Settings screen's Indicators
part adds the operator's own indicators, kept in `indicators.toml` in the state folder:

1. Open Settings. The Indicators part shows the file's text, or nothing when there is no
   file; the example below the text area is a starting point.
2. Add an `[[indicators]]` entry in the format of `detections/indicators/*.toml`
   (`detections/README.md`), with an id no shipped indicator uses, and choose Save.
3. A refused text lists each problem by entry and field; fix them and save again.
4. Read the confirmation (the ids added, changed and removed, and what a match can do)
   and choose Save. An audit record is written to `reports/response/` first. When the file
   changed after the confirmation was shown (another console, or an edit by hand), a new
   confirmation lists the changes as they now are.
5. Check it on the Rules screen, where the entry is listed marked "operator", or with
   `python -m agents behaviours --log <file>`, which reads the file too.

The next pipeline run labels the records it writes; existing records keep their matches.
An empty text removes the file. A file edited by hand is read the same way, and the
console follows it at once (see [configuration.md](configuration.md#operator-indicators)).

### Adding a behaviour rule from the console

The Settings screen's Behaviour rules part adds the operator's own behaviour rules, kept in
`behaviours.toml` in the state folder, in the same steps:

1. Open Settings. The Behaviour rules part shows the file's text, or nothing when there is
   no file; the example below the text area is a starting point.
2. Add a `[[rules]]` entry of one of the kinds in `detections/README.md`, with an id no
   shipped rule uses and its paths listed in `paths`, and choose Save.
3. A refused text lists each problem by rule and field; fix them and save again.
4. Read the confirmation (the ids added, changed and removed, and what a match can do)
   and choose Save. An audit record is written to `reports/response/` first.
5. Check it on the Rules screen, where the rule is listed marked "operator", or with
   `python -m agents behaviours --log <file>`, which reads the file too.

The next pipeline run matches the records it writes; existing records keep their matches.
An empty text removes the file (see
[configuration.md](configuration.md#operator-behaviour-rules)).

### Turning a feature on or off from the console

The Settings screen's Feature switches part sets a short list of features on or off,
kept in `settings.toml` in the state folder and applied on top of `config.ini` (the list is
in [configuration.md](configuration.md#feature-switches)):

1. Open Settings. Each switch shows its `config.ini` value as the file is now, the override
   and the effective value with where it comes from. A switch `config.ini` keeps from
   applying (its section missing while `[DEFAULT]` has keys) shows why and has no choice:
   add the section to `config.ini` to use it.
2. Choose On, Off or As config.ini for the switches to change, and choose Save switches.
3. Read the confirmation: each key's old and new value, what turning it on or off makes
   possible (a playbook that can notify, what the actor stage sends the analyst model,
   where Suricata rule titles go), and which processes pick it up. For the actor assessment
   it also says whether `[actor] model` is on in `config.ini` now. Choose Save. An audit record is written to
   `reports/response/` first. If `config.ini` or `settings.toml` changed in between, the
   confirmation is shown again with the values as they are now.

Each pipeline run (`run-all`, `triage`, `respond`, `digest`, `actors`, `rules match`) reads
the file at its start, so the next scheduled run uses the change. A running match loop
(`match --follow`) and the console keep the values they started with; restart them to pick
a change up. The SSH server and the listeners never read the file.

When the file cannot be read, or its content is refused, every run uses `config.ini` alone
and says so once on stderr and in its summary (`settings_override`); the Settings screen
names which case it is. Fix the file by hand or, for a refused file, save from the console
to replace it. Setting every switch back to "As config.ini" removes the file.

## Operator console

`python -m agents ui` is a local web console over the same files the CLI reads. It shows:

- an overview and pipeline health;
- the response approval queue;
- triage records, with SSH transcript replay and the decoy's reply under each command; a
  record's narrative is laid out in parts (headline, who, volume, target, what they did,
  what it means, not seen) on the record page, the overview and the queue, and the records
  table shows the headline; records written before the parts existed show their paragraph;
- raw activity: every event in the log, any service, with filters and search;
- a live map of where attacks come from and which service each one reached;
- daily digests;
- how the decoy is being adjusted (Decoy);
- playbooks and detections;
- the threat feeds and their state (Feeds, see [The Feeds screen](#the-feeds-screen));
- the shipped indicator and behaviour rules, with their switches (Rules, see
  [Rules](#rules)).

It is read-only by default. It never calls a model and never shows configuration or
secrets. The CLI commands keep working alongside it: the console only reads the files the
pipeline writes, and its decisions (with actions on) go through the same functions as the
CLI's, so you can use either at any time.

The console shows what the agents have produced; it does not triage anything itself. On a
fresh host, or after the agent volumes are lost, Overview, Queue, Records and Digests stay
empty until the first `run-all` pass finishes. The `agents` service runs one when it
starts and then every `RUN_ALL_INTERVAL_SECONDS` (an hour by default). To run one now, use
`run-all` without `--dry-run` as in [Running agent commands in
Docker](#running-agent-commands-in-docker):

```bash
lab exec agents python -m agents run-all --log /data/ssh_log.log "${args[@]}"
```

### Starting it

Without Docker, from the repository root (same default paths as the other commands; pass
`--config`, `--log`, `--data-dir`, `--reports-dir`, `--state-dir` and `--detections-dir` to
point it elsewhere):

```bash
python -m agents ui
```

With Docker, from the same directory as the rest of the stack:

```bash
docker compose --profile ui up -d ui
```

In the local lab, use the `lab` function from [Lab deployment](#lab-deployment) instead
(`lab --profile ui up -d ui`), so the console joins the same project and volumes as the
lab's front-ends. A console started in a different project would see empty volumes. Every
`docker compose` command in this section works the same way through `lab`.

The `ui` service is off unless the profile is named. It uses the agents' image and
directories, mounts every volume read-only, gets no model key, AWS setting or connector
secret, and is on a network of its own, so the honeypot containers cannot reach it.

Options: `--bind` (default 127.0.0.1), `--port` (default 8480), `--actions`, `--by NAME`,
`--external-host NAME` (see [below](#reaching-it-over-a-private-network)). The same settings
can go in `config.ini`:

```ini
[ui]
port = 8480
bind = 127.0.0.1
actions = false
operator = alice
# Where the Map draws this sensor (latitude,longitude in degrees) and its label.
map_home = 40.7,-74.0
map_label = edge-1
```

A `map_home` that is not two numbers in range stops the console at start with an error.
Without a configured position the sensor is shown at the lower right. The investigation
view uses `map_label` or, by default, `[honeypot] sensor_name`.

The console refuses to bind anything but a loopback address unless given
`--allow-non-loopback`. The Docker service uses it because the container binds 0.0.0.0
while the host publishes the port on 127.0.0.1 only.

### Signing in

At start the console logs a sign-in link with a random token, new on every start:

```bash
docker compose logs ui          # in the lab: lab logs ui; or the terminal that runs python -m agents ui
```

The link is a secret: keep it, and the token in it, out of screenshots, tickets and chat.

Open that link; it sets a session cookie. The session ends after 12 hours and whenever
the console restarts; the page then shows "not signed in". The link itself stays valid
for as long as that console process runs, so open it again to get a new session. To keep
the same token (and link) across restarts, set `WINNIE_UI_TOKEN` (24 characters or more)
in the shell that starts it; sessions still end at each restart. Anyone with the link and
access to the port can use the console, so treat the log and the token like a password.

Wrong tokens are slowed down (429 after ten a minute) but never block the right one.

### Reaching it

The console listens on loopback only. There is no public URL and no inbound port to open.
To reach it from another machine without a tunnel, see the next section.

- **On the same machine:** `http://127.0.0.1:8480`.
- **On a remote host:** forward the port over SSH, then open `http://127.0.0.1:8480` on
  your workstation:

  ```bash
  ssh -L 8480:127.0.0.1:8480 <host>
  ```

- **On the AWS sensor:** SSM port forwarding, see
  [deploy/aws/README.md](../deploy/aws/README.md#operator-console-optional).

Use `127.0.0.1` or `localhost` in the address bar: the console rejects requests that name
any other host. Actions must come from the page under the same name and port they are
sent to, so stay on one address (do not sign in on `localhost` and act from a tab opened
on `127.0.0.1`).

### Reaching it over a private network

To open the console from another machine without logging in to the host, put an HTTPS
reverse proxy on the same host, in front of the loopback port, and reach it over a private
mesh VPN. The console keeps listening on 127.0.0.1; it only accepts one more name. On AWS,
the example template sets all of this up with `TailscaleEnabled=true`, following the rules
in [Joining the sensor to the VPN](#joining-the-sensor-to-the-vpn); see
[Console over a tailnet](../deploy/aws/README.md#console-over-a-tailnet-optional). By
hand, with Tailscale for example:

```bash
tailscale serve --bg --https=443 http://127.0.0.1:8480
```

That serves the node's own HTTPS name, for example `sensor.example-tailnet.ts.net`, to
devices on the tailnet only. Then tell the console that name:

```ini
[ui]
external_host = sensor.example-tailnet.ts.net
```

or start it with `--external-host sensor.example-tailnet.ts.net` (the flag wins; with
Docker, use `config.ini`, and set `WINNIE_UI_TOKEN` in the shell that runs compose). Use the
exact name the browser will show, with `:port` only if the proxy is not on 443. It must be
a plain DNS name: no `https://`, no path, no IP address. The console refuses to start on
anything else.

Under that name the console is HTTPS only: the session cookie is `Secure`, responses
carry `Strict-Transport-Security`, and actions must come from an `https://` page on that
name. A session started on `127.0.0.1` does not work under the external name, and the
reverse; sign in on the one you use. The console ignores `X-Forwarded-*` and identity
headers the proxy adds; it trusts only the token.

- Set a fixed `WINNIE_UI_TOKEN` (24 characters or more, kept in your password manager), so
  signing in does not need the container log. At start the console logs both links and a
  warning that it is reachable through a proxy. Those links carry the token, so keep the
  console's log on the host (a `local` or `json-file` log driver; the AWS template sets
  `driver: local`), never a driver that ships it elsewhere, and treat the log as a secret.
- Start read-only. Add the actions override only when you mean to act from the console,
  and take it off again after.
- Limit the VPN's access rules to your own devices and this one port. See
  [security-model.md](security-model.md#operator-console).

#### Joining the sensor to the VPN

The sensor is a host attackers are invited to probe. Join it so that, if it is ever taken
over, it reaches nothing on the private network. With Tailscale (the AWS template's
`TailscaleEnabled` option does each of these for you, except the tag check and the access
rules, which live in the tailnet's admin console):

- **Join with a tagged auth key, and check the tag after joining.** An auth key without a
  tag joins the host as the person who made the key, with that person's access to
  everything else on the tailnet. This is the line that matters most: confirm in the admin
  console that the node shows the tag and no user before going further.
- **Access rules: people in, nothing out.** Allow named people or a group to the tag on
  tcp 443 only, and write no rule with the tag as a source. Check from the host:
  `tailscale status` should list no peers beyond the devices you let in, and a connection
  from the host to any of them should fail.
- **Turn off Tailscale's firewall management on a Docker host:**
  `tailscale up --netfilter-mode=off`. In the default mode it inserts its own chain at the
  top of `FORWARD`, ahead of Docker's `DOCKER-USER` jump, and that chain accepts forwarded
  traffic into and out of `tailscale0`. A bridged container could then reach the tailnet,
  and the tailnet the containers, past the [egress rules](#egress-control-in-production)
  this project relies on. With `off` it writes no rules; the next line is the only one
  you need.
- **Drop forwarded traffic from the tunnel:**
  `iptables -I DOCKER-USER -i tailscale0 -j DROP` (and persist it with the other
  `DOCKER-USER` rules). Without it, a device on the tailnet can reach the honeypot's
  published ports and show up as an attacker in the event log. The proxy on 443 is a host
  process, so this does not affect the console.
- **Nothing else on the sensor:** no Tailscale SSH, no accepted routes, no Tailscale-managed
  DNS, no exit node (`--ssh=false --accept-routes=false --accept-dns=false`, and no
  `--exit-node`).
- **Kernel (TUN) mode, not userspace networking.** In userspace mode tailscaled terminates
  connections itself and there is no `tailscale0` interface, so the rule above has nothing
  to match.
- **Outbound tcp 443, for tailscaled only.** The node needs it to reach the coordination
  server and relays. A cloud firewall rule for tcp 443 to anywhere opens it to every
  process on the host network, not only tailscaled: on the AWS template that includes the
  exporter, which holds the instance role and parses data attackers wrote, and could then
  send the role's credentials anywhere. So limit the unprivileged host-network processes on
  the host itself, by owner: the AWS template sends every packet of the exporter's user
  (uid 10001) through an `OUTPUT` chain that accepts only what it needed before (its
  endpoints, the S3 prefix list's CIDRs, the metadata service, DNS) and nothing out
  `tailscale0`, and rejects the rest, and applies those rules before Docker starts at every
  boot, since host firewall rules do not survive a reboot and Docker restarts the
  containers on its own; see
  [Console over a tailnet](../deploy/aws/README.md#console-over-a-tailnet-optional).
  Bridged containers are not affected by the 443 rule: the `DOCKER-USER` rules stop every
  new connection from them. No inbound rule is needed: the node reaches out, and relays
  carry the traffic back.
- **Delete the join key once the node has joined.** Wherever the key is kept for the
  host to read, anything that takes over the host can read it too, and a valid tagged
  key joins a new machine as the sensor. Revoke it in the admin console as well.
- **A rebuilt host is a new node, unless its state is kept elsewhere.** The node's identity
  lives in tailscaled's state. Kept on the instance, a replaced instance needs a new tagged
  key (and the old node removed). The AWS template keeps it in one Parameter Store
  SecureString instead (tailscaled's `--state=arn:...` store), so a rebuilt host comes back
  as the same node. That parameter is then a credential: whoever can read it can run a
  copy of the node. Its TLS certificate is not in the state and is issued again after
  each rebuild, within Let's Encrypt's limit of five for the same name a week.
- **A sign-in page makes the access rules the only gate.** The AWS template's optional
  `/go` page (`UiTailnetSignIn`) signs in whoever the tailnet lets reach the node, so the
  token stops being a second check. Use it only when the access rules name exactly the
  people who should sign in.

### Overview

Overview shows the approval queue, recent triage records and pipeline health. While the
tab is visible, the console checks for updates about every five seconds. The update
indicator shows when the last request succeeded. A quiet sensor can still be up to date.

The 24-hour and 7-day controls apply to triage records. The small map beside them shows
the last 15 minutes of raw events, including traffic that has yet to be triaged. Open it
to investigate a source or put the map on a shared screen. The navigation button in the
header expands the section names or collapses the sidebar to icons.

### Records

The Records screen lists triage records, newest first or by rank, with filters for kind,
protocol, judgement, honeytoken use, source, country and text.

- A filter bar under the search form holds one button per group, each showing how many of
  its filters are on. A button opens a panel of that group's options with the number of
  records each selects, most records first. A group is shown once some record has one of
  its options, or while its filter is on:
  - **Actor**: one option per actor assessment of the sources (for example
    `Automated scanning or botnet 30`, see [Actor assessment](actor-assessment.md)). Each
    row also shows its source's label beside the address, unless it is Unknown.
  - **What this is**: one option per identity class (for example `Tool 12`, see
    [What this is](#what-this-is)).
  - **Network**: one option per network class of the sources, with its glyph (see
    [What kind of network](#what-kind-of-network)).
  - **Frameworks**: the frameworks indicators name (for example `ARTEX 4`).
  - **Techniques**: the most common ATT&CK techniques of the records.
  - **Behaviours**: behaviour rule matches, and the model server and MCP trap signals.
  - **Indicators**: indicator matches.
  - **Feeds**: one option per threat feed whose entries held a record's source or the
    SHA-256 of a file it uploaded (`[feeds]`), and the malware families MalwareBazaar
    named for uploads. A record's page lists its address feed matches with the feed's
    name, the matched network and the feed's date, and its Files table names the hash
    feeds beside each matched upload's hash.
  - **Rules**: rule matches from the rule sources, and the ATT&CK techniques those rules
    name.
- A group that holds both of its kinds lists each under a heading: Behaviour matches and
  Trap signals, Feed matches and Malware families, Rule matches and ATT&CK techniques.
- The Behaviours, Indicators, Feeds and Rules groups list up to 30 options each, so many
  rule matches leave the behaviours and indicators in view.
- A panel with more than ten options starts with a box that narrows the list as you type,
  and scrolls within a fixed height, so the screen keeps its size however many labels the
  records carry. New behaviour and indicator labels appear in the panel as records match
  them.
- An option filters the list and is kept in the address, so a filtered view can be
  bookmarked or shared. One option of each group can be on at a time, together with the
  other filters: a behaviour and an indicator together list the records with both. The
  panel stays open on the option, so several groups can be set in turn.
- Each group has its own address value: `framework`, `technique`, `behaviour`,
  `indicator`, `feed`, `rule`, `identity`, `net` and `actor`. `signal=<id>` matches an id of any
  behaviour, indicator, feed or rule, so links written with it keep working and show a
  chip that removes it.
- The filters that are on show as chips on the same line; a chip's **×** removes that
  filter and **Clear all** removes them all. With none on, the bar is one line.
- The bar works from the keyboard: Tab reaches the buttons and options, Space or Enter
  toggles one, and Esc closes a panel and returns to its button. A click outside closes
  it too. On a narrow screen a panel spans the width of the bar.
- A technique option also selects its sub-techniques: `T1110` includes `T1110.001`.
- A record that matched an indicator naming a framework shows a framework badge (a dashed
  ring and the name) beside its judgement; its tooltip gives the confidence. The badge
  means the record matched that framework's indicator, as on the record page. It is
  shown for context and never changes the judgement or the blocklist.
- Each row shows its record's identity label beside the judgement, once.
- The record page's **Source history** line gives the date the source was first seen in
  the records kept (`[agents] record_retention_days`) and links its earlier records: the
  Records list filtered to that source, an IPv6 source as its /64 (`src=2001:db8:1:2::/64`).
- The same filters are on `/api/records`: `identity` (a class), `net` (a network class),
  `framework` (a name, any case), `technique` (an ATT&CK id), `behaviour` (a behaviour or
  trap signal id), `indicator` (an indicator id), `feed` (`feed.<id>` or
  `malware.<family>`), `rule` (`rule.<source id>.<rule id>`, `rule.incomplete` or
  `attack.<id>`) and `signal` (an id of any of those four kinds). Each answer carries
  `facets`: the identity classes, network classes (`networks`), frameworks, techniques and
  signals of the matching records with their counts (each signal with its `type`:
  `behaviour`, `trap`, `indicator`, `feed` or `rule`), and each item's `signals.identity`
  and `geo.netclass`.

### What this is

Every record has one short identity, worked out when it is shown from its behaviour and
indicator matches. The first class that applies wins:

| Class | When | Label |
|---|---|---|
| `chain` | a cross-service chain behaviour matched | `Multi-stage chain`, with the framework when an indicator naming one also matched (`Multi-stage chain, ARTEX-like`) |
| `probe` | the single-GET probe behaviour matched | `Single-GET prober` |
| `behaviour` | another behaviour rule matched; the client mix rule counts only when no framework or tool indicator matched the record | the rule's label up to its first colon (`Agentic reconnaissance`) |
| `framework` | an indicator naming a framework matched | `ARTEX-like` |
| `tool` | an indicator of a scanner tool or client library matched | the tool (`sqlmap`, `SIPVicious`, `Go SSH library`) |
| `research` | an indicator of an internet-measurement scanner matched, or else the source is in a research scanner's published network ([network class](#what-kind-of-network) `scanner`) | `Censys research scanner` |
| `unidentified` | none of these | `Unidentified` |

Within a class the strongest match decides (confidence, then count). The shipped behaviour
rules and the indicators decide first, exactly as with no operator file; the operator's own
behaviour rules ([configuration.md](configuration.md#operator-behaviour-rules)) give the
identity, in the same order, only when the record would otherwise be `unidentified`. The record page puts
a **What this is** line at the top of its behaviours and indicators, the Records list shows
the label in each row, and the digest adds the same line under a record with findings.
Like the matches it comes from, the identity is shown for context and never changes the
judgement or the blocklist.

### Activity

The Activity screen (key `7`) lists every line of the event log, newest first: time,
source, service, event, username, outcome and a one-line summary. Open a row to see what
was sent and what the honeypot answered, in plain monospace text, with long values
collapsed behind "Show more". Click a source to filter to it; click a session to see all
of its events in order, for any service, with a link to its triage record when there is
one. A record's page links back to its raw activity: a session to its own events, a
campaign to its source and service over its time span. A source whose latest triage
record matched a framework indicator carries the framework badge.

Filters live in the address, so a view can be bookmarked and the back button works:

| Filter | Matches |
|---|---|
| Time | the last hour, 24 hours (default) or 7 days, everything indexed, or a custom range in UTC |
| Service | the protocol (`ssh`, `telnet`, `http`, `s3`, `ftp`, `smtp`, `sip`, `redis`, `postgres`, `mysql`, `mssql`, `mllp`, `llm`, `mcp`); the list shows the 50 busiest services in the window with counts |
| Event | connection, login attempt, input, reply, request, transfer, register, call attempt, error, close, other |
| Outcome | success or failure (login attempts and SIP registrations carry one) |
| Source | one exact address, or a network such as `198.51.100.0/24` |
| User | one exact username |
| Search | text in what was sent or answered, the log message, username, password, source or session (case-insensitive) |

What "answered" means depends on what each service logs:

| Service | Sent | Answered or result |
|---|---|---|
| SSH | the typed input (decoded from the log's base64) | the decoy's reply, a separate "reply" event |
| Telnet | the input line | the reply text |
| HTTP | method, path, query and body | the status code only |
| S3 | method, path and query | the operation and status code |
| PostgreSQL, MySQL, SQL Server | the statement | the result the log records (rows returned, rows affected or an error code) |
| FTP, SMTP, Redis, MLLP | the command or message | none for commands (the log does not record the reply); a transfer's file and size, an accepted message's size and recipients |
| SIP | the request and dialed number | the stage (challenge, rejected, registered) |

Where the log has only a status or result, that is shown and nothing more; an input with
no recorded reply says so.

**The indexed window.** The console keeps one small entry per log line in memory (offset,
time, source, service, event, session, username, outcome); nothing is written to disk. It
starts at the last 64 MiB of the log and grows from there, up to `[ui] activity_entries`
lines (default 200,000, at most 500,000), dropping the oldest. The strings in an entry are
cut (source at 46 characters, session id and username at 64) and shared between entries.
Measured worst case, with every line carrying its own source, session id and username at
those lengths: about 0.55 KiB an entry, so about 115 MiB of console memory at the default
and 275 MiB at the maximum. Real logs repeat sources and sessions and use much less. When
older lines exist outside the window, the screen says so and how far back it reaches; read
those on the host. Each refresh reads at most 64 MiB of new log, and log rotation or
truncation starts the index again.

**Reads per request.** Every request reads lines back from disk under one budget of
16 MiB: a page of events, a search, a session view and a record's replies. A page or a
search that runs out returns what it read and says so, and "Load older" (or "Search
further back") continues from there; a session view or replies list says it stopped at
the read limit. Only lines with very long content (large HTTP bodies, long pasted
scripts) get near it.

**When the log changes underneath the page.** "Load older" and the new-events check carry
the identity of the log they were loaded from. After the log is rotated or truncated, or
the console restarts, the server refuses the old position, and the screen reloads the list
from the newest events with a notice, instead of mixing rows from two files.

The screen checks for new events every 30 seconds and offers them ("3 new events, Show")
instead of inserting rows under what you are reading. Honeytoken values the sensor planted
are masked everywhere in the console (event text, usernames, passwords, sources, session
ids, the transcript and replies) as on the honeytokens screen, whose "reveal" is the only
place a value is shown. Text is masked whole before it is cut, so a value across a cut is
not shown in part. Other passwords attackers typed are shown. A search still finds lines
by a planted value; it is masked in what is shown.

A session view lists every event of one session in order. For SSH, the logins and
commands are replayed from the transcript (as on the record page) and the connection,
close and error lines come from the indexed window, merged by time; a line without a
usable time keeps its place in the file. When the window no longer holds those lines, the
heading says "Logins and commands" instead of "Everything".

On a record's page, an SSH session's commands are listed with the decoy's reply under
each, collapsed to its first lines. Replies are paired with commands by their place in the
session (the third command gets the reply that followed the third input), never by text,
so repeated identical commands keep their own replies. As a check, the paired input must
start with the record's command; when it does not, the command says "reply could not be
matched" rather than showing a reply that may belong to another command. A command with
no reply logged says "no reply recorded". Campaign records keep their command sample as
before: it gathers commands from many connections and has no single sequence to pair
(Telnet sessions are campaigns, so their replies are read on the session view instead).

### Map

The Map screen (key `8`) shows the last 5 minutes, 15 minutes, hour, day, week or month
of the event log. The shorter windows come from the console's event index
(`[ui] activity_entries`). Day, Week and Month count sources and events from hourly
counts the console keeps for the last 30 days of the current log file: whole hours, plus
the window's first partial hour when the event index reaches back that far. After a
console restart these counts rebuild in the background, reading up to 8 MiB of older log
each time the event index refreshes (every few seconds while Overview, Activity or Map is
open); until they reach the window's start, the screen says history is loading and from
when its counts are complete. When the log itself starts inside the window, the
screen gives that start time. The rate tile reads per minute up to an hour, per hour for
a day, and per day for a week or a month, over the time the counts cover. The hourly
counts hold at most 800 sources and 1,600 source and service pairs an hour (events past
that still count in the totals) and take up to about 115 MiB of console memory (the sums an answer uses keep the 5,000
busiest sources of each day and of the window; the rest count in the totals); a busy
sensor with a few hundred sources an hour uses under 20 MiB.
A source marker shows its latest triage judgement. Coral triangles are malicious, amber
diamonds suspicious, and mint circles benign. A neutral square means the source is
untriaged. Markers are all one size. The line from a source to the sensor and the dots on
it take the marker's color. Brightness shows how recently the sensor heard from that
source. Older markers and lines fade within the selected window. The feed gives event
times and service names in text.

- Every event in the window moves from its source to the sensor, again and again, until
  it leaves the window. A new event first makes one larger, brighter trip. Newer events
  move faster and brighter with longer trails, and older ones slow down and dim, following
  the same age bands as the markers.
- Volume is the number of dots on a path. Each source and service sends one dot for up
  to 3 events in the window, 2 from 4 events, 3 from 8, 4 from 16 and 5 from 32, evenly
  spaced along the path. The map moves up to 60 dots at a time (16 on Overview): every
  path gets its first dot, newest first, before any path gets more. The In flight count
  shows how many dots are moving.
- A dashed ring around a marker means the source's latest triage record matched an
  indicator naming a framework, such as ARTEX. The reading key explains the ring while
  such a source is on the map, and its feed rows carry the framework badge. **ARTEX only**
  (**Frameworks only** when there are several) shows just those sources, their feed rows
  and their dots. The source panel names the framework and links to the matching records.
- **What this is** narrows the feed and the sources to those whose latest triage record
  has one identity class; each option shows how many sources in the window have it. The
  counters still count every event. The source panel shows the latest record's label.
  `/api/map` takes the same `identity` parameter and answers each source's `identity` and
  the `identities` counts.
- **Network** narrows the feed and the sources the same way by the sources' network
  class, and each option shows how many sources in the window have it. Feed rows and the
  source panel show the class. `/api/map` takes `net` and answers each item's and source's
  `net` and the `networks` counts; a source past the console's per-answer lookup limit has
  no class and is left out while the filter is on.
- Select a source to inspect it, then open its Activity history. You can also open a feed
  row with the keyboard. Service filters apply to the event feed and moving dots. Source
  markers summarize every service seen in the selected window.
- **Pause motion** stops all movement while the feed continues receiving events. With the
  operating system's reduced-motion preference, the map shows markers and paths without
  moving dots.
- **Display mode** gives the map and recent activity the full browser window. Addresses
  are hidden when you enter. Use **Exit display** to return to the investigation view.
- The map checks for events about every five seconds. If more than 300 arrive between
  requests, the map draws the newest 300 and the counts include the rest. When the event
  log rotates, the map reloads from the current log.
- Geographic positions require a City database ([Where addresses are](#where-addresses-are)).
  Locations are approximate and may identify the exit of a VPN or proxy. Events without
  a usable location still appear in the feed.

The land outline is from Natural Earth (public domain).

### Digests

The Digests screen (key `4`) lists the days with a digest, newest first, and shows the
chosen day's digest as formatted text: headings, lists, tables, bold, italic and code.

- Attacker and model text sits in code spans and always shows as text. Raw HTML and
  image syntax in a digest also show as text.
- A link opens only when it points to a console screen, such as a record or another
  day's digest. Any other web address shows as text.
- **Raw Markdown** shows the file's Markdown. **Download Markdown** saves the file as
  `digest-YYYY-MM-DD.md`.
- A digest larger than 200,000 characters is shown cut, without the download; read
  the full file in the reports directory's `daily/` folder (`/agents/reports/daily/` in
  the `agentdata` volume). A digest too large or too deeply nested to format quickly is
  shown as plain text.

### Decoy

The Decoy screen shows how the fake system is being adjusted to stay convincing. Nothing on
it needs a decision. It has three parts:

- **Current adjustments to the fake system**: what the tuner has layered over the
  configured scenario (`decoy/overlay.json`), in words: fake logins per service, bait
  files, the host name, SIP extensions and how many tries a login takes. The raw file is
  behind "Show the raw adjustments file". Empty means the fake system is the scenario as
  configured.
- **What the tuner changed and when**: one row per tuner run with its time, how many
  changes it made and how many its fence refused. Open a row for each change in words
  with its reason, each refusal with its reason, and the raw run record. "Undo points"
  lists the snapshots `python -m agents tune --rollback N` restores. Empty means the tuner
  has found no reason to change anything yet; it runs with every `run-all` pass and works
  without a model (a model only reorders its suggestions).
- **What returning attackers are shown**: each source a playbook's local step singled
  out, when a stored record last saw it, and what is kept for it on every visit (its own
  planted secret, slowed replies, longer or canned replies, fuller logging, labels), with
  the playbooks that set it and when it expires.

Times are relative, with the exact UTC time on hover, as on the other screens.

### Rules

The Rules screen (key `0`) lists the shipped indicators and behaviour rules, one table
each, with these columns:

| Column | Shows |
|---|---|
| Rule | the label and id; a behaviour rule waiting for its data file says so and why |
| Kind | indicator or behaviour, with the indicator's type or the rule's kind |
| Class | an indicator's class |
| Techniques | the rule's ATT&CK technique ids ([`techniques`](../detections/README.md#indicator-lists)) |
| On | the switch, with the shipped default when a choice differs from it |
| Recent records | the records of the window the rule matched |
| Also covered by | the fetched rules (`rule.<source id>.<rule id>`, title and author) that matched the same records, with their counts, at most 10 and a "more" count; and the rule sources with matches of the same ATT&CK technique on any record of the window |

The window is the last 7 days (`days`, 1 to 30). Reading stops at 5,000 records, newest
first, or after 2 seconds, and the screen says when it was cut. Fetched rule titles follow
`show_titles`: a hidden source shows its rule ids and no author.

A switch writes the choice to [`rule_choices.toml`](#rule-choices); triage uses it from
its next run. A switch back to the shipped default removes the choice, so the rule follows
a later change of its default.

**Turning off what a source covers.** The bulk action takes a rule source that is on now
(a rule source in `feeds.toml`, or `suricata` with `[suricata]` on; none while `[rules]` is
off), a minimum number of records (default 5) and the number of days. A shipped rule is
covered when it is on and active, matched at least the minimum, and every record of the
window it matched also has a match of a rule from that source. **Preview** lists the
covered rules with their record counts; **Turn these off** asks for confirmation and turns
them all off as one audited change. Each comes back with its own switch. A rule that ships off
and was turned on by choice has its choice removed. The apply reads the records again and
is refused when the list differs from the preview, when the preview's window was cut (the
button stays disabled; preview with fewer days), or when the source covers nothing.

The screen is read-only without actions and while `rule_choices.toml` is refused. A
notice names an `[indicators]` or `[behaviours]` section that is off in config.ini, since
those rules do not run whatever their switch says.

Routes (the POSTs under the same session, CSRF, actions and body-size checks as every
console change):

| Route | Takes | Answers |
|---|---|---|
| `GET /api/rules` | `days` | the rules with `on`, `default_on`, `chosen`, `records`, `covered_by`, `technique_sources`; `writable`, `error`, `sources`, `records_read`, `records_cut` |
| `GET /api/rules/covered` | `source`, `min_records`, `days` | the preview: `rules`, `preview_hash`, `records_read`, `records_cut`; 400 for a source that is not a rule source that is on |
| `POST /api/rules/switch` | `{"kind": "indicator" \| "behaviour", "id", "on"}` | `changed` false when the rule already was so |
| `POST /api/rules/bulk_off` | `{"source", "min_records", "days", "preview_hash"}` | `batch` and `turned_off`; 409 when the list changed or the window was cut, 400 when nothing is covered |

Each change first writes an audit record, `reports/response/<time>-rule-<random hex>.json`,
under the key `rule`: the action, the kind and id, the shipped default, whether the choice
was stored or removed, and `ui:<operator>`; for the bulk action the batch id, the source,
the minimum, the days and each rule's kind, id and record count, without fetched titles.
If the audit record cannot be written nothing changes.

### Turning actions on

With actions on, the console can approve, reject and unblock, enforce a tracked entry,
change and test threat feeds ([The Feeds screen](#the-feeds-screen)), and turn shipped rules
on and off ([Rules](#rules)).
It calls the same functions as `python -m agents approve`, `reject`, `unblock` and
`enforce`, so every gate those commands have
still applies (source re-checks at approval time, the queue lock, expiry). Decisions are
recorded as `ui:<operator>`, from `--by` or `[ui] operator`.

```bash
# Without Docker
python -m agents ui --actions --by alice ...      # or [ui] actions = true

# With Docker: agent data read-write and --actions, nothing else changes
docker compose -f docker-compose.yml -f docker-compose.ui-actions.yml --profile ui up -d ui
```

Actions need write access to the agent data (the approval queue, the blocklist, the
`response/` audit records under `reports/`, and `feeds.toml` and `rule_choices.toml` in the state directory). The overlay and the event log stay
read-only. In Docker the console holds no connector secrets, so approve `open_ticket` and
`block_webhook` items with the CLI in the `agents` container, which has them. With track
before enforce on, approving `block_webhook` only tracks the source and calls nothing, so
the console can approve it. Likewise, with the block connector enabled, run `enforce` there
if the connector should be called.

On the Queue screen each pending item the console can decide has a checkbox. The bar above
the list has **Select all shown**, the number selected, and **Approve selected** and
**Reject selected**, which stay disabled until something is selected. Approve selected
takes only the selected items the console can approve here and says how many are left out
(items that need a connector). One confirmation gives the number of items per action, the
first targets, and the detection files that `publish_detection` items name. After the request the screen shows how many were decided, failed or
refused, with the reason for each one not decided, then reloads the list and clears the
selection. An item that changed after the page loaded is refused on its own and the rest
are decided.

The bar sends `POST /api/queue/bulk` with `{"verb": "approve" | "reject", "items": [{"id",
"view_hash"}, ...]}`, at most 200 items. Each item goes through the single-item decision,
with its own `view_hash` check, and the answer lists a result per item in request order and
the counts. A repeated id is decided once. Each audit record carries `batch` with
`via: console`.

The console's unblock takes one blocklist entry exactly as listed. To remove a range
(every entry inside a network), use `python -m agents unblock <network>`.

With actions on, the console can change what the sensor blocks. Anyone who can reach its
port and read its log can approve a block, so keep host access as tight as for the agents
container itself.

## Upgrading and rolling back

Code: pull, rebuild and restart. Volumes persist across rebuilds.

```bash
git pull
docker compose build
docker compose up -d
```

Configuration: `config.ini` is read at start; restart the services after changing it. SSH
accounts in `config.ini` and the overlay are picked up without a restart.

Overlay (tuner changes): every change is a numbered snapshot of the previous overlay.

```bash
python -m agents tune --history             # list snapshots
python -m agents tune --rollback N          # restore the overlay as it was before snapshot N
python -m agents tune --dry-run             # see what the next run would change
```

A rollback snapshots the current overlay first, so it can itself be undone. The SSH server
and listeners pick up the restored overlay without a restart (listeners within 30
seconds). To stop the tuner, run individual stages instead of `run-all`, or keep it at
`[agents] max_tuner_changes_per_run = 0`.

Per-source state: there is no rollback command. Each snapshot in
`source-state-snapshots/` stores the previous file content in its `previous` field;
restore it by writing that content back to the state file, or delete the state file to
clear every per-source effect at once.

### When the bait changes

The bait a sensor shows (organisation, hosts, people, account passwords, hashes, keys and
honeytokens) is derived from the sensor seed and the scenario. It stays the same across
restarts and rebuilds, and it changes when any of these change:

- the scenario file, including an upgrade that changes a bundled scenario or the way a
  template is expanded (the upgrade that introduced per-sensor bait replaced every fixed
  value in the bundled scenarios, and the upgrade that removed the fixed markers from
  honeytokens replaced every honeytoken value and per-source key id);
- the seed (`[scenario] seed`, or the seed file in the data directory);
- the active scenario.

After such a change, credentials attackers collected earlier stop working: a returning
attacker's old password for a trap account is refused (or accepted only by the `after_n`
policy like any guess), and the files they read now hold different values. Honeytokens are
the exception: the values earlier versions handed out are still recognised when they come
back (they are written to `reports/honeytokens.json` with `"legacy": true` and checked by
the listeners and triage), but they are never handed out again. Per-source pairs keep their
secret; only the key id changed, and the old key id is recognised too.

Pinning the identity (`[bait] org_name`, `domain`, `hosts`) keeps the organisation and
host names but not the credentials. To keep a password across an upgrade or a seed change,
pin it by label in the scenario:

```toml
[bait]
passwords = { root_admin = "the value attackers already have", voiceops = "..." }
```

`--describe` lists every template and its current value, so take that list before the
upgrade if you want to pin what attackers have seen. A pinned value is used for that
label whatever its style, and `{{sha1:LABEL}}` hashes the pinned value.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Every source in the log is a 172.x or similar gateway address; a "proxy may be hiding client addresses" warning | Docker userland proxy is on. See [Client addresses](#client-addresses). |
| SSH shell answers host facts (`uname`, `free`, `lspci`) but `command not found` to everything else | No persona model: the provider's API key is not set in the container's environment, or the model call failed (look for `Model error` events and the startup warning). |
| SSH sessions close with `fork: Resource temporarily unavailable` | A budget limit was reached; the `Budget exceeded` event names which one. |
| A long session starts answering `command not found` for things the model used to answer | It reached `[budget] max_model_commands_per_session`; look for its `Model cap reached` event. The session stays open on the deterministic shell. |
| `Prompt caching disabled` in the SSH log | The provider refused the first request that carried a cache point (the model does not take them). Requests are retried without one and caching stays off until restart. Remove `[llm] prompt_caching = true` for that model. |
| FTP `LIST` or `RETR` hangs or connects to a private address | `ftp_pasv_address` not set to the address clients reach, or the passive port range is not published. |
| A MySQL, PostgreSQL or MSSQL client fails right after connecting | The client requires TLS, which the traps do not offer (for `sqlcmd` with ODBC 18, encryption is required by default). The attempt is logged. |
| `sipsak` REGISTER gets no reply over UDP | Its request is smaller than the 401 challenge. Set `[listeners] sip_udp_slack_bytes` (for example 128) if you need to answer it. |
| Agents log "no sensor seed yet" | The front-ends have not started yet or the `frontend` volume is not mounted; the seed is created on first start. |
| Playbooks run but nothing is sent or queued | Notify steps need an enabled connector; enforce steps need `[respond] queue_enforce = true`. Run `python -m agents respond --dry-run` to see each step's status. |
| The blocklist screen marks sightings `refused` | The newest sightings file failed the checks; the console log names the first problem. Fix the producer. The last good copy stays on show. |
| Steps show `refused: non-global source` or `refused: never_act_on` | The source is private, loopback or similar (expected in a lab), or inside a `[respond] never_act_on` range. |
| `run-all` exits with status 2 | One stage failed; the JSON summary on stderr names it. The other stages still ran. A `run_lock` error means another `respond` or `run-all` run was still in progress, so nothing ran. |
