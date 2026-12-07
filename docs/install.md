# Install

Back to the [README](../README.md).

## Local lab

The lab is a demo on your own machine. Every port is bound to 127.0.0.1, it needs no
provider keys or cloud accounts, and the walkthrough below takes you from a clone to one
SSH session you can see in the operator console. It is not a deployment: for a sensor on the
internet, read the [isolated-host guidance](operations.md#before-you-deploy) and the
[AWS deployment guide](../deploy/aws/README.md).

Requirements: Docker with Compose 2.24.4 or newer (the lab override uses `!override`; check
with `docker compose version`), `ssh-keygen`, and about 1 GB of disk for the image (see
[Known issues](known-issues.md)).

```bash
git clone https://github.com/mgrofsky/winnie-the-agent.git
cd winnie-the-agent

# Configuration and SSH host key (both are gitignored)
cp SSH/config.ini.TEMPLATE SSH/config.ini
ssh-keygen -t rsa -b 4096 -N "" -f SSH/ssh_host_key
```

Edit `SSH/config.ini`:

- In `[listeners]`, set `ftp_pasv_address = 127.0.0.1` so FTP passive mode works in the lab.
- In `[scenario]`, pick `active` (default `sip_provider`; see [Scenarios](scenarios.md)).
- Optionally change the persona model in `[llm]` (the template selects OpenAI `gpt-4o`).
  Without that provider's API key in the environment, everything still runs: the SSH and
  Telnet shells answer the usual host-sizing commands (`uname`, `uptime`, `free`, `lspci`,
  `nvidia-smi`, `/proc/cpuinfo` and more) from the scenario's host profile, a known tool's
  own error (or nothing) when it is used in a way the shell does not reproduce, and
  `command not found` only for unknown commands, and triage writes deterministic records.

**Linux only, after you have finished editing.** The containers run as uid 10001 and read
`SSH/` through a read-only bind mount, so that user must own the files. Once you hand them
over you need `sudo` to edit them again, which is why this comes last. On macOS and Windows
(Docker Desktop) skip it: Docker Desktop maps ownership itself.

```bash
sudo chown 10001 SSH/config.ini SSH/ssh_host_key
```

Define one shell function and use it for every command below. It works in bash and zsh and
keeps the stack, the console, the logs and the teardown on the same project (`winnie-lab`)
and the same volumes. Run it in each new shell, since a function does not outlive the
shell:

```bash
lab() { docker compose -p winnie-lab -f docker-compose.yml -f docker-compose.lab.yml "$@"; }
```

For the no-key demo, make sure no provider key is set in this shell. Compose passes these
four through by name, and with one set the lab would call that provider (and bill you):

```bash
unset ANTHROPIC_API_KEY OPENAI_API_KEY GOOGLE_API_KEY AZURE_OPENAI_API_KEY
```

(Compose also reads a `.env` file in the repository directory; make sure it sets none of
them.) Then start the stack and the operator console. The lab override binds every port to
127.0.0.1 on a high port:

```bash
lab --profile ui up -d --build
```

*Optional, separate from this walkthrough:* to use a real model, export the key of the
provider you chose in `[llm]` (and `[agents]`) in the shell that runs `lab ... up`, for
example `export OPENAI_API_KEY=...`. It is passed by name and never written to a file. That
path makes paid model calls, and the "zero model calls" result below no longer applies.

Open one SSH session. The `guest` account has an empty password: press Enter when asked.
The first connection also asks you to accept the host key.

```bash
ssh -p 12222 guest@127.0.0.1 'uname -s'      # prints: Linux
```

Then run one analysis pass. The agents container does this every hour; run it now so the
session is processed. Without a provider key it makes no model calls:

```bash
lab exec agents python -m agents run-all --config /config/config.ini --log /data/ssh_log.log --data-dir /data --reports-dir /agents/reports --state-dir /agents/state --detections-dir /agents/detections
```

The summary it prints has `"llm_calls": 0` under `triage`, and the session's id in
`triage.written`: that id is the session record. Note it. To see the record, print the
console's sign-in link and open it in your browser (the console is
`http://127.0.0.1:8480`):

```bash
lab logs ui
```

On the console's Records page, open the record whose id is the one from `triage.written`.
Do not look for a source address: Docker may record its gateway address instead of
`127.0.0.1` for your connection. The Activity page lists the same session's events,
including the `uname -s` input and the answer; search it for the session id. The link
carries a token that signs anyone in, so keep it out of screenshots, issues and chat.

If a lab port is already taken on your machine (HTTP 18080 is a common one; `up` then fails
to bind it), change only the host side (the number before
the container port) of that mapping in `docker-compose.lab.yml`, for example
`"127.0.0.1:12222:8022"` to `"127.0.0.1:12223:8022"`, and use the new number everywhere
below (`ssh -p 12223`, or the console's port in the browser). Running `ssh` against a new
host key later, after `down -v` and a new `ssh-keygen`, warns that the key changed; clear
the old one with `ssh-keygen -R "[127.0.0.1]:12222"`.

| Service | Lab port | Service | Lab port |
|---|---|---|---|
| SSH | 12222 | MySQL | 13306 |
| FTP | 12121 (passive 30000-30019) | PostgreSQL | 15432 |
| Telnet | 12323 | Redis | 16379 |
| SMTP | 12525 | SIP | 15060 (UDP and TCP) |
| HTTP | 18080 | HL7 MLLP | 12575 |
| MSSQL | 11433 | S3 | 19000 |
| Model server | 21434 | MCP server | 18808 |

Only the services enabled by the active scenario answer; nothing listens behind the other ports.

Stop the demo with:

```bash
lab --profile ui down
```

That removes the containers and keeps the volumes, so the captured log, the triage records
and the sensor seed are still there the next time you run `lab --profile ui up -d`. Adding
`-v` (`lab --profile ui down -v`) also deletes the volumes, and with them everything the lab
captured.

## Optional services

Two compose profiles add rule matching services beside the sensor. Both need
`[rules] enabled` in `SSH/config.ini`, and Suricata's alerts also `[suricata] enabled`.

| Profile | Service | Details |
|---|---|---|
| `match-loop` | Matches new log lines as they arrive and applies rule-triggered playbooks' local steps between the hourly runs | [operations.md](operations.md#the-match-loop) |
| `suricata` | Suricata on the host's interface with your own ruleset; the agents read its alerts | [operations.md](operations.md#suricata-alerts) |

## Without Docker

The project uses [uv](https://docs.astral.sh/uv/) for dependencies; `pyproject.toml` and
`uv.lock` are the source of truth.

```bash
uv sync
uv run python SSH/ssh_server.py --config SSH/config.ini          # SSH honeypot
uv run python -m listeners --config SSH/config.ini               # all enabled traps
uv run python -m agents run-all --config SSH/config.ini          # one analysis pass
uv run python -m listeners --list-scenarios
uv run python -m listeners --describe healthcare
```

The SSH server listens on `[ssh] port` (8022 by default, on all addresses unless
`[ssh] listen_host` is set) and stays in the foreground; without a model API key it prints
one warning that sessions get canned replies. The listeners use the scenario's ports (for
example 2121 for
FTP, 8080 for HTTP, 9000 for S3); `[listeners] <service>_port` overrides them.
