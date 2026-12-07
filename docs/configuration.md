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
| `[listeners]` | Bind address, per-service overrides (`<service>_enabled`, `_port`, `_accept`), connection and rate limits (including the global inbound SIP UDP limit), quarantine caps, FTP passive ports and their timeout and per-source limit, PostgreSQL auth method, SIP UDP slack, optional model fallback for unknown SQL and API requests. |
| `[agents]` | Analyst model and call caps per run and per day, tuner changes per run, triage records per run and record retention. |
| `[respond]` | Response engine: enforcement queue, approval expiry, blocklist file and format, `never_act_on` ranges, proxy guard, notification caps, retention. See [blocking.md](blocking.md) for the blocklist files and how to consume them. |
| `[rules]` | Rule matching: Sigma rules and STIX indicators on the sensor's events, YARA rules on captured files and event text, the match loop, and their bounds. Off by default. See [operations.md](operations.md#rule-matching). |
| `[suricata]` | Suricata EVE alerts from the optional sidecar: the EVE file, the sensor's own addresses, `show_titles`, and read bounds. Off by default. See [operations.md](operations.md#suricata-alerts). |
| `[connector.*]` | Outbound connectors (webhook, siem_http, email, enrich, ticket, block_webhook). All off by default. |
| `[connector.otx]` | Indicators to an AlienVault OTX pulse: proven, active source addresses and upload hashes only. Off by default, and a dry run (written to a file, nothing sent) until `dry_run = false`. See [operations.md](operations.md#indicators-to-otx). |
| `[connector.s3_events]` | Event export: ships the event log to an S3 bucket as JSON lines for a SIEM S3 reader (`python -m agents ship`, also the last step of `run-all`). Off by default; passwords are hashed unless configured otherwise. See [operations.md](operations.md#event-export-to-s3). |

Secrets are never written to the config. API keys and connector credentials are read from
environment variables; the config names the variable (for example
`secret_env = WINNIE_WEBHOOK_TOKEN`). The persona reads its provider's usual variable
(`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_API_KEY`, `AZURE_OPENAI_API_KEY`, or the
AWS profile named in `[llm]`). The analyst agents and the listeners' optional model
fallback use the provider set in `[agents] provider`: the Anthropic API
(`ANTHROPIC_API_KEY`) or Amazon Bedrock (the standard AWS credential chain, such as an
instance role, or the profile named in `[agents]`).

Two files in the agents' state directory hold choices the console also writes:
`feeds.toml` (threat feeds and rule sources, with `show_titles` and `[titles] hidden`, see
[operations.md](operations.md#choosing-feeds-feedstoml)) and `rule_choices.toml` (shipped
rules turned on or off, see [operations.md](operations.md#rule-choices)).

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
