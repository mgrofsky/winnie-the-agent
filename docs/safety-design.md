# Safety design

Back to the [README](../README.md).

- **No real system.** The SSH and Telnet shells are model output or canned text. The
  listeners run nothing they receive: SQL goes to an in-memory fake engine, Redis `SAVE`
  writes nothing, SMTP never relays, SIP never places or bridges a call.
- **Front-ends do not connect out.** FTP active mode (`PORT`/`EPRT`) is refused, Redis
  `SLAVEOF` never dials, SMTP opens no outbound socket. Apart from replies to clients, the only outbound
  traffic a front-end produces is model API calls, if a model is configured. Tokens for
  history trimming are counted locally, so no tokenizer is ever downloaded.
- **Uploads are quarantined.** FTP uploads are stored once per SHA-256 with mode 0600,
  under per-file, per-source and total caps, and are never read back or executed.
- **Budgets in code.** Every model call reserves its estimated token cost first, against
  per-session, per-source and host-wide daily limits (estimates, not provider billing); when a limit is
  reached the model is not called and the attacker gets a canned error. Known commands are
  answered by a deterministic shell without the model, a session gets at most 50 model
  answers (then the shell answers the rest), and a bot replaying a script another session
  already ran, with an identical history, gets the cached replies instead of new model
  calls. A command whose model reply was the same in enough unrelated sessions is then
  answered from the learned replies with no model call (`python -m agents learned`).
- **The model cannot steer the system.** Models get no tools, files or network. Analyst
  output must validate against strict schemas; the tuner only picks from candidates the
  code generated; playbooks are matched and executed by code. Attacker text reaches
  analysts only inside a randomly delimited block.
- **Enforcement needs a person.** Actions that change something outside the honeypot
  (blocklist export, publishing a detection, opening a ticket, calling a block webhook) are
  only queued, and only when `[respond] queue_enforce = true`. They run after
  `python -m agents approve <id>`, and approvals expire.
- **Spoofable and internal sources are left alone.** UDP sources that never answered a SIP
  nonce, non-global addresses and `never_act_on` ranges get no per-source action of any
  kind.
- **Hardened containers.** Non-root user, read-only root filesystem, all capabilities
  dropped, `no-new-privileges`, and separate volumes for what the front-ends write and
  what the agents write.

The full threat model is in [security-model.md](security-model.md).
