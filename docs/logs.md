# Logs

Back to the [README](../README.md).

Every component writes one JSON object per line to the same log (`[honeypot] log_file`,
`/data/ssh_log.log` in Docker). Timestamps are UTC. The `task_name` field identifies one
connection; SSH entries carry `message` values such as `SSH connection received`,
`Authentication success`, `User input`, `LLM response`, `Session summary` and
`SSH connection closed`. `User input` and `LLM response` carry the text base64-encoded in
`details`; `Session summary` carries a `judgement` of `BENIGN`, `SUSPICIOUS`,
`MALICIOUS`, or `UNKNOWN` when no summary was made (for example without a model). Every
entry carries `sensor_protocol` (`ssh` for the SSH server); listener entries add an `event`
type (`connection`, `auth_attempt`, `command`, `register`, `invite`, ...).
The acknowledge probe's entries carry `ack_step`, `ack_arm` and the numbers behind each step (see
[configuration.md](configuration.md#acknowledge-probe)).

**The log contains every username and password attackers submit, in plain text.** See
[architecture.md](architecture.md#logging-contract) for the full format.

Rotation, retention, and file permissions of the event log are in
[operations.md](operations.md#data-and-retention).
