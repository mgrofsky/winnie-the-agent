# Deployment

Back to the [README](../README.md).

Read [operations.md](operations.md) before deploying. For AWS,
[deploy/aws/README.md](../deploy/aws/README.md) is a worked example: CloudFormation templates
for one sensor host with no outbound route and a write-only events bucket in another
account, with a containment checklist (and an optional tailnet for the operator console). Its
optional model access on Amazon Bedrock for the persona and the analyst (a second stack,
`deploy/aws/models.yaml`) has been run once on a real account; the guide says what was
seen and what is still unproven. In short:

- **Run it isolated.** Put the sensor on a dedicated host or VM in its own network segment
  with no route to anything you care about. Block outbound traffic from the front-ends at
  the host firewall; they need egress only for the persona model API, if you use one.
  `docker-compose.isolated.yml` shows the no-egress layout for testing.
- **Client addresses.** Disable Docker's userland proxy (or use host networking for the
  front-ends). Otherwise every connection appears to come from the Docker gateway, and
  per-source limits, logs and blocklists are useless.
- **Legal and policy responsibility is yours.** Operating a honeypot means recording
  traffic and credentials from third parties. Whether and how you may do that depends on
  your jurisdiction, your hosting provider's terms and your organisation's policies.
  Check before you deploy.
- **SIP and HL7 traps in particular.** The SIP trap answers registrations and calls on a
  well-known VoIP port; even though it never places a call, it attracts toll-fraud
  traffic, and some providers and networks restrict hosting it. Over UDP it is built not
  to amplify (responses are never larger than requests by default), but spoofed traffic
  can still make it send packets to third parties within the rate caps. The HL7 trap
  impersonates a clinical interface; inbound messages may contain what looks like (or,
  from a misdirected real system, is) patient data. Do not expose it where real HL7
  senders could reach it by mistake.
- **Known sources and separate processes.** Entries added in the console's Settings screen
  reach the processes that share the console's state folder, and the traps through the file
  each agents run publishes beside the overlay. A process with its own state folder and its
  own config file, such as the AWS example's exporter (`config-ship.ini`), reads that
  published file when `WINNIE_KNOWN_PUBLISHED` names it, as the AWS template sets it, so a
  console entry reaches it after the next pipeline run; without the variable it honors
  `[known_sources]` in its own config file only
  (see [operations.md](operations.md#a-process-with-its-own-state-folder)).
- **Captured credentials are sensitive data.** The event log, `reports/`, the quarantine
  and the approval queue hold attacker-supplied text and plain-text passwords, some of
  which will be real credentials reused from elsewhere. Restrict access, rotate and
  delete the log on a schedule, and decide how long you keep reports. The response engine
  prunes its own run records and approvals (`[respond] retention_days`) and triage prunes
  its session and campaign records (`[agents] record_retention_days`); nothing prunes the
  event log or digests for you.
