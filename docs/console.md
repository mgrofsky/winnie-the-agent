# Operator console

Back to the [README](../README.md).

A local web console for the operator: pipeline health, the approval queue, triage records
with SSH transcript replay, raw activity, a live map of where attacks come from and which
service each one reached, digests, tuner state, playbooks and detections, threat feeds, and
the shipped rules. It is read-only by default, listens on 127.0.0.1:8480 only, and never
calls a model.
Open the 15-minute map on Overview to inspect individual sources, or switch to display
mode for a shared screen. Shapes show triage judgements and older sources fade.

![The console's overview screen, shown with test data](console.png)

```bash
python -m agents ui                       # without Docker
lab --profile ui up -d ui                 # the lab, with the `lab` function from install.md
lab logs ui                               # prints the sign-in link (a secret: keep it out of screenshots)
```

For a stack started without the lab override, use `docker compose --profile ui up -d ui` and
`docker compose logs ui` from the same directory and project.

On a remote host, reach it with `ssh -L 8480:127.0.0.1:8480 <host>`. Sign-in, actions
(approve, reject, unblock) and the AWS setup are in
[operations.md](operations.md#operator-console).

## Screens

| Key | Screen | Reference |
|---|---|---|
| `1` | Overview | [operations.md](operations.md#overview) |
| `2` | Queue: the approval queue; with actions on, one or several selected items decided at once | [operations.md](operations.md#turning-actions-on) |
| `3` | Records | [operations.md](operations.md#records) |
| `4` | Digests | [operations.md](operations.md#digests) |
| `5` | Decoy | [operations.md](operations.md#decoy) |
| `6` | Playbooks | [playbooks.md](playbooks.md) |
| `7` | Activity | [operations.md](operations.md#activity) |
| `8` | Map | [operations.md](operations.md#map) |
| `9` | Feeds: threat feeds and rule sources, with the "Show rule titles" switch | [operations.md](operations.md#the-feeds-screen) |
| `0` | Rules: the shipped rules, a switch for each, "Also covered by", and turning off what a rule source covers | [operations.md](operations.md#rules) |

A record page shows the **Actor assessment** of the record's source, and the Records screen
shows each source's label and an **Actor** filter group; see
[actor-assessment.md](actor-assessment.md).

The routes behind the Queue screen's bulk decision (`POST /api/queue/bulk`) and the Rules
screen, and their audit records, are in [operations.md](operations.md#turning-actions-on)
and [operations.md](operations.md#rules).
