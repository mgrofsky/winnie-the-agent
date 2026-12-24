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
| none | Settings: known sources, operator indicators and behaviour rules, and `config.ini` as the console read it | [Settings](#settings) |

A record page shows the **Actor assessment** of the record's source, and the Records screen
shows each source's label and an **Actor** filter group; see
[actor-assessment.md](actor-assessment.md).

With `[engage] enabled` on (the default), a record page has an **Engage** section (each
MITRE Engage activity the sensor carried out, its approaches and goals, the record's ATT&CK
techniques MITRE maps to it, and the features that carried it out), and the Records filter
bar has an **Engage** group that narrows the list to records with one activity
(`engage=EAC0005` in the route); see [engage.md](engage.md).

The routes behind the Queue screen's bulk decision (`POST /api/queue/bulk`) and the Rules
screen, and their audit records, are in [operations.md](operations.md#turning-actions-on)
and [operations.md](operations.md#rules).

## Settings

Settings sits in the System group of the navigation. It has five parts: Known sources,
Indicators, Behaviour rules, Feature switches and Configuration.

### Known sources

The Known sources part lists every known source with its name and its addresses and
ranges. Entries from `[known_sources]` are marked "from config.ini" and are changed only
there. Entries added here are stored in `known_sources.toml` in the state folder (see
[configuration.md](configuration.md#console-entries)) and have Edit and Remove.

- **Add.** A name and the addresses and ranges, one per line or comma separated, `/16` or
  narrower for IPv4 and `/48` or narrower for IPv6. A wider range goes in `config.ini`.
- **Confirmation.** Adding an entry, or an edit that covers an address the entry did not,
  asks first: Winnie stops judging, responding to and sharing these addresses, and what
  they send while the entry exists is never triaged, also after the entry is removed. The
  confirmation lists the addresses and ranges as the server read them and names the widest
  of each family. Removing an entry asks too.
- **A name in both lists.** A console entry whose name `config.ini` also uses is marked and
  not in force; Remove takes it out and leaves the `config.ini` entry as it is. The part
  reads `[known_sources]` from `config.ini` each time it is shown and at each change, so a
  name added there after the console started is marked at once. The console's own views and
  decisions use the section as it read it at start until it is restarted, so a name removed
  from `config.ini` since then is refused for a console entry until the console restarts.
- **When it takes effect.** The part says it: at once for the console's decisions and
  views, within a minute for the match loop, at the next scheduled run for the pipeline,
  and after that run for the traps and for an exporter that reads the published file
  (`WINNIE_KNOWN_PUBLISHED`, set by the AWS template); events it exported before then are
  not recalled. Without a configured overlay the traps honor the `config.ini` entries only,
  and the part says so.
- **A refused file.** A file whose content the console cannot use is named with its
  reason, and the `config.ini` entries stay in force. Saving an entry replaces a malformed
  file after its own confirmation: "The existing file could not be parsed. Saving replaces
  it; entries it held are not kept." A name in both lists is cleared by removing the marked
  console entry.
- **A file that could not be read.** A read that fails and passes (too many open files, an
  I/O error, a permission change) is named as such. The entries last read stay listed and in
  force, and every save and remove is refused, with nothing written, until the file reads
  again.

`POST /api/settings/known/save` adds an entry (`mode` `add`) or replaces one (`replace`),
with the fields `name`, `networks` (text), `mode`, `confirmed` and `replace_file`; a change
that adds addresses without `confirmed: true` is answered 409 with `needs_confirmation`,
`networks` (the first 20 as parsed), `more` and `widest`. Over a file whose content is
refused, a save without `replace_file: true` is answered the same way with
`replaces_file: true`. While the file cannot be read, a save or remove is answered 503 and
nothing changes.
`POST /api/settings/known/remove` takes `name`. Both need actions on, as every console
write does, and write an audit record to `reports/response/` (`*-known-*.json`: who, when,
the action, the entry name, the addresses and ranges before and after, and a `change` id),
synced to disk before the file is changed. A write that fails after its record leaves a
second record with the same `change` id, marked `"result": "failed"`. A save that replaced a
refused file records `replaced_unreadable_file`.

### Indicators

The Indicators part holds the operator's own indicators, beside the shipped ones in
`detections/indicators/`, which are never changed here. They are stored in
`indicators.toml` in the state folder, as TOML text in the format of the shipped files
(`detections/README.md`, "Operator indicators"; see also
[configuration.md](configuration.md#operator-indicators)).

- **Counts.** How many shipped and how many operator indicators are loaded, or that
  `[indicators] enabled` is off, which turns both off.
- **The text.** The file's whole text in a text area, with Save. An empty text removes the
  file. An example to start from is shown below it, with synthetic values.
- **Problems.** A save that is refused lists each problem, naming the entry by position
  and id and the field. A file on disk that is refused is shown as it is, with its
  problems, and Save replaces it after a confirmation that says so, also when the new text
  is empty or only comments. A file that cannot be read (a link, not a regular file, a
  read error) is named, and Save is refused until it is fixed by hand.
- **Confirmation.** A save that adds an entry, or changes an entry's `type`, `match`,
  `value`, `protocol`, `class`, `confidence`, `framework`, `tool` or `techniques` (also to
  or from empty), asks first. It lists the ids added, changed and removed and says: new
  records are labelled by these from the next triage run; a `research` class indicator can
  label a quiet source "Research scanner" in the actor assessment; a playbook that uses
  `indicator_confidence_at_least` can be triggered by them; an entry's framework or tool
  name joins it to the family of that name in the chain and client-mix rules. A comment,
  label or removal needs no confirmation.
- **When it takes effect.** At the next pipeline run, for the records it writes; existing
  records keep their matches. The console's own provenance, Rules screen and counts follow
  the file at once.
- **The Rules screen.** Operator indicators are listed with the shipped ones, marked
  "operator", with the same on/off switch.

`POST /api/settings/indicators/save` takes `text` (the whole file), `confirmed`,
`confirm_hash` and `file_sha256`. A refused text is answered 400 with `problems`. A change
that needs the confirmation is answered 409 with `needs_confirmation`, `confirm_hash` (the
SHA-256 of the text), `file_sha256` (the SHA-256 of the file on disk, or `none` for no
file), `added`, `changed` and `removed` (the first 20 of each), `more` and
`replaces_refused_file`. The confirmed save sends the same text with both hashes. A
different text is not saved under them, and a file changed since (by another console or
by hand) is answered 409 again with the lists as they now are, which the screen shows as a
new confirmation. A file that cannot be read is answered 503. Each save
writes an audit record to `reports/response/` (`*-indicators-*.json`: who, when, a change
id, the ids added, changed and removed, and the SHA-256 of the text before and after)
before the file, synced to disk with its folder (and, when the write creates the folder,
with that folder's parent). A write that fails after its record leaves
a second record with the same change id, marked `"result": "failed"`.

### Behaviour rules

The Behaviour rules part, below Indicators, holds the operator's own behaviour rules,
beside the shipped ones in `detections/behaviours/`, which are never changed here. They are
stored in `behaviours.toml` in the state folder, as TOML text in the format of the shipped
files (`detections/README.md`, "Operator behaviour rules"; see also
[configuration.md](configuration.md#operator-behaviour-rules)).

- **Counts.** How many shipped and how many operator rules are loaded, or that
  `[behaviours] enabled` is off, which turns both off. Operator rules left out because there
  are more than 100 rules in all are named.
- **The text.** The file's whole text in a text area, with Save. An empty text removes the
  file. An example to start from is shown below it, with synthetic values.
- **Problems.** A save that is refused lists each problem, naming the rule by position and
  id and the field. A rule with `paths_file`, a shipped rule's id or a repeated id is
  refused. A file on disk that is refused is shown as it is, with its problems, and Save
  replaces it after a confirmation that says so. A file that cannot be read is named, and
  Save is refused until it is fixed by hand.
- **Confirmation.** A save that adds a rule, or changes any field of a rule other than
  `label`, `description`, `notes` and `sources`, asks first. It lists the ids added,
  changed and removed and says: new records are matched by these rules from the next
  pipeline run; a rule of a narrative kind (`discovery_then_use`, `adaptive_retries`,
  `object_enumeration`, `recovery_probing`, `marker_reuse`) can ask the analyst model about
  a campaign it matches, within the existing call caps; a playbook that names the rule in
  `behaviours_any` is triggered by it. A comment, wording change or removal needs no
  confirmation.
- **Model calls.** Operator rules of a narrative kind share the run's analyst-model call
  budget (`max_llm_calls`) with the shipped rules, in log order, so a broad one can use
  calls other campaigns would have had.
- **When it takes effect.** At the next pipeline run, for the records it writes; existing
  records keep their matches. The console's Rules screen and counts follow the file at
  once.
- **The Rules screen.** Operator rules are listed with the shipped ones, marked
  "operator", with the same on/off switch.

`POST /api/settings/behaviours/save` takes and answers the same fields as the indicator
save, with the same 400, 409 and 503 answers. Each save writes an audit record to
`reports/response/` (`*-behaviours-*.json`, with the same fields) before the file, synced to
disk with its folder.

### Feature switches

The Feature switches part, above Configuration, turns a short, fixed list of features on or
off without editing `config.ini`: indicators, behaviour rules, the network class and its
owner names, the MITRE Engage labels, YARA over event text, STIX indicators in the feed
store, the actor assessment, and Suricata rule titles. The list and what
is never switched are in [configuration.md](configuration.md#feature-switches). The choices
are stored in `settings.toml` in the state folder.

- **Each switch.** Its label, `[section] key`, what it does, the `config.ini` value (or
  "not set" with the default), the override (none, on or off), and the effective value with
  where it comes from: set here, from `config.ini`, or the default. `config.ini` is read as
  it is at each view and each save, and each value is read the way the feature's own module
  reads it. A choice sets it on, off or "As config.ini". When this console runs with
  another value than the effective one, the row says so: the console keeps the value it
  started with until it is restarted. The actor assessment row also says whether
  `[actor] model` is on in `config.ini` now, and so whether turning the stage on makes
  analyst model calls.
- **A switch `config.ini` keeps from applying.** When `config.ini` lacks the switch's
  section and has `[DEFAULT]` keys, or another key of the section refers to the switched
  one, the row says why and offers no choice; a save that sets it is refused (400).
- **`config.ini` that cannot be read.** The part says so, shows no `config.ini` values,
  and a save is refused (503).
- **Save.** Sends only the switches whose choice changed. A save that changes nothing is
  answered at once.
- **Confirmation.** Every change asks first. The confirmation lists each key with its old
  and new effective value, one sentence for what turning it on or off makes possible, such
  as playbook triggers that can notify through the connectors `config.ini` turns on, what
  the actor stage sends the analyst model, or where Suricata rule titles go once shown, and
  which processes pick it up: the next
  pipeline run, the match loop after a restart, this console after a restart. It also
  names what a hand-edited file holds that the save drops. A confirmation holds for the
  file and the `config.ini` values it was shown against; when either changes before it is
  confirmed, it is asked again.
- **A hand-edited file.** A section or key that is not a switch, or a value its parser
  refuses, is listed as left out; `config.ini` decides it. A save writes the switches only.
- **A refused file.** A file whose content is refused (not TOML, too large, not UTF-8, a
  value outside a `[section]` table) is named with its reason, and `config.ini` alone
  decides every switch. A save replaces it after a confirmation that says so.
- **A file that cannot be read.** A link, not a regular file, or a read error is named,
  `config.ini` alone decides every switch, and a save is refused (503) until it is fixed by
  hand.

`POST /api/settings/switches/save` takes `values` (a switch id such as `actor.enabled`
mapped to `on`, `off` or `config`), `confirmed`, `confirm_hash` and `file_sha256`; the body
is capped at 2 KiB. A change is answered 409 with `needs_confirmation`, `confirm_hash` (the
SHA-256 of the file text the save writes), `file_sha256` (of the file on disk, or `none`),
`switches` (each key with `before`, `after`, `note` and `pickup`), `dropped` and
`replaces_refused_file`. The confirmed save sends the same `values` with both hashes. Other
values are not saved under them, and a file changed since is answered 409 again with the
changes as they now are. Each save writes an audit record to `reports/response/`
(`*-switches-*.json`: who, when, a change id, each key's override and effective value
before and after, and the SHA-256 of the file before and after) before the file, synced to
disk. Setting every switch back to "As config.ini" removes the file. A write that fails
after its record leaves a second record with the same change id, marked
`"result": "failed"`.

### Configuration

The Configuration part lists every section and key of `config.ini` as the console read it
when it started, grouped by section, with the documentation page for each section that has
one. A key a feature switch overrides is marked with its effective value and "from
settings.toml"; a key or section `config.ini` lacks is added, marked.

- A value is shown for keys that hold no secret, path or address, such as ports, limits and
  switches. Every other key shows "set" or "not set". What is never shown is in
  [security-model.md](security-model.md#settings-screen).
- A key written under `[DEFAULT]` is listed once, under `[DEFAULT]`. Values are shown as
  written, with no `%(name)s` interpolation.
- `[known_sources]` is listed by entry name with the number of addresses and ranges in each,
  as `python -m agents known` prints them. A malformed section is named with its reason.
- A file that cannot be read, or a section the console could not use, is named with the
  reason; the console then runs on the defaults for it.

Configuration is changed in `config.ini`. The SSH trap, the listeners, the match loop and
the console read it when they start, so a change to their sections takes effect after a
restart of that process. The scheduled agents run reads it again at each run. GET
`/api/settings` serves every part to a signed-in session; the console has no route that
writes `config.ini`. The feature switches are kept in their own file beside it.

## Feeds: adding a feed

The Feeds screen's "Add a custom feed" form adds address and hash lists, and Sigma, YARA and
STIX rules as rule sources (kind `sigma`, `yara` or `stix`). When the form cannot be used, a
notice above it names every reason and what turns it on:

| Reason | What turns it on |
|---|---|
| The console runs read-only | Restart it with actions on: `--actions`, or `docker-compose.ui-actions.yml` under compose. |
| Threat feeds are off | `enabled = true` under `[feeds]` in `config.ini`, then a console restart. |
| `[feeds]` cannot be read | Fix the key the notice names, then restart the console. |
| The catalog file is missing | Remove `[feeds] catalog` to use the catalog that ships with Winnie, or point it at that file, then restart the console. |
| The catalog or `feeds.toml` is refused | Fix the file the notice names by hand. |

The default catalog is `feeds/catalog.toml` under `--detections-dir` when that file exists,
and otherwise the one that ships with Winnie (`/app/detections/feeds/catalog.toml` in the
image).
