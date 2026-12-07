# Actor assessment

For each source, across all of its records, Winnie gives one actor assessment in a fixed
format: what kind of actor the source looks like, how confident that is, and the evidence for
and against, always in the same six categories. The default is **Unknown**. Any other answer
lists the rows it rests on.

An assessment says what the records and local threat data support. It is not an attribution,
and nothing acts on it.

## Sources

A source is an IPv4 address or an IPv6 /64, grouped as the Records screen and source state
group them. The aggregated record of unverified UDP sources has no single source and gets no
assessment.

## The format

One JSON object per source, in `<reports>/actors/<source>.json` (`:` and `/` in the source
written `_`):

| Field | Holds |
|---|---|
| `assessment` | One of the six keys below |
| `label` | The key's label |
| `confidence` | `low`, `medium` or `high` |
| `basis` | `rules`, or `model` when the analyst model's answer passed the checks |
| `evidence` | Rows in six categories, always in this order |
| `against` | Rows that cut the other way |
| `cites` | The evidence rows the assessment rests on, by index |
| `records`, `first_seen`, `last_seen` | The records the assessment covers |
| `updated` | When the file was last written |
| `key`, `asked` | The hash of what a model call sends, and whether the model was asked for it |

A row is `{category, text, origin}`, with `group` on a feed or OTX row that names a tracked
group, `rule` on a rule match row and `baseline: true` on a baseline row. The text is built
in code from record fields, at most 160 characters. Visitor-supplied strings (announced
clients, reverse DNS names) are cleaned of control characters, clipped to 60 characters and
quoted. Third-party strings from OTX pulses (names, authors, adversaries, malware families)
are cleaned, clipped to 36 characters (malware families to 28) and quoted the same way. Each category holds at most eight
rows; past that, the last row says how many were left out. Counts that grow while a source
stays active (records, days, sessions, commands) are written as ranges such as "5 to 19".

### Categories

1. **Network**: the address or /64 (with its address count), the AS number and owner, the
   network class, the confirmed reverse DNS name.
2. **Location**: country, and city when the location database holds one.
3. **Prior activity**: what local threat data says about the source and its uploads (the feeds
   that are on and list it, MalwareBazaar families, InternetDB tags, CVE and port counts, the
   OTX pulses that name the source address or an upload's hash), and the source's history on
   this sensor (records, days, first seen). A feed match is the one stored on the record when
   it was written. The origin of each row names where it came from: `feed:<id>`,
   `malwarebazaar`, `internetdb`, `otx` or `sensor`.

### OTX rows

With the [OTX pulse lookup](integrations.md#otx-pulse-lookups) on (`[connector.otx] lookup`
is `read` or `true`), the stage reads the stored answers; it never makes a request. For a
source with pulses it adds, in prior activity, origin `otx`:

- the pulse count on the source address, with the newest pulse's name and author;
- the pulse count on the hashes of the source's uploads, with the newest pulse's name and
  author;
- the malware families the pulses name (at most three, then how many more);
- the ATT&CK technique ids the pulses name (at most six, then how many more);
- a row naming a tracked group, under the rule below.

A pulse names a group only when it lists the source address, OTX sent its author exactly as
a name in `[connector.otx] lookup_authors` (a plain user name, unchanged by cleaning; see
[Groups](integrations.md#otx-pulse-lookups)) and its `adversary` is set and is a plain name.
Anyone can publish a pulse, so a pulse by any other author, or one on an upload's hash,
names no group; when such a pulse names an adversary, an Against row says so. OTX rows take
at most half of the category's rows (four), the group row first, so feed, MalwareBazaar and
sensor rows keep their place. Rows that name a group come first in the category, so the row
cap never drops one.
4. **Tactics**: the furthest stage reached and the ATT&CK techniques.
5. **Tooling**: indicator matches with their class (framework, tool, research), rule matches by
   title (a source that hides its titles shows the rule id), malware families, announced
   clients.
6. **Behaviour**: skill tiers seen, protocols, sessions, commands and logins, behaviour matches
   such as a steady interval, honeytoken reuse, high-signal actions.

### Baseline rows

Some rows hold facts every source has, and say nothing about who the actor is: the address
or /64, the AS owner, the location, the protocols, the history on this sensor, and the
furthest stage when it is not past login. They are marked `baseline`. They are shown, and
an answer may cite them, but they never count toward a check below.

### Against

- A cloud, hosting, VPN, Tor or research scanner network class: the address may not belong to
  whoever is behind it.
- A source seen over UDP without a verified round trip: the address may be forged.
- One short visit only: a single record of one connection or under a minute.
- A research-class indicator matched but the answer is not `research`: the source announces
  a research scanner's client, which anyone can send.
- An OTX pulse on the source address names an adversary, but its author is not exactly a
  name in `lookup_authors` (anyone can publish a pulse), or a pulse names an adversary for an
  uploaded file (a visitor chooses what it uploads).

## Labels

| Key | Label | What it takes |
|---|---|---|
| `unknown` | Unknown | The default: nothing below places the source |
| `research` | Research scanner | Network class `scanner`, or an indicator of class `research` on a source with no stage past login, no upload and no high-signal action. Medium confidence with both |
| `automated` | Automated scanning or botnet | Every skill tier seen is AUTOMATED and no stage past login. Medium confidence with two or more records or a behaviour match |
| `low_skill` | Low-skill operator | A stage past login and LOW skill, with no MEDIUM or HIGH |
| `experienced` | Experienced operator | A stage past login and HIGH skill |
| `tracked_group` | Linked to a tracked group | A prior activity row from a feed the operator declared as tracking a named group, or from an OTX pulse by an author the operator declared |

The rules give `tracked_group` first, then `research`, then the others. Rule answers other
than `research` and `automated` are low confidence. "Past login" means a stage after initial
access.

`tracked_group` is never reached from a feed's name or anything a visitor sent. Only feeds
listed in `[actor] group_feeds` (`<feed id>:<group name>`) name a group, and only when one of
the source's kept records holds a match from that feed on the source address. A group feed's
match on an uploaded file's hash is shown as a prior activity row without a group. An OTX
pulse names a group under the author rule in [OTX rows](#otx-rows).

## The analyst model

With `[actor] model = true` the analyst model is asked about every source that went past
login, whatever the rules said, and about a source whose rules answer is not `research` when
a feed, MalwareBazaar or OTX row names it. The sources that
went furthest are asked first, at most `max_calls_per_run` a run, within the shared
`[agents] max_llm_calls_per_run` and `max_analyst_calls_per_day`.

**What the model sees.** The fixed set of labels and confidences, and the numbered evidence and
against rows, baseline rows marked as such, inside an untrusted-data block with a random end
marker. Never a transcript, a command, a password or an InternetDB row. OTX rows are in the
prompt, quoted and clipped inside that block like announced clients, so the checks below
can count them; the group rule is enforced in code whatever the model answers.

**What it returns.** `{assessment, confidence, cites, against}`: a label, a confidence and row
numbers. No free text.

**The checks.**

Baseline rows are never counted.

- Every number is a row the prompt held.
- An answer other than `unknown` cites at least two counted rows from at least two categories.
- `tracked_group` cites a prior activity row that names a group: a group feed's row that
  lists the source address, or an OTX row under the author rule.
- `high` cites counted rows from at least three categories, one of them a tactics row or a
  prior activity row from threat data (a feed, MalwareBazaar or OTX, not the sensor's
  history).

An answer that fails a check keeps the rules answer, basis `rules`; the stage counts it in
`model_rejected`. A checked answer and a failed one are both kept under the hash of the prompt
and the rows sent, and the model is asked again only when that hash changes. When the model is
unavailable, the budget is spent, the provider rejects the request, or the reply is unusable
(a refusal, no text, or a shape that does not validate; these two are counted in
`model_errors`), the rules answer stands for this run and the source is asked on a later one,
within the per-run cap.

## Confidence

| Confidence | Takes |
|---|---|
| `low` | Any answer; every `unknown` |
| `medium` | Rules: `research` with both facts, `automated` with two records or a behaviour match. Model: a checked answer |
| `high` | Model only: counted rows from three categories, one a tactics row or a threat-data prior activity row |

## Display only

The assessment never changes a judgement, a queue item, a playbook condition, a blocklist, a
tuner change or any export. The modules that act (response, tuner, detection, STIX, OTX,
export, playbooks, the match loop, triage, sightings, tracked sources, source state and every
connector) do not import it or name its folder, and a test fails if one does. It shows in the console and the `actors` command only.
The same holds for the OTX pulse answers: only the actor stage reads them, and a test fails
if a module that acts imports `agents.otxlookup` or names `otx_lookup.json`.

## Running it

- `run-all` runs the stage after triage while `[actor] enabled` is on (the default).
- `python -m agents actors` runs the stage on its own.
- `python -m agents actors --source 192.0.2.10` prints one source's assessment as text;
  add `--json` for the stored object.

The stage leaves out the records of known sources (`[known_sources]`), as the other stages
do. It keeps at most `max_sources` files, those of the sources seen most recently, and
removes the file of a source with no record left: one whose records have all aged out or
whose addresses are all known.

## In the console

The record page has an **Actor assessment** section for the record's source: label,
confidence, basis, the six categories each with its rows or "none", then Against. Rows the
assessment rests on are marked. On the Records screen the label sits beside the source, and the
**Actor** filter group (`actor=<key>`) lists each label with its record count. A known
source's record, and a source whose address is a planted value, show no assessment and are
not counted, whether or not the Known sources control shows known sources. With
`[actor] enabled = false` the console reads no assessment and every answer is as without one.

See [configuration](configuration.md) for `[actor]`.
