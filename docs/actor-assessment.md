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

A row is `{category, text, origin}`. The text is built in code from record fields, at most 160
characters. Visitor-supplied strings (announced clients, reverse DNS names) are cleaned of
control characters, clipped to 60 characters and quoted. Each category holds at most eight
rows; past that, the last row says how many were left out. Counts that grow while a source
stays active (records, days, sessions, commands) are written as ranges such as "5 to 19".

### Categories

1. **Network**: the address or /64 (with its address count), the AS number and owner, the
   network class, the confirmed reverse DNS name.
2. **Location**: country, and city when the location database holds one.
3. **Prior activity**: what local threat data says about the source and its uploads (the feeds
   that are on and list it, MalwareBazaar families, InternetDB tags, CVE and port counts), and
   the source's history on this sensor (records, days, first seen). A feed match is the one
   stored on the record when it was written. The origin of each row
   names where it came from: `feed:<id>`, `malwarebazaar`, `internetdb` or `sensor`.
4. **Tactics**: the furthest stage reached and the ATT&CK techniques.
5. **Tooling**: indicator matches with their class (framework, tool, research), rule matches by
   title (a source that hides its titles shows the rule id), malware families, announced
   clients.
6. **Behaviour**: skill tiers seen, protocols, sessions, commands and logins, behaviour matches
   such as a steady interval, honeytoken reuse, high-signal actions.

### Against

- A cloud, hosting, VPN, Tor or research scanner network class: the address may not belong to
  whoever is behind it.
- A source seen over UDP without a verified round trip: the address may be forged.
- One short visit only: a single record of one connection or under a minute.

## Labels

| Key | Label | What it takes |
|---|---|---|
| `unknown` | Unknown | The default: nothing below places the source |
| `research` | Research scanner | An indicator of class `research`, or network class `scanner`. Medium confidence with both |
| `automated` | Automated scanning or botnet | Every skill tier seen is AUTOMATED and no stage past login. Medium confidence with two or more records or a behaviour match |
| `low_skill` | Low-skill operator | A stage past login and LOW skill, with no MEDIUM or HIGH |
| `experienced` | Experienced operator | A stage past login and HIGH skill |
| `tracked_group` | Linked to a tracked group | A prior activity row from a feed the operator declared as tracking a named group |

The rules give `research` before anything else, then `tracked_group`, then the others. Rule
answers other than `research` and `automated` are low confidence. "Past login" means a stage
after initial access.

`tracked_group` is never reached from a feed's name or anything a visitor sent. Only feeds
listed in `[actor] group_feeds` (`<feed id>:<group name>`) name a group, and only when one of
the source's kept records holds a match from that feed for the source or one of its uploads.

## The analyst model

With `[actor] model = true` the analyst model is asked about a source when its rules answer is
not `research` and it went past login, or a feed or MalwareBazaar row names it. The sources that
went furthest are asked first, at most `max_calls_per_run` a run, within the shared
`[agents] max_llm_calls_per_run` and `max_analyst_calls_per_day`.

**What the model sees.** The fixed set of labels and confidences, and the numbered evidence and
against rows inside an untrusted-data block with a random end marker. Never a transcript, a
command, a password or an InternetDB row.

**What it returns.** `{assessment, confidence, cites, against}`: a label, a confidence and row
numbers. No free text.

**The checks.**

- Every number is a row the prompt held.
- An answer other than `unknown` cites at least two rows from at least two categories.
- `tracked_group` cites a prior activity row of a group feed.
- `high` cites rows from at least three categories, one of them prior activity or tactics.

An answer that fails a check, or does not validate, becomes `unknown` with `low` confidence and
basis `rules`; the stage counts it in `model_rejected`. Either way the answer is kept under the
hash of the prompt and the rows sent, and the model is asked again only when that hash
changes. When the model is unavailable, the budget is spent, or the provider rejects the
request (counted in `model_errors`), the rules answer stands for this run and the source is
asked on a later one.

## Confidence

| Confidence | Takes |
|---|---|
| `low` | Any answer; every `unknown` |
| `medium` | Rules: `research` with both facts, `automated` with two records or a behaviour match. Model: a checked answer |
| `high` | Model only: rows from three categories including prior activity or tactics |

## Display only

The assessment never changes a judgement, a queue item, a playbook condition, a blocklist, a
tuner change or any export. The response, tuner, detection, STIX, OTX and export modules do not
import it, and a test fails if one does. It shows in the console and the `actors` command only.

## Running it

- `run-all` runs the stage after triage while `[actor] enabled` is on (the default).
- `python -m agents actors` runs the stage on its own.
- `python -m agents actors --source 192.0.2.10` prints one source's assessment as text;
  add `--json` for the stored object.

The stage keeps at most `max_sources` files, those of the sources seen most recently, and
removes the file of a source whose records have all aged out.

## In the console

The record page has an **Actor assessment** section for the record's source: label,
confidence, basis, the six categories each with its rows or "none", then Against. Rows the
assessment rests on are marked. On the Records screen the label sits beside the source, and the
**Actor** filter group (`actor=<key>`) lists each label with its record count. With
`[actor] enabled = false` the console reads no assessment and every answer is as without one.

See [configuration](configuration.md) for `[actor]`.
