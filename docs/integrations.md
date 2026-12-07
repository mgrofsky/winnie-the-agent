# Export formats and integrations

Back to the [README](../README.md).

## Export formats

Everything Winnie produces for other systems is a file in a common format. Winnie writes
the files and your systems pull them.

| Format | What it holds | Details |
| --- | --- | --- |
| Sigma rules | Detection rule drafts for a SIEM, written for human review | [portable-formats.md](portable-formats.md) |
| STIX 2.1 bundle | What the sensor saw, with indicators only for sources and files that passed promotion or operator approval. Optional, off by default | [portable-formats.md](portable-formats.md) |
| `tracked.json` | Every live blocklist entry, tracked and enforced, with its status and expiry. The best source for a consumer | [blocking.md](blocking.md) |
| Blocklist file, plain | Enforced addresses, one per line | [blocking.md](blocking.md) |
| Blocklist file, CSV | The same enforced entries with their approval and expiry times | [blocking.md](blocking.md) |
| Blocklist file, nftables | The same enforced entries as address sets that `nft -f` loads | [blocking.md](blocking.md) |

The blocklist file is written in one of the three formats, chosen with
`[respond] blocklist_format`.

Before feeding any of these outputs to something that blocks or pages, read
[Using the intelligence outside the sensor](operations.md#using-the-intelligence-outside-the-sensor).

## Outbound connectors

All connectors are off by default. Credentials come from environment variables or secret
files that the config names.

| Connector | What it sends | Details |
| --- | --- | --- |
| `[connector.*]` | Playbook notifications, enrichment lookups, and approved actions: webhook, siem_http, email, enrich, ticket, block_webhook | [playbooks.md](playbooks.md#connectors) |
| `[connector.s3_events]` | The event log as JSON lines to an S3 bucket, for a SIEM S3 reader | [operations.md](operations.md#event-export-to-s3) |
| `[connector.otx]` | Proven, active source addresses and upload hashes to one AlienVault OTX pulse per day | [operations.md](operations.md#indicators-to-otx) |
| `[connector.tracked_export]`, `[connector.sightings]` | `tracked.json` out to object storage or HTTPS, and `sightings.json` from your environment back in | [operations.md](operations.md#tracked-list-and-sightings), [blocking.md](blocking.md#tracked-export-to-object-storage-or-https) |

## Feeds and lookups

These add context to triage records and the console. None of them changes a judgement.

| Source | What it adds | Details |
| --- | --- | --- |
| GeoLite2 or DB-IP Lite files | Country, city, and network owner, read from disk | [operations.md](operations.md#where-addresses-are) |
| Network classes | Cloud, hosting, VPN, residential, scanner, and other network types, decided offline | [operations.md](operations.md#what-kind-of-network) |
| Reverse DNS | A forward-confirmed PTR name | [operations.md](operations.md#reverse-dns-of-a-source) |
| Shodan InternetDB | Open ports, host names, tags, and known CVEs | [operations.md](operations.md#what-shodan-already-knows-about-a-source) |
| Threat feeds | Address and SHA-256 matches from feeds picked from a catalog | [operations.md](operations.md#threat-feeds) |
| MalwareBazaar | Per-hash lookups of captured files | [operations.md](operations.md#malwarebazaar-lookups) |
| AlienVault OTX pulses | The pulses that name a source address or an upload's hash, shown in the actor assessment | [OTX pulse lookups](#otx-pulse-lookups) |
| Rule sources | Sigma, YARA, and STIX 2.1 rule matches on the sensor's own events and captured files, from rules a provider, a TAXII 2.1 collection, or a local folder supplies | [operations.md](operations.md#rule-sources), [operations.md](operations.md#taxii-collections), [operations.md](operations.md#rule-matching) |
| Suricata | Alerts from an optional Suricata sidecar's EVE file, with the operator's own ruleset | [operations.md](operations.md#suricata-alerts) |

## OTX pulse lookups

With `lookup` on in `[connector.otx]`, Winnie asks AlienVault OTX which pulses name each
OTX candidate, and the [actor assessment](actor-assessment.md) shows the answers as prior
activity rows of origin `otx`. Nothing else reads them.

**What is looked up.** The OTX candidates that `run-all` writes for the submission: the
IPv4 address of a source whose address is proven and that did something past probing by
counted facts (an accepted login or SIP registration, a planted credential used, or an
active signal such as running a download or uploading a file), and, with `lookup_hashes`,
the SHA-256 of each upload of such a source that the quarantine kept whole. The
submission's exclusions apply: `[respond] never_act_on`, non-global addresses, the sensor's
own address and unverified UDP sources. Known sources are never looked up. IPv6 sources are
not looked up. The candidates file ties each hash to the sources that uploaded it (at most
eight); a hash is looked up only while at least one of them is neither a known source nor
excluded, checked again just before each request. For an IPv6 source, a /64 that holds a
known address counts as known.

**What is sent.** One `GET` per item to
`https://otx.alienvault.com/api/v1/indicators/IPv4/<address>/general` or
`https://otx.alienvault.com/api/v1/indicators/file/<sha256>/general`, with the API key in
the `X-OTX-API-KEY` header. The address or hash and the key, nothing else. The host is
fixed in code. No redirect is followed. Each request has a 15 second deadline and a 1 MiB
answer cap. At most `lookup_max_per_run` requests a run and `lookup_max_per_day` a UTC day.
A run counts its whole batch in the answer file before the first request and sends nothing
when that write fails; afterwards it gives back the part it did not use. An answer file
that exists and cannot be read stops all lookups with an error naming the file, until it is
fixed or removed; a missing file is a fresh start. A 429, a 5xx, a redirect, a refused key, a timeout or a network failure ends the run's
lookups and backs off for 15 minutes, doubling up to a day. Each run adds one `otx_lookup`
event with the counts to the export's event file.

**What is kept.** OTX does not document the shape of this answer. Winnie reads
`pulse_info.count` and `pulse_info.pulses`, and from each pulse `id`, `name`,
`author_name` (or `author.username`), `adversary`, `tags`, `malware_families`,
`attack_ids`, `TLP` and `created`. A field that is absent or of another type is skipped.
For each item it keeps the pulse count and the five newest pulses, plus the newest pulse
with an adversary from each author in `lookup_authors` that is not already among them
(among the first 500 pulses the answer lists): at
most 25 pulses (five plus the list's cap of 20), newest first, each as
`{id, name, author, author_exact, adversary, tags, malware_families, attack_ids, tlp,
created}`: strings
cleaned of control characters and clipped, at most five tags and five families, at most ten
ATT&CK technique ids, pulse ids of 24 letters or digits. Answers live in
`<state-dir>/otx_lookup.json`, or the file `lookup_file` names (owner only, at most 2,000
items and 4 MiB, the oldest checks dropped first). An answer, with pulses or without, is
reused for `lookup_ttl_days`; it is asked again while the item is still a candidate, and is
shown until a newer answer or a newer item replaces it. An answer that is not JSON, is over
the cap or holds the key (in its bytes or in any decoded string) is not kept, and that item
is tried again after an hour, then after twice as long each time. Stored answers keep the
pulses chosen with the `lookup_authors` list of the time they were fetched; a change to the
list applies to each item when its answer is next fetched, within `lookup_ttl_days`
(`otx lookup --force` fetches them all again).

**Candidates and hashes.** With the lookup on or `read`, `run-all` writes upload hashes into
the candidates file when either `hashes` or `lookup_hashes` is on. Each side then takes
what its own setting allows: the submission sends hashes only with `hashes = true`, and the
lookup asks about them only with `lookup_hashes = true`.

**Process roles.** `lookup = true` asks OTX and needs the key. `lookup = read` only reads
the answer file, for a process without egress or key. Both need `enabled = true`; with
`dry_run = true`, the default, nothing is submitted. When the asking process and the
reading process have different state directories, set `lookup_file` in both to one path
that the asking process can write and the reading process can read.

`run-all` runs the actor stage before the exchange stage, so answers from a run's lookups
show in the assessment on the next run.

**Groups.** Anyone can publish a pulse. A pulse names a tracked group only when it lists
the source address, its `adversary` is set and OTX sent its author exactly as a name in
`lookup_authors`: a plain user name (a letter or digit, then up to 63 letters, digits, `_`,
`.` or `-`), unchanged by cleaning, and the same in `author_name` and `author.username`
when both are present (`author_exact`). Names in `lookup_authors` follow the same pattern.
With `lookup_authors` empty, the default, no pulse names a group. `lookup_authors =
AlienVault` trusts the pulses AlienVault's own account publishes.

**Commands.**

- `python -m agents otx lookup` runs the lookups that are due now. `--force` also looks up
  answers that are not due.
- `python -m agents otx lookup --test 198.51.100.7` makes one lookup and prints which of
  the fields above the answer held, and in how many pulses. It stores no answer and counts
  toward the day's cap. It waits out a back-off (it says how long is left) and starts or
  doubles one on the same failures a run does. With `--dry-run` it sends nothing and prints
  the request it would make. Use it to check the live service's answer with your own key.
- `python -m agents otx status` shows the answers kept, the day's lookups against the cap,
  the last run and any back-off.

`ship` and `run-all` run the lookups after the submission.
