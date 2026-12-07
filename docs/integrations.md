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
| Rule sources | Sigma, YARA, and STIX 2.1 rule matches on the sensor's own events and captured files, from rules a provider, a TAXII 2.1 collection, or a local folder supplies | [operations.md](operations.md#rule-sources), [operations.md](operations.md#taxii-collections), [operations.md](operations.md#rule-matching) |
| Suricata | Alerts from an optional Suricata sidecar's EVE file, with the operator's own ruleset | [operations.md](operations.md#suricata-alerts) |
