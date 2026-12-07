# Field statistics

One sensor on the public internet logged this over 19 days. The operator's own test traffic and
duplicate export lines are left out.

The summary is in the main [README](../../README.md).

## Totals

| | |
|---|---|
| Events | 760,710 |
| Connections | 259,106 |
| Source addresses | 4,255, from 950 networks in 124 countries |
| First hostile action | 16 minutes after the first event |
| Login attempts | 60,355, with 6,263 distinct usernames and 19,197 distinct passwords |
| SSH and Telnet sessions that ran commands | 4,858; 668 of them tried to download a file |

## Events per day

Days are UTC calendar days. The first and last days of the period are partial and are left out
of the daily figures; the 19 full days are numbered Day 1 to Day 19.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="charts/events-per-day-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="charts/events-per-day-light.svg">
  <img alt="Events per full day over 19 full days ranged from 8,442 to 112,440. SIP made 70.1% of them." src="charts/events-per-day-light.svg">
</picture>

Events per full day ranged from 8,442 to 112,440.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="charts/addresses-per-day-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="charts/addresses-per-day-light.svg">
  <img alt="Distinct source addresses per full day over 19 full days ranged from 235 to 438." src="charts/addresses-per-day-light.svg">
</picture>

Distinct source addresses per full day ranged from 235 to 438.

| Day | Events | Connections | Source addresses |
|---|---|---|---|
| 1 | 23,133 | 11,397 | 257 |
| 2 | 81,728 | 36,515 | 269 |
| 3 | 25,487 | 6,728 | 276 |
| 4 | 39,522 | 10,730 | 287 |
| 5 | 60,435 | 20,588 | 321 |
| 6 | 32,468 | 8,516 | 260 |
| 7 | 57,764 | 10,939 | 308 |
| 8 | 112,440 | 38,273 | 246 |
| 9 | 56,866 | 22,598 | 290 |
| 10 | 84,070 | 46,888 | 271 |
| 11 | 38,837 | 9,832 | 304 |
| 12 | 11,554 | 2,009 | 253 |
| 13 | 22,133 | 3,218 | 286 |
| 14 | 25,390 | 4,477 | 315 |
| 15 | 38,408 | 12,708 | 270 |
| 16 | 17,378 | 6,214 | 294 |
| 17 | 13,569 | 2,465 | 438 |
| 18 | 8,442 | 1,995 | 235 |
| 19 | 10,104 | 2,556 | 247 |

Events per full day by protocol:

| Day | SIP | Telnet | HTTP | MySQL | SSH | Other |
|---|---|---|---|---|---|---|
| 1 | 20,804 | 1,427 | 412 | 166 | 222 | 102 |
| 2 | 76,718 | 3,635 | 718 | 222 | 282 | 153 |
| 3 | 19,076 | 5,116 | 634 | 161 | 282 | 218 |
| 4 | 35,192 | 2,822 | 753 | 169 | 307 | 279 |
| 5 | 55,611 | 3,921 | 449 | 160 | 141 | 153 |
| 6 | 27,036 | 4,497 | 378 | 159 | 192 | 206 |
| 7 | 25,546 | 6,075 | 25,283 | 314 | 405 | 141 |
| 8 | 59,186 | 5,615 | 46,598 | 168 | 706 | 167 |
| 9 | 49,323 | 4,643 | 1,857 | 235 | 712 | 96 |
| 10 | 77,883 | 3,927 | 366 | 252 | 1,376 | 266 |
| 11 | 27,555 | 8,675 | 913 | 191 | 1,320 | 183 |
| 12 | 3,496 | 5,093 | 317 | 1,056 | 1,486 | 106 |
| 13 | 12,163 | 6,207 | 437 | 1,546 | 1,645 | 135 |
| 14 | 13,857 | 5,730 | 624 | 2,474 | 2,392 | 313 |
| 15 | 15,667 | 8,245 | 387 | 11,844 | 2,115 | 150 |
| 16 | 7,103 | 5,715 | 509 | 1,620 | 2,292 | 139 |
| 17 | 1,912 | 6,168 | 1,835 | 1,278 | 2,228 | 148 |
| 18 | 1,868 | 2,612 | 1,140 | 1,249 | 1,467 | 106 |
| 19 | 2,830 | 2,722 | 303 | 2,262 | 1,810 | 177 |

## Protocols

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="charts/protocols-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="charts/protocols-light.svg">
  <img alt="SIP made 533,146 of 760,710 events; Telnet came from the most source addresses, 1,517." src="charts/protocols-light.svg">
</picture>

| Protocol | Events | Connections | Source addresses |
|---|---|---|---|
| SIP | 533,146 | 215,806 | 601 |
| Telnet | 93,159 | 13,027 | 1,517 |
| HTTP | 84,010 | 13,505 | 1,179 |
| MySQL | 25,543 | 7,748 | 287 |
| SSH | 21,546 | 8,034 | 817 |
| S3 | 1,816 | 610 | 272 |
| FTP | 1,490 | 376 | 214 |

Time from the sensor's first event to each protocol's first login attempt and first hostile
action:

| Protocol | First login attempt | First hostile action |
|---|---|---|
| SIP | 15 minutes | 25 minutes |
| Telnet | 56 minutes | 56 minutes |
| HTTP | 2 days | 16 minutes |
| MySQL | 8 hours | 20 hours |
| SSH | 1 minute | 22 hours |
| S3 | none seen | 3 days |
| FTP | 1 minute | none seen |

## Activity

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="charts/activity-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="charts/activity-light.svg">
  <img alt="69.7% of source addresses count under reconnaissance only; toll fraud makes 40.3% of events." src="charts/activity-light.svg">
</picture>

Each address counted once under the most serious thing it did:

| Activity | Source addresses | Share | Events | Share of events |
|---|---|---|---|---|
| Inventory and reconnaissance only | 2,966 | 69.7% | 117,086 | 15.4% |
| Hands-on activity (shell commands, SQL statements, uploads) | 602 | 14.1% | 54,905 | 7.2% |
| Credential guessing | 445 | 10.5% | 146,436 | 19.3% |
| Toll fraud (SIP calls to dialed numbers) | 98 | 2.3% | 306,064 | 40.3% |
| Exploit attempts aimed at other software | 77 | 1.8% | 285 | <0.1% |
| Hunting for secrets and configuration files | 56 | 1.3% | 486 | 0.1% |
| Other flagged events | 11 | 0.3% | 17 | <0.1% |

Connection open, close, limit, and error lines make 17.7% of events and have no address row.

- The largest single activity by volume is toll fraud: 306,064 events, 40.3% of visitor events,
  from 98 addresses.

## Concentration

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="charts/concentration-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="charts/concentration-light.svg">
  <img alt="The busiest address sent 13.8% of events, the next 9 addresses sent 60.0%, the rest of the busiest 1% (33) sent 13.9%, and all other addresses (4,212) sent 12.3%." src="charts/concentration-light.svg">
</picture>

| Addresses | Count | Share of events |
|---|---|---|
| Busiest address | 1 | 13.8% |
| Next 9 addresses | 9 | 60.0% |
| Rest of the busiest 1% | 33 | 13.9% |
| All other addresses | 4,212 | 12.3% |

- The busiest 1% of addresses (43) sent 87.7% of events.
- 86.9% of addresses (3,698) appeared on one day only.
- 40.8% of addresses (1,738) made one connection.
- The median address sent 5 events; the 90th percentile sent 45.

## Login attempts

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="charts/login-attempts-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="charts/login-attempts-light.svg">
  <img alt="SIP drew 25,407 of 60,355 login attempts." src="charts/login-attempts-light.svg">
</picture>

| Protocol | Login attempts |
|---|---|
| SIP | 25,407 |
| HTTP | 17,545 |
| Telnet | 15,291 |
| MySQL | 1,988 |
| SSH | 99 |
| FTP | 25 |

The 60,355 login attempts used 6,263 distinct usernames and 19,197 distinct passwords.

Of the 196 sources that guessed credentials at volume, 33 (16.8%) did so at a near-constant
interval.

One SSH client string, `SSH-2.0-libssh-0.2`, made 3,792 of the 8,034 SSH connections.

## Method

- Events are the sensor's exported event lines, after duplicate lines and the operator's own
  test traffic are removed. Shares of events by activity are taken over visitor events, which
  leave out the sensor's own output lines.
- A connection is one SSH session or one listener connection.
- A source address is one exact address. IPv6 addresses are not grouped by prefix, and counts
  by address treat each address as one source.
- Each visitor event gets the first activity that matches, in this order: toll fraud, mail
  relay, hands-on activity, exploit attempts, secret hunting, credential guessing, other
  flagged events, reconnaissance, and connection lines (open, close, limits, and errors). An
  address counts under the highest activity among its events; an address with only connection
  lines counts as reconnaissance. An activity with no events has no row in the table.
- Login attempt times from each address are split into runs at pauses longer than 10 minutes.
  An address guesses at a near-constant interval when a run of at least 10 attempts has gaps
  whose coefficient of variation is under 0.1.
- Days are UTC calendar days.
