# Feeds

What Helios publishes for the systems beside it: Horae (root cause), Nomos
(inventory and posture), Pallas (policy) and Aletheia (risk). Back to the
[README](README.md); the design is [DESIGN 13.2](DESIGN.md).

Those systems never call each other. Each publishes feeds in one shape, set out
in Pallas's
[FEED-CONVENTION.md](https://github.com/mikecb/pallas/blob/main/FEED-CONVENTION.md),
and a reader pulls on its own schedule. Helios publishes in that shape, so a
reader written for one of them reads Helios. A feed endpoint accepts nothing:
whatever another system wants changed in Helios is asked of a person, in Helios.

## The feeds

| Feed | One record per | Reader |
|---|---|---|
| `events` | Derived event of a derivation that says `publish: true` | Horae, as the things that happened before an anomaly |
| `series` | Hour of a series: what a dataset received, or what one key of a published rate did | Horae, to see what moved together. Not to detect on |

DESIGN 13.2 names six more. `detections` and `referrals` wait for alerts and
cases, `usage` and `interactions` for the graph, `coverage` and `counts` for
their readers. None is served yet: asking for one is a 404 that names the two
there are.

## The endpoints

```
GET /feeds/v1/{feed}/snapshot               the newest line of every record, then a trailer
GET /feeds/v1/{feed}/snapshot?as_of=TIME    the same, as it was at that time
GET /feeds/v1/{feed}/changes?after=CURSOR[&limit=N]
                                            the lines after that cursor, in order, at
                                            most N (default and most 10,000), then a trailer
```

Each answers JSON Lines (`application/x-ndjson`). There are no other
parameters: an unknown one, one given twice, a missing `after` or a `limit`
outside 1 to 10,000 is refused with 400. `as_of` is a date or an ISO time (UTC
if no zone is given, and a date alone is its first instant), in recorded time:
what Helios had published by then. Where Helios has a token, the feeds ask for
it as everything else does; there is one token, and no reader that may read
one feed and not another.

```bash
curl -H "Authorization: Bearer $HELIOS_TOKEN" http://127.0.0.1:8760/feeds/v1/events/snapshot
```

## The line

```json
{"feed": "events", "v": 1, "cursor": "1834", "op": "upsert",
 "recorded_at": "2026-12-31T04:10:31.204118Z", "effective_at": "2026-12-31T04:10:00.000000Z",
 "key": {"uid": "0d3f6c0e8a514b7f"},
 "record": {"uid": "0d3f6c0e8a514b7f", "derivation": "sshd/session", "...": "..."}}
```

- **Cursor.** A number, given in order. A reader keeps the last one it processed
  and asks for what came after. One sequence runs through both feeds, so a
  cursor from one can be given to the other.
- **Repeatable.** Lines are never rewritten. Asking again from an old cursor
  returns the same lines.
- **No gap.** A snapshot ends with a trailer,
  `{"feed": "events", "v": 1, "trailer": true, "cursor": "1834", "count": 9, "more": false}`,
  naming the cursor it is consistent with. Take a snapshot, then follow changes
  from there. An empty Helios answers cursor `"0"`.
- **Paged.** A page of changes ends with a trailer too: its `cursor` is the
  last line's (or `after`, where there were none), and `more: true` means ask
  again from it. A response without its trailer was cut short.
- **Absent is said.** Every field is on every line. A value Helios does not
  have is `null`.
- **Upserts only, so far.** A record's newer line replaces its older one.
  Nothing in these two feeds ends, so nothing is retired.
- **The snapshot is thirty days.** Events and hours do not change once they are
  over, so, as Nomos does for its `inventory-changes`, a record whose newest
  line is over thirty days old has left the snapshot. The changes keep every
  line for ever.
- **Version.** `v` is 1. Fields may be added; none is repurposed or removed
  within a version.

The lines are kept in `feeds.sqlite` in the data directory.

## `events`

A derivation publishes what it makes by saying so:

```yaml
kind: span
dataset: sshd.session
publish: true
```

The `sshd` pack publishes two: `sshd/session`, and `sshd/failures_departed`, a
host whose failed logins left what is usual for it. What a pack publishes is
its author's judgement of what another system would want to know happened;
counts that are only matter for a rule are not.

The key is `{"uid": ...}`, the event's `metadata.uid`. Something told of while
it is open and again when it ends is two lines of one key, the second with
what it came to.

| Field | Is |
|---|---|
| `uid` | The event's id, the same through every telling of it |
| `derivation`, `version`, `title` | The derivation, as `<pack>/<name>`; the hash of its text; its title |
| `dataset` | Where the event is kept, to ask Helios for the whole of it |
| `kind` | `aggregate`, `span`, `state_change`, `sequence` or `fusion` |
| `outcome` | How it came about, where its kind has outcomes: `ended`, `quiet`, `appeared`, `silent`, `above`, `below` and so on |
| `class_uid`, `activity_id`, `severity_id`, `status_id` | OCSF's, as the derivation set them |
| `message` | What the derivation wrote of it |
| `start`, `end` | When what it tells of began and ended. `end` is null while it is open |
| `count` | How many events it was made from |
| `open`, `revision` | Whether it is still going on, and which telling this is |
| `key` | What it is about: the derivation's key, by name |
| `entities`, `system` | Null. Helios does not yet bind what it sees to entities or to Nomos's systems (DESIGN 7) |

`effective_at` is `start`.

## `series`

The key is `{"series": ..., "start": ...}`: one line for each stretch of each
series.

| Field | Is |
|---|---|
| `series` | `dataset:<dataset>`, or `rate:<derivation>:<key>` |
| `kind` | `dataset` or `rate` |
| `name` | The dataset, or the derivation |
| `of` | For a rate, the key it is the rate of, by name. Null for a dataset |
| `start`, `end` | The stretch: an hour, or for a rate counted over longer than an hour, one bucket |
| `count` | Records received, or events counted |
| `usual`, `spread` | For a rate, what was expected of the stretch and the spread it was judged by. Null while the key is being learnt, and for a dataset |

A **dataset**'s series is what Helios received for it in each whole hour, by
the time of receipt, every source together. It is published once the hour is
over, and published again if the count has changed since (records still
waiting in the log when the hour ended). The hours Helios was not running for
are not published: no line is not the same as nothing received.

A **rate**'s series is what each key of a published `change: departed`
derivation did (packs/README, "A rate that departed"). Buckets shorter than an
hour are summed into the hour they began in, and the hour is published once a
bucket of the next has been judged, so about an hour and the derivation's
`wait` behind. Buckets Helios was not listening for are in no line.

DESIGN 13.2 also names rates per entity class and per log template. Helios has
neither entities nor templates yet.

## What to know

- **At least once, published once.** After a crash the log is given again and
  what was told of is told of again (DESIGN 6.6). A line that says what its
  key's newest line says is not written, and neither is an earlier telling of
  an event than the newest published. So a reader sees each telling once.
- **A line may be published before its event can be queried.** Lines are
  written as events are made; the tables are committed at the next flush.
- **A failure to publish loses the line.** It is logged, counted in
  `feed_failures` of `GET /v1/stats`, and stops nothing. The event is still in
  its table.
- **A snapshot is built whole in memory.** Thirty days of a busy feed is a
  large answer. Follow the changes instead.
- **No reader has read these but the test.** `crates/helios/tests/feeds.rs`
  reads as the convention says a reader does: a snapshot, the changes after its
  cursor, and the two together equal to the later snapshot. Horae does not yet
  read them: that is a change to Horae.
