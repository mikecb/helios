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
| `detections` | Case that is open | Horae, as signals; Nomos, as items beside findings |
| `referrals` | Case Helios asks about | Horae, as a question to weigh |
| `usage` | Account, what it did, and what to | Nomos, as what a grant was used for and when last |
| `requests` | Thing a case asks to have contained | Nomos, as something to do; a product's control plane, for its own accounts |
| `agent-work` | Run of one of Helios's own agents, and change a run made or proposed | Nobody yet: each service's operator role, when there is one |

DESIGN 13.2 names three more: `interactions`, `coverage` and `counts`. None is
served yet: asking for one is a 404 that names the seven there are.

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
it as everything else does, and no reader may read one feed and not another.
Where Helios is told who reads which datasets, the feeds are read with its own
token and not with a person's: they hold what every dataset's events came to.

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
  and asks for what came after. One sequence runs through every feed, so a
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
- **Upsert and retire.** A record's newer line replaces its older one. A line
  whose `op` is `retire` says the record is over, and carries it as it last
  was: a reader that held it lets it go. `detections`, `referrals` and
  `requests` retire.
  A retired record stays in the snapshot, as its retire line, for the thirty
  days below.
- **What is over leaves the snapshot after thirty days.** Events and hours do
  not change once they are over, so, as Nomos does for its
  `inventory-changes`, a record of `events` or `series` whose newest line is
  over thirty days old has left the snapshot, and so has a retire line that
  old. A record of `detections`, `referrals`, `usage` or `requests` that has not been
  retired says what is still so, and stays however old its line is. The
  changes keep every line for ever.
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

## `detections`

One record for each case that is open (README, "Alerts and cases").

```json
{"feed": "detections", "v": 1, "cursor": "2210", "op": "upsert",
 "recorded_at": "2026-12-30T02:14:09.120000Z",
 "effective_at": "2026-12-30T02:14:09.118204Z",
 "key": {"case": 1},
 "record": {"case": 1, "opened_at": "2026-12-30T02:14:09.118204Z",
            "entities": ["address:198.51.100.7", "host:bastion-2", "user:root"],
            "systems": [],
            "detections": ["sshd/password_guessed_then_login", "sshd/root_login_accepted"],
            "techniques": ["T1078", "T1110.001"],
            "severity_id": 4, "severity": "High",
            "requests": [{"request": 4, "action": "suspend", "target": "user:root"}]}}
```

| Field | |
|---|---|
| `entities` | The entities its alerts are on, each as `kind:name`. One named `ring:7` is a ring Helios found: a set of entities, which `GET /v1/rings/7` gives. It is Helios's own and means nothing to Nomos |
| `systems` | The Nomos systems those entities are in, by id, where Helios can say: so far only for an interface whose hardware address Nomos publishes |
| `detections`, `techniques` | Every detection that has a part in its alerts, and the ATT&CK techniques they name |
| `severity_id`, `severity` | The most severe of those detections |
| `requests` | What is asked to be contained because of it and still stands: each by its number in `requests`, with the action and the thing. For a system that reads cases and owns what Nomos does not |

A line is written when a case opens and when any of those change: an alert
joins it, a new detection has a part, or something is asked for or taken back. Scores are not published, since they
change with every signal. A case that is disposed of, or that becomes part of
another, is retired; the case it became part of has a line of its own. What it
was said to be is not published here: `counts` is for that.

DESIGN 13.2 says one per open alert or case. A case's alerts are its entities,
so there is one line a case.

## `referrals`

One record for each case Helios asks Horae about (DESIGN 13.3; README,
"Asking Horae"). A referral points at what Horae already reads in `events`,
`series` and `detections`; it carries no events.

```json
{"feed": "referrals", "v": 1, "cursor": "2304", "op": "upsert",
 "recorded_at": "2026-12-30T03:02:11.004512Z",
 "effective_at": "2026-12-30T03:02:11.004512Z",
 "key": {"referral": 3},
 "record": {"referral": 3, "case": 7, "opened_at": "2026-12-30T03:02:11.004512Z",
            "asked_by": "helios", "why": "only_conditions", "question": null,
            "entities": ["host:web-1"], "systems": [],
            "from": "2026-12-30T00:00:00.000000Z", "to": "2026-12-30T03:00:00.000000Z",
            "conditions": [{"detection": "sshd/failed_logins_departed",
                            "title": "A host's failed logins left what is usual",
                            "severity_id": 3, "severity": "Medium", "signals": 2,
                            "first": "2026-12-30T00:00:00.000000Z",
                            "last": "2026-12-30T03:00:00.000000Z"}],
            "actions": [],
            "candidates": [{"event": "5b1c9a7e2f0d4c11", "derivation": "deploy/rollout",
                            "start": "2026-12-29T23:41:07.000000Z"}]}}
```

| Field | |
|---|---|
| `case` | The case, as in `detections` |
| `asked_by` | `helios`, or whoever asked: a person by the name they gave, or an agent (`agent:triage`) |
| `why` | `only_conditions`: every signal in the case says a condition and none what anybody did. `asked`: somebody asked |
| `question` | What whoever asked wants to know, in their words. Null where Helios asked |
| `entities`, `systems` | As in `detections` |
| `from`, `to` | The first and the last of the signals its alerts are of |
| `conditions` | The detections in the case that find a condition: each with its title, severity, how many signals, and the first and last |
| `actions` | The same for those that find something somebody did. Empty in a case that is `only_conditions` when it was referred; a referral is kept, and says so here, if one joins later |
| `candidates` | Up to twenty records of `events` that might account for it: those that began from an hour before `from` to `to` and whose key holds the name of one of the entities. By their `uid`, the newest first |

A line is written when a case is referred and whenever what the record says
changes. A referral is retired when its case is disposed of or becomes part
of another, and when it is given up: only so many are open at once (twenty
unless Helios was started with `--most-referrals`), and a new one past that
takes the place of the oldest. `candidates` is what was published when the
line was written; it is not revisited until something else in the record
changes.

**What Helios expects back.** DESIGN 13.3 has Horae publish a `hypotheses`
feed keyed by `referral`: possibilities, each with a probability and its
evidence, and the share given to none of them. Horae does not publish it, and
Helios does not read it. Nothing changes in a case for having been referred.

## `requests`

One record for each thing a case asks to have contained (DESIGN 13.4; README,
"Asking for something to be contained"). Helios does none of it. It asks
whoever owns the thing, and this is where it asks.

```json
{"feed": "requests", "v": 1, "cursor": "2317", "op": "upsert",
 "recorded_at": "2026-12-30T02:20:41.310077Z",
 "effective_at": "2026-12-30T02:20:41.310077Z",
 "key": {"request": 4},
 "record": {"request": 4, "action": "suspend",
            "target": {"entity": "user:root", "kind": "user", "name": "root",
                       "meant": null, "nomos": null, "in_case": true},
            "asked_at": "2026-12-30T02:20:41.310077Z", "asked_by": "ada",
            "note": "nobody logs in as root here",
            "case": {"case": 1, "opened_at": "2026-12-30T02:14:09.118204Z",
                     "entities": ["address:198.51.100.7", "host:bastion-2", "user:root"],
                     "systems": [],
                     "detections": ["sshd/password_guessed_then_login", "sshd/root_login_accepted"],
                     "techniques": ["T1078", "T1110.001"],
                     "severity_id": 4, "severity": "High"}}}
```

| Field | |
|---|---|
| `action` | `end_sessions` (end what it has open now) or `suspend` (stop it being used until someone says otherwise), of a `user`, a `key` or a `service`; `isolate` (hold it off the network), of a `host`, an `interface` or an `address`; `block` (refuse it at the edge), of an `address` or a `domain` |
| `target.entity`, `kind`, `name` | The thing, as Helios names it |
| `target.meant` | What the name meant when it was asked, where that is something else: the interface an address was bound to. Null otherwise |
| `target.nomos` | What Nomos says the thing is, where Helios can tell: its item, label and systems. So far only for an interface whose hardware address Nomos publishes |
| `target.in_case` | Whether the case is about the thing, or it was asked of something else because of the case |
| `asked_by`, `note` | Who asked, by the name they gave, and why, in their words. Text a person typed: to be shown, and not acted on |
| `case` | The case that is the reason, as its record in `detections` is, without its list of requests. What a reader judges by: whether a case this severe, found by these detections, is one it has been told to act on at once |

A line is written when something is asked for, and again when its case's
record changes (an alert joins, a new detection has a part), since a case that
has grown may now be one to act on at once. A request is retired when a person
withdraws it, and when its case is disposed of as `benign` or `expected`; the
retiring line carries `withdrawn_at`, `withdrawn_by` and `withdrawn_because`
(`case_benign`, `case_expected`, or what the person said), and means that what
was done should be undone. A request whose case was `true` stands after the
case is closed. Requests of a case that becomes part of another go with it.

**The nudge.** Where Helios is started with `--nudge <url>`, it sends a `POST`
there with the body `{"read": "requests"}` whenever a line is written here.
It carries nothing else, is not signed, and is not sent again: it says only
that now is a good time to read. The feed is the record.

**What Helios expects back.** DESIGN 13.4 has Nomos decide and say what it
did. Nothing reads this feed yet and no answer is read: Helios watches what
the thing does afterwards, in its own graph, and shows that with the request.

## `agent-work`

What Helios's own agents did, and what became of it (DESIGN 12.7), in the
shape every system beside Helios publishes its agents' work in: Pallas's
[AGENTS-CONVENTION.md](https://github.com/mikecb/pallas/blob/main/AGENTS-CONVENTION.md),
section 3. One record for each run, and one for each change a run made or
proposed. The key is the record's `kind` and `id`.

```json
{"feed":"agent-work","v":1,"cursor":"412","op":"upsert",
 "recorded_at":"2027-01-01T10:02:00Z","effective_at":"2027-01-01T10:02:00Z",
 "key":{"kind":"job","id":"a000007"},
 "record":{"kind":"job","id":"a000007","role":"schema","state":"completed",
  "backend":"claude-api","model":"claude-opus-5-6","prompt":"sha256:5f0c…",
  "queued_at":"2027-01-01T10:00:00Z","started_at":"2027-01-01T10:00:05Z",
  "ended_at":"2027-01-01T10:02:00Z",
  "usage":{"requests":4,"input_tokens":18230,"output_tokens":2110,
   "cache_read_input_tokens":90412,"cache_creation_input_tokens":15102},
  "cost_usd":null}}
{"feed":"agent-work","v":1,"cursor":"431","op":"upsert",
 "recorded_at":"2027-01-01T11:40:00Z","effective_at":"2027-01-01T11:40:00Z",
 "key":{"kind":"change","id":"p000012"},
 "record":{"kind":"change","id":"p000012","role":"schema","job":"a000007",
  "change":"mapping","tier":"proposal","state":"accepted",
  "opened_at":"2027-01-01T10:01:30Z","decided_at":"2027-01-01T11:40:00Z",
  "decided_by":"person","undone":null}}
```

**A run** (`kind: job`). `state` is `running` from when the run is started,
then `completed` where the model finished and `failed` where it did not or
Helios stopped while it ran. Helios has no `queued`: `queued_at` is when the
run was started and `started_at` is when its turn came and the model was
first asked, since runs go one at a time. `model` is the model that answered
last, `prompt` is a digest of the role's words and the names of its tools,
and `usage` is what the Messages API counted. `cost_usd` is null: the API
does not say it.

**A change** (`kind: change`) is one of two things.

| What | `id` | `change` | `tier`, `state`, `decided_by` |
|---|---|---|---|
| A proposal the run made | The proposal's | `mapping`, `source` or `detection` | Waiting: `proposal`, `open`. Accepted by a person: `proposal`, `accepted`, `person`. Applied by Helios without waiting: `auto`, `applied`, `service`. Rejected by a person: `proposal`, `rejected`, `person`. Refused by Helios's own trial: `proposal`, `rejected`, `service`. Replaced by its proposer's next: `proposal`, `withdrawn`, `agent` |
| A case the triage role assessed or referred | The run's id, a dot, and the step | `assess_case` or `refer_case` | `auto`, `applied`, `service`. Its times are null: when in a run a step was taken is not kept |

`undone` is always null. Helios does not keep whether something applied was
later taken back.

**Nothing anybody wrote.** A record holds ids, fixed words, times, counts
and a digest. A run's task and last words, a proposal's rationale, the note
of whoever decided, and who they were, are not in it. They are in the run
and the proposal, for whoever may read those.

**When it is written.** When a run starts and when it ends, when a person
decides a proposal, and every fifteen minutes with the look for work. A
record leaves the snapshot thirty days after its last line, as an event
does. Where Helios runs without agents the feed is there and empty.

## `usage`

One record for each account, what it did, and what it did it to: the day it
last did, and no more (DESIGN 13.2; Nomos 6.8).

```json
{"feed": "usage", "v": 1, "cursor": "2291", "op": "upsert",
 "recorded_at": "2026-12-30T02:16:00.412207Z",
 "effective_at": "2026-12-30T00:00:00.000000Z",
 "key": {"principal": "user:root", "did": "authenticated_to", "on": "host:bastion-2"},
 "record": {"principal": "user:root", "did": "authenticated_to", "on": "host:bastion-2",
            "used": "2026-12-30", "refused": "2026-12-29", "unknown": null}}
```

| Field | |
|---|---|
| `principal` | The account, as `kind:name`: a `user`, a `key` or a `service` |
| `did` | What it did: an interaction's predicate (packs/README, "Interactions") |
| `on` | What to, as `kind:name` |
| `used` | The day it last did and it worked |
| `refused` | The day it last tried and it failed or was denied. That is not use, and is kept apart |
| `unknown` | The day it last did with nothing saying how it went |

It is made from the edges of the graph: each edge whose subject is an account
says that account did that on the day the edge was last seen. A line is
written when a day moves forward, so at most three a day for each record.
`effective_at` is the newest of the days.

What it leaves out is on purpose, and is Nomos's rule for usage: no time of
day, no counts, no address. An edge from an address or to one is not
published. The accounts are named, which is personal data where they are
people's; the feed is behind the token like the rest.

What Nomos asks for and this does not have: the permission exercised, in the
provider's own words (`s3:GetObject`), and the grant it was exercised under.
Helios has the predicate an interaction was given, out of seven, and does not
know grants. Matching a principal and what it did to a grant is Nomos's.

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
- **No reader has read these but the tests.** `crates/helios/tests/feeds.rs`
  reads as the convention says a reader does: a snapshot, the changes after its
  cursor, and the two together equal to the later snapshot.
  `crates/helios/tests/cases.rs` reads `detections` through a case's opening
  and closing, a referral through its asking and its end, and `usage` after a
  login. Horae does not yet read them, and Nomos does not yet read `usage`:
  each is a change to the other system.
- **`usage` asks its own record back for every edge.** A line is written from
  what the record last said, so each edge of an account is one read of
  `feeds.sqlite`. That is fine for thousands of edges a minute and will need
  holding in memory past that.
