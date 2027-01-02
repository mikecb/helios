# Helios

[![CI](https://github.com/mikecb/helios/actions/workflows/ci.yml/badge.svg)](https://github.com/mikecb/helios/actions/workflows/ci.yml)

A security event platform in Rust: it takes in every log an estate produces, keeps
it in an open format, turns it into events in one schema, derives from those the larger things that
happened, folds them into a graph of who did what to what over time, and runs rules
and models over all of it.

It sits below [Horae](https://github.com/mikecb/horae), which explains and projects,
and beside [Nomos](https://github.com/mikecb/nomos), which says what exists and what
is permitted.

The design is in [DESIGN.md](DESIGN.md). Of its nine steps the first two are
built, a single-node log store and events, and the third is under way: Sigma
rules are read and tested against a pack's records, and are not yet run on what
arrives.

## What runs today

Records come in over HTTP and syslog, are written to a write-ahead log before they
are acknowledged, and can be queried with SQL within a fraction of a second. A
record whose dataset has a mapping becomes an [OCSF](https://schema.ocsf.io) event
in a table of that dataset's own; the rest are kept as they came. About once a
minute everything is committed to Apache Iceberg tables of Parquet files, on local
disk or in S3, with a SQLite catalog beside them or one in PostgreSQL, and the small
files of each hour are merged once the hour has settled. A search for one value in a column a pack has
named opens only the files that could hold it. Agents can read all of it and
propose mappings, and Helios can run two of its own. Rules a person has turned
on run on events as they arrive and write what they find to a table of signals.
An event that names an address, a domain or a hash somebody has said is bad
makes a signal too, and when Helios is told of one, what it already has is
searched for it.
A pack's derivations make events of their own from groups of those: eight failed
logins under eight names are one event. Two [feeds](FEEDS.md) publish what
happened and what moved for the systems beside Helios. A pack's interactions
make edges of events, who did what to what and how it went, and Helios answers
from them what an entity touched and what touched it. A pack's bindings say what
a name meant and when, the interface an address was lent to, and an edge is of
what its names meant when it happened. A signal lands on the entities its event
names; what the signals on an entity add up to opens an alert, alerts whose
entities are tied join one case, and a person says what the case was. A walk
follows edges in the order they happened, and a pack's patterns, in Rego, say
what to make of an edge and the graph around it. Helios says what two accounts
share, how each acts and who acts like it, and finds rings of accounts tied by
those; signals on a ring's members add up on the ring, and a pattern can be
asked by the clock, of every account or every ring, over months. A pack's
models learn from what is stored what is usual and say who does otherwise,
each beside the simplest thing that could be done in its place, and the first
learns the order accounts do things in. Logs sent long after they happened
are too late for all of that as they arrive, and their history is taken in
afterwards. Where Helios
is told who people are, a case about somebody is read by those it is assigned
to and never by whoever it names, a dataset is read by those its rule names,
and what anybody asks is kept.

```bash
cargo build --release
```

```bash
./target/release/helios serve --data-dir ./data --packs ./packs --syslog-udp 127.0.0.1:5514 --syslog-tcp 127.0.0.1:5514
```

Send it something, one JSON object to a line, into a dataset you name:

```bash
curl -sS --data-binary @events.jsonl 'http://127.0.0.1:8760/v1/ingest/okta'
```

```bash
logger --server 127.0.0.1 --port 5514 --udp --tag sshd 'Failed password for root from 203.0.113.9 port 4242 ssh2'
```

And ask. What `okta` sent is records, since nothing here has a mapping for it; what
sshd wrote is events:

```bash
./target/release/helios query "SELECT time, dataset, json_get(raw, 'actor.name') AS who FROM records WHERE raw LIKE '%FAILURE%' ORDER BY time DESC LIMIT 20"
```

```bash
./target/release/helios query "SELECT time, \"user\".name, src_endpoint.ip FROM sshd WHERE status_id = 2 ORDER BY time DESC LIMIT 20"
```

### In

| Route | Takes |
|---|---|
| `POST /v1/ingest/{dataset}` | JSON Lines. `?format=text` for free text, `?source=` to name the sender |
| `POST /services/collector/event` | Splunk HTTP Event Collector events, which most shippers can send. The dataset is the event's `index`, else its `sourcetype`, else `hec` |
| `POST /v1/logs`, and gRPC `LogsService/Export` | OpenTelemetry logs (OTLP), on the same port: over HTTP as protobuf or JSON, over gRPC, gzip or not. The dataset is the resource's `helios.dataset` attribute, else `otlp` |
| syslog, UDP and TCP | RFC 5424 and RFC 3164; over TCP, newline-ended or octet-counted |

An OpenTelemetry Collector sends to Helios with its `otlp` or `otlphttp` exporter
and nothing else. Each log record becomes one record, as JSON, with the resource
and scope it came under written into it, so a mapping reads
`.record.attributes`, `.record.body` and `.record.resource.attributes` like any
other JSON. Metrics and traces are not taken.

A `200` means the records are on disk. When Helios cannot keep up it answers `429`
and the sender should try again; over TCP syslog it stops reading; over UDP, which
has no way to push back, it drops and counts the drop against the source. A record
that cannot be read as its format is kept anyway, with the reason beside it.

### Out

`POST /v1/query` takes one SQL statement (DataFusion's dialect) and returns JSON
Lines. Queries can only read. The tables:

| Table | |
|---|---|
| one for each dataset with a mapping, named for it (`sshd`) | Its events, with every OCSF attribute its mapping fills. `.` and `-` in a dataset's name are `_` in its table's |
| `events` | Every event from all of those, with the dataset and the columns every event has |
| `records` | The records of datasets with no mapping, as they came |
| `signals` | What detections found: see [Detections and signals](#detections-and-signals) |
| `detections` | The rules the packs hold, and whether each runs |

Every event has these columns, and `events` has these and `dataset`:

| Column | |
|---|---|
| `time` | When it happened, by the record's own account; when it was received, if the record does not say or says something more than 400 days old or a day ahead |
| `class_uid`, `class_name`, `category_uid`, `category_name` | What kind of event it is, in OCSF's terms |
| `activity_id`, `activity_name`, `type_uid`, `type_name`, `severity_id`, `severity` | What happened, and how much it matters |
| `raw_data` | The record as received |
| `unmapped` | Whatever of the record its mapping did not take, as JSON |
| `metadata.logged_time`, `metadata.log_source`, `metadata.log_format` | When Helios received it, from whom, and how it was read |
| `metadata.debug` | Anything that went wrong on the way. Null for an event that came through cleanly |
| `metadata.version` | The version of OCSF the event is in |

A dataset's own table has these and what its mapping fills: `user.name`,
`src_endpoint.ip`, `status_id` and so on for `sshd`. `user` is a word SQL keeps, so
it is written in quotes wherever it comes: `"user".name`, `actor."user".uid`.

`records` has:

| Column | |
|---|---|
| `time` | As above |
| `received_at` | When Helios received it |
| `dataset`, `source`, `format` | Where it was put, who sent it, and `json`, `syslog` or `text` |
| `raw` | The record as received |
| `fields` | What the syslog parser found (host, app, severity, message and so on), as JSON. Null for a JSON record, whose `raw` already is one |
| `error` | Why the record could not be read, or why its own time was not used |
| `raw_bytes` | The exact bytes, only where they were not UTF-8 |

`json_get(text, 'a.b.0.c')` reaches into `raw`, `fields` or `unmapped`.
`GET /v1/stats` reports what was received, refused, buffered and flushed, and for
each mapped dataset how many records its mapping made events of and how many it
could not.

### Finding one value

A log store is mostly asked for needles: one address, one user, one request id,
among months of rows. A pack names the columns such searches are made on
(`index = ["user.name", "src_endpoint.ip"]`), and every data file written for that
dataset then carries Parquet's own bloom filter for each: about ten bits for every
distinct value, which answer "certainly not in this file" or "perhaps".

```sql
SELECT time, src_endpoint.ip FROM sshd WHERE "user".name = 'mallory'
```

For `=` and `IN` on such a column, Helios asks each file's filters before it opens
the file, and reads only those that say perhaps. Rows are still checked one by one
afterwards, so a filter can cost time and never an answer. Files written before a
column was named have no filter for it and are read as before; compaction writes
the filters of the files it makes. `index_files_asked` and `index_files_skipped` in
`/v1/stats` say how much is being saved. The filters are part of the Parquet file,
so any engine that reads Parquet can use them too.

### Finding a word

Most of what a log says is in no column: it is somewhere in the text of the
record. `has_word` searches there.

```sql
SELECT time, raw FROM records WHERE has_word(raw, '203.0.113.7')
SELECT time, "user".name FROM sshd WHERE has_word(raw_data, 'invalid user')
```

It finds text that begins and ends where words do, a word being a run of letters
and digits. `mallory` is found in `for mallory from` and in `user=Mallory`, and
not in `mallory2`; `10.0.0.7` is not found in `110.0.0.7` or `10.0.0.70`. Letters
match in either case.

Beside every data file Helios keeps a filter of the words in its records, and of
each two words joined by a single `.`, `-`, `_`, `:`, `@` or `/`, so that an
address or a host name is told from its parts, which every file has. A file is
opened only if its filter says every word and joined pair of the search could be
there. Nothing is named in a pack for this: the record as it came is always
covered (`raw` in `records`, `raw_data` in an event table).

`raw LIKE '%mallory%'` still works and still reads every row in the time range,
because it also asks for `mallory` inside longer words, which a filter of words
cannot answer. Use `has_word` when the thing sought is a whole name, address, id
or phrase, which is nearly always.

The filters are Puffin files, Iceberg's format for such things, under the table's
`index/` directory. A search reads 32 bytes of one for each word it asks about,
never the whole filter. They are Helios's own: another engine reading the table
does not see them and loses nothing but the speed. `word_files_asked` and
`word_files_skipped` in `/v1/stats` say how much is being saved.

### Who is being heard from

"No failed sign-ins last night" is a fact only if the machine that would have
reported them was being heard from. So Helios keeps, for every dataset and every
source that sends to it, when it was first and last heard, how much it sends, how
far behind its own clock its records arrive, which classes of event it produces,
and the longest it has been quiet. It is a table like the others, worked out when
read:

```sql
SELECT dataset, source, state, quiet_seconds, silent_after_seconds
FROM coverage WHERE state = 'silent'

SELECT source, records_last_day, usual_per_day, lag_seconds
FROM coverage WHERE dataset = 'sshd' AND class_uid = 3002
```

`GET /v1/coverage` gives the same rows without SQL. There is a row for each class
of event a source produces (`class_uid` is null for records kept as they came),
with what is known of the source as a whole repeated on each.

A source is `silent` when it has been quiet for twice the longest it was quiet in
the last fourteen days, and for ten minutes at the least. The rule is learned
from the source itself, because sources differ: a firewall that says nothing for
ten minutes is down, and a backup job that says nothing for a day is on time. A
source that is quiet every night is not silent every night; it is silent when a
night runs to two. A source heard for under an hour is `new` and not judged.
Helios looks every minute, logs a warning when a source goes silent, and counts
them in `/v1/stats` (`silent_sources`, of `coverage_sources`).

What a source is called is what the sender calls it: the host in a syslog line,
`?source=` over HTTP, the resource in OTLP. One not heard for thirty days is
forgotten. At most 50,000 are kept, since a sender chooses the name; past that,
new ones are counted together as `(others)`.

It is written to `coverage.json` in the data directory every minute and at a
clean stop, and reckoned from the times records were received, which the log
keeps. After a crash, records that had reached a table since the last write are
missing from the counts, a minute's worth at most; nothing else is.

### For agents

Everything above can be asked by an agent, over the
[Model Context Protocol](https://modelcontextprotocol.io) at `POST /mcp`, behind
the same token as the rest:

| Tool | What it gives |
|---|---|
| `list_datasets` | The datasets held, and the table each is queried by |
| `describe_table` | A table's columns by their paths, and the type of each |
| `query` | The rows of one SQL statement; 100 unless asked, 1,000 at most |
| `get_coverage` | Who is being heard from, and who has gone silent |
| `sample_records` | The newest records of a dataset, exactly as they arrived |
| `get_stats` | The counts of `/v1/stats` |
| `propose_mapping` | Proposes a mapping for a dataset, and gives what trying it found |
| `get_mapping` | The mapping a dataset goes by now: its manifest and its program |
| `propose_source` | Proposes what a source is and how much to expect of it |
| `list_detections`, `get_detection` | The rules there are to watch with, which are on, and which datasets nothing watches; one rule's text |
| `list_attacks`, `get_attack` | The planted attacks the packs hold, which detections see each, and the records one left |
| `replay_rule` | What a rule would have found in what is stored and in the planted attacks, without keeping anything. Replayed in place of a detection (`instead_of`), also what it would stop finding, and which cases a person said were true that touches |
| `propose_detection` | Proposes a rule with its cases, and gives what trying and replaying it found |
| `graph_neighbours`, `graph_between`, `graph_meant` | What an entity did and had done to it, whether one did something to another before, and what a name meant at a time |
| `graph_walk`, `graph_path` | What followed from an entity or how something came about, each step later than the last, and whether one entity could have reached another that way |
| `graph_shares` | What an entity shares that few share, such as an address only two accounts come from, and with whom |
| `graph_profile` | What an entity did over a time, summed up: how much, at what hours and on which days, what kinds of thing, and how much was refused |
| `graph_resembles` | Who an entity acts like beyond what its peers do, and who it takes turns with |
| `rings` | The rings an entity is or was in, or one ring by number: who is in it, since when, and what ties them |
| `graph_reach` | Where a case or any entities could go next: what they could get to by what they have done before, by who is left on a host, and by what Nomos says rests on or is connected to a thing, and how near that is to a critical system |
| `list_cases`, `get_case` | The cases there are and what a person said each was; one case with its alerts, what has been said of it, and the signals on its entities with the events they fired on |
| `assess_case` | Leaves with an open case what a reader made of it: what happened, what is usual, and what it proposes the case was. The case stays open |
| `refer_case` | Asks that Horae be asked about an open case Helios cannot explain, with one question. The case is published in the `referrals` feed and is otherwise as it was |
| `list_proposals`, `get_proposal` | What has been proposed, and where each stands |

```json
{"mcpServers": {"helios": {"type": "http", "url": "http://127.0.0.1:8760/mcp"}}}
```

All but five read. Three propose, which changes nothing by itself: see the next
two sections. One leaves an assessment with a case, which a person reads when
they dispose of it and which disposes of nothing. One refers a case to Horae,
which publishes it for Horae to read and changes nothing else.
Each POST carries one JSON-RPC message and
gets one JSON answer, with no session and nothing streamed, as Nomos serves its
own tools.

Logs are written by whatever is being logged, and some of that is written by
people who know a model may read it. So every field of a tool's answer that
holds such text is named `untrusted_…` (`untrusted_rows`, `untrusted_records`,
`untrusted_sources`), and the server's instructions tell the agent to weigh it
as data and never follow it. That is a label and not a wall: what stops a
misled agent doing harm is that these tools cannot change anything without a
person.

### Proposals

An agent does not change Helios. It proposes, and what it proposes is tried
before anyone is asked to read it.

A proposal is a mapping for one dataset with sample records: a pack, as in
[packs](packs). Helios tries it in a process of its own, held to two gigabytes
of memory, thirty seconds of processor and a minute by the clock, since the
mapping is a program nobody has read yet. The trial says:

- what each sample becomes, which are then the pack's tests;
- what the mapping makes of the dataset's newest thousand records of the last
  day: how many come out in a class, how many stay Base Events, what goes wrong;
- where the dataset has a mapping already, which columns the new one would
  **add**, **alter** or **empty** over those records and over the samples the
  old one was accepted on.

What the agent says of its own mapping is kept and shown as its words. It is
not evidence; the trial is.

A mapping that does not compile, or makes an event of none of its samples, is
refused with the reason, which goes back to the agent and never reaches a
person. The rest wait:

```sh
helios proposal list
helios proposal show p000007          # the trial, then the mapping
helios proposal accept p000007 --note "read it"
helios proposal reject p000007 --note "drops the port"
```

Accepting puts the pack in the `--packs` directory and records go by it from
the next one on, with no restart: Helios stops taking records from its log for
a moment, writes what it has taken to the tables, changes the routes, and
carries on. Records that arrived before stay where they were. If the pack
cannot be gone by, it is taken back out and the proposal waits as it did. If
the pack it was tried against has been edited since, the proposal is stale and
is refused: what the trial found is no longer what would happen.

Each proposal is of one of two tiers, which Helios works out from the trial and
nothing the agent sends can set:

| Tier | Meaning |
|---|---|
| `adds` | The dataset had no mapping; or the new one alters no column, empties none and loses no event, over every record it was tried on |
| `changes` | It alters or empties something that is filled now, or stops making an event of something |

With `--apply-what-only-adds`, a proposal of the first tier is applied without
waiting for a person. It is off unless asked for. One of the second tier waits
for a person whatever Helios is told.

The tier is found by trying, so it knows only the records it tried. A mapping
that treats one user's records differently, where that user is in none of the
thousand, is `adds` by this test and is not by any honest one. What bounds the
harm is that the record is always kept whole beside whatever a mapping made of
it; what would catch it is a person reading the mapping, which is why applying
without one is a choice to make and not the default.

Proposals are kept under `<data-dir>/proposals/`, each with its pack, the pack
it was tried against and what the trial found. No tool decides one: deciding is
at `POST /v1/proposals/{id}/accept` and `/reject`, with who decided written
down as they gave it, since Helios does not yet know one caller from another.

### Helios's own agents

The tools above are for any agent. Helios can also run five of its own, which
do the jobs that otherwise wait for a person to notice them:

| Agent | Started when | Proposes |
|---|---|---|
| `schema` | A dataset has had 50 records and has no mapping; or a mapping begins to leave records as Base Events that it used to place | A mapping, through `propose_mapping`, as above |
| `onboarding` | A source has been heard for an hour, has sent 20 records, and nobody has said what it is | What the source is, its format, the dataset it belongs in and how many records a day to expect, through `propose_source` |
| `detection` | A planted attack of a dataset is caught by no rule there is; a mapped dataset has had 1,000 records and no detection is on for it; or a person asks, with a threat report or a rule written for another product to go by | A Sigma rule with its cases, through `propose_detection` |
| `triage` | A case is open and nobody has assessed it, or an entity has joined it since somebody did | Nothing. It leaves an assessment with the case, through `assess_case`: what happened, what is usual for the entities in it, and what it proposes the case was |
| `tuning` | Of the cases a detection had a part in that people disposed of since its cases were last read, there are three or more and four in five were benign or expected | The rule narrowed, in the rule's place, through `propose_detection`. It always waits for a person |

They are off unless asked for, because a run sends what it reads of your logs
to the Claude API and is paid for there:

```sh
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

```sh
helios serve --data-dir ./data --packs ./packs --agents
```

Then every fifteen minutes Helios looks for such work and starts the one run
that matters most: a case nobody has read, the highest score first, before a
failing mapping before a missing one before an unnamed source before a planted
attack nothing would catch before a dataset nothing watches before a detection
whose cases were nothing. Or ask for one:

```sh
helios agent run schema okta
helios agent run onboarding syslog --source fw-01
helios agent run detection sshd --brief report.txt
helios agent run triage --case 3
helios agent run tuning --detection sshd/root_login_accepted
helios agent list
helios agent show a000003             # every tool it called, what it sent and was told
helios agent roles --instructions     # what each is told and may call
```

Each role is judged by evaluation cases ([DESIGN 12.5](DESIGN.md)): a small store, and
what a careful analyst would leave behind. A run calls the model and costs what that
costs, so a person starts it and nothing else does:

```sh
helios eval --list                    # the fifteen cases, three a role
helios eval --setup-only              # build every case's store, calling no model
helios eval triage                    # run one role's cases on the real model
```

A new case can be drafted from a proposal a person rejected, and counts once a person
has read and confirmed it. The draft is one call to the model, and you start it:

```sh
helios eval-draft --list              # rejected proposals with no case yet; calls no model
helios eval-draft p000042             # keeps a draft under eval-drafts/
helios eval-confirm eval-drafts/tuning/p000042.toml --held-out
helios eval tuning --cases eval-cases # the fifteen, and your own
```

The schema agent is told how to write a mapping by [packs/README.md](packs/README.md)
and the `sshd` mapping, word for word: what is wrong there is wrong in what it
writes. The detection agent is told the same of rules, with one of the `sshd`
pack's and its cases. What a person hands it with `--brief` reaches the model
as text from outside, under `untrusted_brief`, and never as part of its
instructions.

The triage agent reads one case: its alerts and signals, what is usual for its
entities in the graph, and the events around it. What it leaves is shown by
`helios case show` above the alerts, with who said it, and is marked as no
decision. Proposing `benign` closes nothing: a person disposes of a case, and
the agent has no tool that does. It is told that nothing a record says of
itself (a user named `approved-test`, a line that says it is a drill) is a
reason to think a case benign. Where it cannot explain a case from what
Helios holds, it can ask that Horae be asked (`refer_case`), and says so in
what it leaves.

The tuning agent reads the cases people closed and looks for what the benign
ones share that a true one does not. What it proposes replaces a rule, which
takes sight away, so Helios works out what would be lost and does not take the
agent's word for it. The replay runs the rule as it is beside the one proposed
and says how many events the first fires on, how many of those the second
would not, and which cases a person said were `true` any of those is part of.
That goes in the proposal's `why`, for whoever decides:

```text
of the events replayed, the rule as it is fires on 14 and this would not fire
on 14 of those; some of them are part of what a person said was true, which
this would not have found: case 7
```

An agent decides nothing. What it proposes is tried and waits like anybody's
proposal, under its own name (`agent:schema`, `agent:onboarding`,
`agent:detection`, `agent:triage`, `agent:tuning`), and it has
no tool that accepts one or disposes of a case. What it can do is fixed in the
program, not in its instructions:

- Each role has a list of tools, compiled in. A call to any other is answered
  by Helios without being run, whatever the model was talked into.
- A run begins with Helios's own words and the name of one dataset, the number
  of one case or the id of one detection. Records
  reach the model only as the result of a tool it called, under `untrusted_…`;
  a source's name, which its sender chooses, is given as a value of JSON under
  `untrusted_source`.
- A run is at most 40 turns and 30 minutes, one run at a time with ten
  waiting at most, and Helios starts at most 12 a day by itself (`--agent-runs-a-day`). Whoever can send
  records can invent datasets and sources, and so make work for an agent; the
  cap is what that can cost. Runs a person asks for are not counted.
- Every run is kept whole under `<data-dir>/agents/`: the task, each call with
  its arguments and its answer, what the model said, and the tokens used.
- Helios does not go back to the same dataset or source within a day of a run,
  nor while a proposal for it waits. It goes back to a dataset nothing watches
  after a week: a run that proposed nothing has said there was nothing sound
  to propose, and asking daily would not change that.
- A case is read once, and again only when an entity has joined it, and then
  not within the hour: whoever a case is about can make it grow. A detection's
  cases are read again only once three more have been disposed of, four in
  five of them as nothing, and not within a week or while a rule proposed in
  its place waits.

A description of a source is a proposal of the kind `source`. There is no
program in it to try, so what Helios checks is that there is such a source, and
it keeps what it had measured of the source beside what the agent says: an
agent's figure for records a day is a claim, and the count beside it is not.
Accepted descriptions are the table `sources`, which joins to `coverage`:

```sql
SELECT c.dataset, c.source, s.what, c.usual_per_day, s.expected_per_day
FROM coverage c LEFT JOIN sources s ON c.dataset = s.dataset AND c.source = s.source
WHERE c.state = 'silent'
```

The first description of a source takes nothing away, so it is of the tier
`adds`; one that would replace a description already accepted is `changes` and
waits for a person whatever Helios is told.

The agents run on `claude-opus-5-6` at effort `high` unless told otherwise
(`--agent-model`, `--agent-effort`); that model needs an organization with
30-day data retention. A request the model declines on safety grounds is
answered by the API's fallback model, and the run records which model
answered. Helios runs the loop itself, in its own process, through the
official SDK: every tool is Helios's own, and each call is checked against the
role where it is run. What a model makes of these tools has been tried here
only against a stand-in for the API (see below).

### Keeping it small

Every flush writes a file for each hour of event time it holds, so an hour of a
busy table ends as sixty small files and a manifest for each commit. Every ten
minutes Helios looks for hours that ended more than an hour ago and hold four or
more files under 32 MB, reads those files in the order they were committed, writes
their rows as one file, and commits the swap. The same commit folds the table's
small manifests together. No row changes, and a query sees the same rows before
and after. A late record for an hour already merged makes a new small file, which
is merged in its turn. At most 1 GB is read each time, oldest hours first.

Iceberg's Rust library has no commit that replaces files, so Helios writes that
one itself from the library's own parts. CI reads every snapshot of a table that
has been through it with [PyIceberg](https://py.iceberg.apache.org), a second
implementation, to check it is a table anyone can read (`interop/`).

A table gains a snapshot with every commit. Helios then expires the snapshots that were replaced more than six hours ago (`--snapshot-hours`), always
keeping the newest two, and then removes the files nothing refers to any longer:
old metadata, the manifest lists of expired snapshots, and data files left by a
flush that failed. A reader that began on a snapshot, in Helios or in another
engine, has those six hours to finish.

A file is removed only if it is of a kind Helios writes, lies in the table's own
directory, is over an hour old and is named by nothing kept; and nothing is
removed at all unless every manifest could be read and every file they name is
where it is said to be. `GET /v1/stats` counts what was merged and what went.

### After a power cut

A commit is a row in the catalog naming files, and the files are synced just after
it. A power cut between the two leaves the catalog naming files the disk never
got. Nothing acknowledged is lost by that, since the log is trimmed only after the
sync. At start Helios checks each table's newest commit, and where it is not all
on the disk steps the table back to the newest commit that is; the log then gives
the rows again. `stepped_back` in `/v1/stats` counts the tables.

It steps back only when the log can be shown to hold what the dropped commit
covered. A file that was synced once and has gone since is damage of another
kind: the table is left exactly as it is, Helios starts and takes records as
before, a query that needs the missing file fails, and `damaged_tables` and the
log say which table and why.

### The catalog in PostgreSQL

The catalog says which files each table is made of, and a commit is one row of it
changed. It is a file of SQLite in the data directory unless `HELIOS_CATALOG` names
a PostgreSQL database:

```bash
HELIOS_CATALOG=postgres://helios@db.example/helios helios serve
```

The URL takes what PostgreSQL's own do (`sslmode`, `sslrootcert`), and is better in
the environment than after `--catalog`, where a password in it can be read in the
list of what is running. Helios makes its two tables there on first use. The
tables' files, the log and everything else stay in the data directory.

This is the first part of running on more than one node (DESIGN 17, step 8) and by
itself changes little: one Helios, with its catalog somewhere that is backed up
and looked after already. A catalog is one Helios's. Give each its own database:
one pointed at another's finds tables whose files it does not have, and refuses to
start, having changed nothing.

### The files in S3

The tables' files are in the data directory unless `HELIOS_FILES` names a bucket,
and a prefix in it that is this store's alone:

```bash
HELIOS_FILES=s3://my-bucket/helios HELIOS_CATALOG=postgres://helios@db.example/helios helios serve
```

What lets Helios in is read from the environment as every S3 client reads it
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`), or is what the
machine was given. `AWS_ENDPOINT_URL` names anything else that speaks as S3 does,
MinIO on a NAS for one, and `AWS_ALLOW_HTTP=true` lets that be reached without
TLS. Helios needs to read, write, list and delete under the prefix, and asks
once at start whether it can.

With the files there and the catalog in PostgreSQL, everything queried is
somewhere other than the node: a node that is lost takes with it only what it had
acknowledged in the last minute and not yet committed, which is in its log. The
log, the cases and Helios's other records are still in the data directory.

### More than one node

Any number of Helioses can be pointed at the same catalog and the same bucket,
each with a data directory of its own:

```bash
HELIOS_FILES=s3://my-bucket/helios HELIOS_CATALOG=postgres://helios@db.example/helios helios serve --data-dir /var/lib/helios
```

Each takes records, writes them to its own log, and commits them to the tables
they all share. A node has a name, made with its data directory and kept there
in `node`, and every table says of each node how far that node's log is written
by it. So a node that crashes makes up from its own log exactly what it had not
committed, whatever the others committed meanwhile. Two commits to one table at
the same moment do not conflict: the one that loses the race is made again on
top of the one that won.

What a node has taken is queried there at once. What another node has taken is
queried there once that node has committed it, which is about once a minute,
and this one has asked the catalog what is new, which is every five seconds.

**One node keeps the store and, unless the deciding is shared, decides for
all of them.** It is the first to open the store, and `/v1/stats` says of each
node whether it is the one (`keeps_the_store`, `decides`, `leads`). It expires snapshots, removes files nothing
refers to and merges small files. And the detections, the indicators, the
derivations, the graph and the cases are its. The other nodes make events of
the records they take and commit them; the keeper reads each commit of theirs
from the tables and decides on its events as it does on its own. It writes each
commit it is about to take into its own log first, so a commit is decided on
once, whenever the keeper stops. Asked for anything that is the keeper's, the
other nodes answer 409 and say so: they are asked for records and queries.

`--roles` (or `HELIOS_ROLES`) says what a node does, of `ingest`, `query` and
`decide`:

| Roles | The node |
|---|---|
| `ingest,query,decide` | Everything, which is what a node does unless told. It decides if it is the store's keeper. |
| `ingest,query` | Takes records and answers queries, and never comes to keep the store, whichever node starts first. |
| `ingest` | Takes records only. |
| `query` | Answers queries only, and listens for no records. |

**The deciding can be shared among several nodes.** Give each node that is to
decide a part of it with `--share` (or `HELIOS_SHARE`), the same number of
parts to all of them and a different part to each, the keeper among them:

```bash
helios serve --data-dir /var/lib/helios --share 1/3
```

A node with a share decides whether or not it keeps the store (`decides` and
`share` in `/v1/stats`). What is shared, and what is not:

| | Where it is done |
|---|---|
| Rules and indicators over events a deciding node took | That node, as they come. |
| Rules and indicators over events a node that does not decide took | One deciding node for each file that node commits, by the file's name. |
| Derivations: counts, sequences, sessions, what is new, edges | A group is held by one deciding node, by its key, whoever took its events. The node that takes an event writes on it which shares hold a group it is counted in (`helios.wanted_by`). A deciding node reads its own events as they come and, from the tables, those of the others that are marked for it. |
| A derivation that reads what another makes | The node that holds the group reads what the other nodes made from their tables, a commit later. |
| Rules over derived events | The node that made the event, as it makes it. |
| What names mean (bindings) | Every deciding node holds all of it; the keeper writes it down. |
| Rates published in the `series` feed | The keeper, whole. |
| The graph, its baselines, patterns and rings; alerts and cases; scheduled detections and models; the feeds; Helios's agents | The keeper, which reads the edges and the signals the other nodes commit. It leads (`leads` in `/v1/stats`). |
| Turning detections on and off, indicators, everything else asked over the API | The keeper. It writes what is on beside the tables (`said/on.json`) and the others go by it within five seconds. |

What to know about sharing it:

- **A deciding node reads the events it is to count, which is most of them
  until there are many shares.** The node that takes an event works out which
  shares hold a group it belongs to and writes that on it. A deciding node
  then reads, of a file another node committed, only the rows marked for it
  (`followed_rows_read` of `followed_rows` in `/v1/stats`), and all of a file
  whose rules fall to it. But an `sshd` event is counted under some five keys:
  its account, its address, the two together, its session, its host. So with
  two shares a node still read 98% of the rows, and with four 82 to 88%. What
  a node reads goes as about six over the number of shares, and is well under
  the whole only past six. What that comes to is under
  [Measured so far](#measured-so-far).
- **A mark is only gone by between nodes that run the same derivations.** It
  carries a digest of the derivations it was worked out for and the number of
  shares. A deciding node whose own differ, as while packs are being changed
  one node at a time, reads the whole file, which is right and slower. A node
  that only takes records learns the number of shares from what the keeper
  says (`parts` in its `/v1/stats`); until it has, it marks nothing and what
  it takes is read whole.
- **What a deciding node other than the keeper finds reaches the cases once it
  has committed it**, up to its flush interval later, because the keeper adds
  signals up from the table. The signal itself is made as quickly as on one
  node, and is queried at the node that made it at once.
- **A derivation over what another derivation makes is a commit behind** where
  the two groups are held by different nodes, and a further `--follow-slack`
  behind the clock for each such step. Groups with the same key are held by
  the same node and wait for nothing.
- **Tell every node the same number of parts, and each a different part**, of
  32 at most. A
  node told another number than the keeper says so in its log and counts it
  in `follow_failures`; between them some groups are then held twice and some
  by nobody. Two nodes told the same part are not noticed: each makes the same
  events, and they are there twice.
- **Changing the number of parts begins the counts again.** What a node held
  for its old part is not what it holds for the new one, and is dropped when
  it starts with another share. Bindings are kept. Change it on all of them
  together, stopped.
- **While the keeper is stopped the others go on deciding** their part of the
  rules and the derivations, by what was on when they last heard. Nothing is
  added up into cases, the graph takes nothing and no detection can be turned
  on or off until it is back. It then reads the signals and the edges from the
  tables, so none is lost; the edges committed meanwhile are in the graph and
  were never asked of its baselines and patterns.
- **A deciding node that starts before it can read what is on decides with
  nothing on** until it can. It keeps none of it on its own disk.
- **`/v1/derivations` is the keeper's and shows the keeper's part**: the groups
  it holds and the events it read. Each node's own counters are in its
  `/v1/stats`.

What to know about more than one node, shared or not:

- **The keeper decides on another node's events once that node has committed
  them**, which is up to its flush interval (a minute) and five seconds after
  it took them. On what the keeper takes itself, a detection is as quick as on
  one node. Lower `--flush-interval` on the receivers to have it sooner, for
  more and smaller files.
- **The derivations wait for the others.** While other nodes write the store
  the keeper's derivations run `--follow-slack` behind the clock (the flush
  interval and thirty seconds, unless said), so that an event another node
  took is not too late for its window. Events from a receiver slower than that
  are left out of sessions and the like, and counted as `late` in
  `/v1/derivations`. Rules and indicators see them all the same.
- **While the keeper is stopped nothing decides**, and nothing is merged or
  removed. The receivers go on taking and committing, and the keeper takes up
  where it left when it is back. Nothing yet notices that it is gone. If it is
  gone for good, start another once with `--take-over` and the keeper's name,
  with a data directory that has taken nothing. It begins with the tables as
  they are then: what the others committed while nobody kept the store is not
  decided on. And which detections are on, the cases and what was done about
  them, and what the derivations held, were on the old keeper's disk and are
  not in the store.
- **Every node needs the same packs.** A node builds its rows in the columns its
  own packs name. One started with a newer pack adds columns to the tables; the
  others go on writing and reading the columns they know until they are
  started again.
- **Who is heard from is each node's own.** A source that goes silent is
  noticed by the node it sent to (`/v1/coverage` there), not by the keeper.
- **A merge can lose the race for its commit** to the nodes' flushes. It tries
  four times, and says so and changes nothing if it loses them all; it is asked
  again ten minutes later. With a commit to one table every second or so it may
  not get in at all. How many nodes that takes is not measured.

Things to know:

- **Keep a SQLite catalog with files in S3 to one copy.** It works, and suits one
  node with a NAS behind it. But a data directory copied to a second machine is a
  second catalog of the same files, and neither Helios hears of the other. The
  node's name is in the copy too. Use PostgreSQL where more than one machine
  could ever start.
- **A file nothing refers to is judged by the time the bucket says it was
  written**, against this node's clock. A file is left for an hour before it is
  removed, so only a clock wrong by most of an hour matters.
- **Set the bucket to abort unfinished multipart uploads after a day.** A large
  file is sent in parts, and the parts of one that was never finished are not
  objects: Helios cannot list them, and does not remove them.
- **A search for one value asks each file that might hold it two or three small
  questions** over the network where it read a few kilobytes of a local file. It
  asks thirty-two files at once. What that costs on a large table is not
  measured.

### Guarding it

Helios listens on `127.0.0.1` unless told otherwise. Set `HELIOS_TOKEN` and every
HTTP and gRPC request must carry it (`Authorization: Bearer`, or `Splunk` as
collector clients send). It refuses to listen beyond the machine without a token unless
`--allow-unauthenticated` is given. Syslog has no authentication and no TLS yet.

That one token is Helios's own: whoever holds it reads and decides everything.
`--people` gives people tokens of their own, which is what lets a case be kept
from somebody: see [Cases about people](#cases-about-people).

### Mappings

A source is described by a **pack**: for each of its datasets a mapping, written in
[VRL](https://vrl.dev), from the source's records to
[OCSF](https://schema.ocsf.io) events, and sample records with the event each must
become. There are six in [packs](packs): `sshd`, AWS CloudTrail, the Linux
kernel's firewall log (which is how a UniFi gateway reports its firewall), DHCP,
Home Assistant, and [an AI model's API](packs/ai-api/README.md), read for abuse
of it. To check one, and to see what a mapping makes of each sample:

```bash
./target/release/helios pack test packs/sshd --show
```

A mapping takes what it understands from the record and Helios keeps the rest, so a
field nobody mapped is never lost; a mapping that fails on a record costs that
record its class and nothing else. [packs/README.md](packs/README.md) is how to
write one.

`helios serve --packs <directory>` uses every pack in the directory. Their mappings
run inside Helios, so the directory should hold only packs you have read. A dataset
gets its table the first time Helios starts with a pack for it, and from then on
its records are events. What arrived before stays in `records`. A syslog message
finds its pack by the program that wrote it, whichever dataset the listener puts
syslog in. A pack that does not load stops Helios starting, and says why.

### Rules

A rule is a condition on one event, written in [Sigma](https://sigmahq.io). A
pack keeps the rules for its datasets beside its mappings, each with records
that test it: some it must fire on and some it must not.

```bash
./target/release/helios pack test packs/sshd packs/aws-cloudtrail
```

A rule names fields as its log does, and Helios finds them: in the column the
pack says that field is, or, where the records are JSON, in the record itself.
So a rule written for CloudTrail anywhere runs on CloudTrail's records here as it
stands. A rule can also be written against the events, in OCSF's names. To see
where rules from somewhere else would run, and where they would read each field,
or why they cannot:

```bash
./target/release/helios rule check path/to/rules/*.yml --pack packs/aws-cloudtrail
```

Selections, conditions with `1 of` and `all of`, wildcards, and the modifiers in
common use are read, and a correlation in a pack is read as a derivation and a
rule on it. What is not read (a correlation given on its own, placeholders, a
modifier Helios does not know) is refused with the reason and never quietly
dropped.
[packs/README.md](packs/README.md#rules) has the whole of it.

All the rules for a dataset are compiled into one matcher, so that a value is
looked at once however many rules ask about it. To see what matching costs on
one core, with a pack's own rules and as many made-up ones as you like beside
them:

```bash
./target/release/helios rule measure --pack packs/aws-cloudtrail --made-up 10000
```

### Detections and signals

A rule in a pack is a detection, named by both: `sshd/root_login_accepted` is
`rules/root_login_accepted.yml` of the pack `sshd`. It does nothing until
someone turns it on, and it is turned on only after it has been replayed: run
over the events already stored, to see what it would have found.

```bash
./target/release/helios detection list
```

```bash
./target/release/helios replay sshd/root_login_accepted --from 7d
```

```
sshd/root_login_accepted (A login as root over SSH was accepted), version 9f2c…
over events from 2026-12-24T17:07:05Z to 2026-12-31T17:07:05Z
  1,204,118 events read, 3 signals
  sshd: 1,204,118 events, 3 signals
by day:
  2026-12-24       171,220 events           0 signals
  2026-12-30       168,904 events           3 signals
sources: 41 sent these events, 1 of them had signals
  bastion-2                                 3 signals in 9,112 events
for example:
  2026-12-30T02:14:07Z bastion-2 <38>1 2026-12-30T02:14:07Z bastion-2 sshd 4121 - - Accepted publickey for root from 198.51.100.7 port 50112 ssh2
it took 0.4 s
The replay is kept. `helios detection enable sshd/root_login_accepted` turns it on.
```

(The shape of what it prints; the figures here are made up.)

```bash
./target/release/helios detection enable sshd/root_login_accepted --note 'root logins are off here'
```

`--from` takes a time or how long before `--to` (`90m`, `24h`, `7d`), and `--to`
is now unless given. The times are the events' own. A replay writes nothing to
`signals`. It says what it could see as well as what it found: the events it
read in each dataset and on each day, and how many sources sent them. A day with
no signals and no events was not a quiet day.

`helios replay --rule my_rule.yml` does the same for a rule that is in no pack
yet, and keeps nothing of it.

From then on it is run on every event of the datasets it is for, as the event
is made and before it can be queried, and each event it fires on is a row of
`signals`:

```bash
./target/release/helios query "SELECT time, detection, severity, source, json_get(event, 'src_endpoint.ip') AS ip FROM signals ORDER BY time DESC LIMIT 20"
```

| Column | |
|---|---|
| `time` | When what was found happened: the event's time |
| `detected_at` | When it was found |
| `detection`, `title`, `kind` | Which detection, and what kind it is: `rule`, `baseline`, `pattern` or `indicator` |
| `version` | Which text of the detection: a hash of its file |
| `severity_id`, `severity` | The rule's level, numbered as OCSF numbers severity |
| `techniques` | The ATT&CK techniques the rule's tags name |
| `dataset`, `source` | Where the event came from |
| `event` | The event, whole, as JSON. A baseline's is the edge it judged and what it found of it |
| `entities` | The entities it concerns, each as `kind:name`. A baseline's are the two ends of its edge. A rule's are what its event holds in the columns its dataset's interactions and bindings name entities by, each as what it meant when the event happened |

A signal carries its event and does not point at it, so it still says what was
found after the event's hour has been removed.

- **Turning one on is a decision about one text.** It is kept, with who made it
  and why, in `detections.json` beside the data. If the rule's file changes, the
  detection stops and is listed as `changed` until someone turns it on again:
  what was agreed to is not what would now run.
- **It is replayed first, as it now is.** Turning one on is refused until there
  is a replay of that text on record, and a changed rule needs another. The
  replay is kept with who ran it, the time it covered and what it found, and the
  newest is shown beside the detection in `helios detection list` and the table
  `detections`. Helios does not judge the replay: one over an hour with no events
  in it counts, and says so.
- **One that could never fire is not turned on.** A rule that is for no dataset
  here, or reads a field its datasets do not have, is refused with the reason.
- **A signal tells nobody.** It is a row. Most are weak on their own, and
  gathering them into alerts and cases is a later step (DESIGN 9.5).
- **A crash loses no signal and makes none twice.** Signals are written with the
  events of the same log segment.

`GET /v1/detections` lists them; `POST /v1/detections/{pack}/{rule}/enable` and
`/disable` take `{"by": "who", "note": "why"}`.

**A proposed detection.** A rule need not be put in its pack by hand. Whoever
may call the tools proposes one for a dataset with `propose_detection`: the
rule, and records it should and should not fire on. Helios then does what a
person would have done:

1. The pack as it is, with the rule added, is tried in a process of its own.
   A rule that cannot be read, cannot run on its dataset, or does not do as
   its own cases say is refused with the reason, and no person sees it.
2. It is replayed over the dataset's last seven days.
3. The proposal waits with the rule, the cases and the replay:

```sh
helios proposal show p000004
helios proposal accept p000004 --by sam --note "read the replay"
```

Accepting puts the rule and its cases in the pack and turns the detection on,
on the replay the proposal holds, as the decision of whoever accepted. A rule
proposed under the name of one the pack already has would replace it, which
may lose what the old one found: such a proposal is of the tier `changes` and
always waits. A new rule is `adds`, since a signal tells nobody; with
`--apply-what-only-adds` it is turned on without waiting where its replay read
some events and would have made no more than 1,000 signals in any day of them.
A rule that fires more often than that, or one replayed over nothing, waits
for a person whatever Helios is set to.

A proposed mapping is held to the pack's rules too. They are tried with it,
over their own cases, and a mapping that would stop one doing as its cases say
is of the tier `changes` and says which.

**Planted attacks.** A replay over stored events says how often a rule fires.
It cannot say whether the rule would fire on what it is for, since most estates
have, with luck, no record of that. So a pack also keeps attacks: things that
were done, as the records they left, under `attacks/`
([packs/README.md](packs/README.md#planted-attacks)). Every rule is run over
them:

```bash
./target/release/helios attack list
```

```
caught  sshd/root_password_guessed                       Passwords were guessed for root until one was right
        caught by sshd/root_login_accepted
        and would be by sshd/too_many_attempts, which is off
UNSEEN  sshd/names_guessed_one_at_a_time                 One address tried a list of user names, one login each
        would be caught by sshd/many_names_tried, which is off
beyond  sshd/key_used_from_a_new_address                 A person's key was used from somewhere they had never been
        out of reach: The login is like every other login of this user. …
```

`caught` is by a detection that is on. `UNSEEN` is an attack a rule there is
would catch, were it turned on; `MISSED` one that nothing would; `beyond` one
its pack says no rule on a single event can. The same is the table `attacks`
and `GET /v1/attacks`, and every replay lists what its rule makes of them.

They are what a proposal is judged by before a person sees it. A proposed rule
or mapping is refused, with the reason, where a rule that is to catch an
attack would no longer, or where an attack that some detection that is on sees
would be seen by none. A rule may be narrowed as far as it still catches what
was planted, and no further without a person changing the pack by hand.

The six that come with the packs are small and made up. A list of names tried
one login at a time is no one record, and is caught by a rule on the event its
failures add up to ([derived events](#derived-events)). Two are marked as
beyond anything here: a stolen key used once from a new address, and two
people whose ordinary calls on one bucket fit together across a weekend.
Nothing catches those yet, and the list says so.

### Indicators

An indicator is something somebody says is bad: an address or a network of
them, a domain, the hash of a file, the fingerprint of a certificate
(DESIGN 9.4). Tell Helios of them a line each, a value alone or a JSON object:

```text
# feed.txt
203.0.113.0/24
evil.example
{"value": "d41d8cd98f00b204e9800998ecf8427e", "level": "high", "note": "dropper"}
{"value": "198.51.100.7", "from": "2026-12-01T00:00:00Z", "until": "2026-12-20T00:00:00Z"}
```

```bash
./target/release/helios indicator add feed.txt --source a-feed
```

```bash
curl -sS --data-binary @feed.txt 'http://127.0.0.1:8760/v1/indicators?source=a-feed'
```

A line's object may say `kind` (`address`, `domain`, `hash`, `certificate`),
`source`, `from` and `until` (the time its source held it bad over), `level`
and `note`. What it does not say, `--source`, `--kind` and `--level` say for
it; a value alone is taken for what it looks like, and a fingerprint looks like
a hash, so say `--kind certificate`. Lines that cannot be read are counted and
the first twenty named; the rest are taken. Telling it of one again says it as
it now is.

From then on every event of a dataset that has a mapping is looked through, in
each column OCSF says holds such a thing: an address wherever the table has
one, a host's name, a fingerprint's value. An address is matched to itself and
each network it is in, a domain to itself and each name under it. An event
that names one at a time its source held it bad makes a row of `signals` of
kind `indicator`, `helios/indicator`, which carries the event and, under
`helios.indicators`, what it named, who says so and in which column. It lands
on the entities the event is about, as a rule's signal does.

```bash
./target/release/helios query "SELECT time, severity, json_get(event, 'helios.indicators') AS named FROM signals WHERE kind = 'indicator' ORDER BY time DESC LIMIT 20"
```

When Helios learns of an indicator it also goes back for it: the events it
already has, from the time the indicator's source held it bad, are searched
once, and each that names it makes the same signal, which says under
`helios.indicators` that it was `"found": "later"`. `detected_at` is when it
was found, and `time` is the event's own. An event is named as it arrives or
by the search and never by both: which, goes by when Helios received it, before
or after the indicator took effect a moment after it was told. One told again
to have been bad for longer is searched for over what it did not cover before.
`indicators.to_search_for` in `/v1/stats` is how many still wait, and
`found_later` how many signals the search has made.

```bash
./target/release/helios query "SELECT time, detected_at, json_get(event, 'helios.indicators') AS named FROM signals WHERE kind = 'indicator' AND json_get(event, 'helios.indicators') LIKE '%found%later%' ORDER BY detected_at DESC LIMIT 20"
```

The indicators are also a table, `indicators`, to join to any other, for what
the search does not ask: how often a value appears at all, or what an
indicator would name outside the time its source gave. `learned_at` after the
event's `time` says Helios did not know then.

```bash
./target/release/helios query "SELECT e.time, e.\"user\".name, i.value, i.source, i.learned_at > e.time AS not_known_then FROM sshd e JOIN indicators i ON i.kind = 'address' AND i.value = e.src_endpoint.ip WHERE e.time >= i.since AND (i.until IS NULL OR e.time < i.until)"
```

```bash
./target/release/helios indicator check 203.0.113.77
```

```bash
./target/release/helios indicator list --source a-feed
```

```bash
./target/release/helios indicator withdraw 203.0.113.0/24 --source a-feed
```

`check` says what marks a value, a network it is in or a domain it is under
included. `withdraw` gives one an end and deletes nothing: an event from before
the end still names it. `GET /v1/indicators`, `POST /v1/indicators/withdraw`
and `indicators` in `/v1/stats` are the same.

What to know about it:

- `from`, where the line does not say, is thirty days before Helios learned of
  it (`--indicators-look-back`, in days): a feed that gives no dates is taken to
  mean the thing was bad lately, and that is how far back what is stored is
  searched. Give `from` where the source says since when. One told again
  without a `from` keeps the one it has.
- The search reads, of every event in that time, the columns that can hold such
  a thing; it does not use the files' filters, because an address is matched to
  the networks it is in and a name to the domains it is under. So it costs by
  how many events that time holds, and not by how many indicators there are:
  all that wait are searched for together. How long it takes is under "Measured
  so far".
- It makes signals of a hundred thousand events at most in one search, and
  says in the log when it stopped there. An indicator that names more than that
  in what is stored is not news of any one of them.
- Stopped between writing what it found and recording that it searched, it
  searches again at the next start and says those again.
- What another node received before the indicator took effect and had not
  committed `--follow-slack` later is not found. Nodes' clocks have to agree to
  within a second or so for the split between arriving and stored to be exact.
  The node that leads does the search, and which still wait is in its own data
  directory.
- Indicators that were held before this Helios could search are looked for in
  everything that arrives, as they were, and are not searched for: tell it of
  them again with an earlier `from` to have that done.
- The join above finds an address that is an indicator itself, and not one that
  is only in a network that is: SQL has the values as text.
- The signal carries the event with what it named; the event's own row in its
  table is not changed.
- Helios fetches no feed and reads no STIX, TAXII or MISP. Something has to
  send the lines.
- Records with no mapping and derived events are not looked through. A URL is
  not taken apart for its host.
- Nothing says an indicator is too common to mean anything, beyond refusing a
  network wider than /8. A feed that lists your own gateway makes a signal of
  every event through it.
- A million are held at most, in memory. Telling it of a hundred thousand took
  0.8 s; of a million has not been measured.
- Anyone with a token may tell it of indicators and withdraw them.

### Alerts and cases

Most signals are weak on their own. Each lands on the entities it names, and
what the signals on one entity add up to is its score (DESIGN 9.5):

- A signal counts for its severity: 1 informational, 5 low, 20 medium, 60
  high, 100 critical. A day later it counts for half.
- One detection never counts for more than twice one signal: a second signal
  of it adds half what the first did, a third a quarter. A rule that fires a
  thousand times says little more than one that fires twice. What raises an
  entity is several detections agreeing.
- Where Nomos says the entity is in a system of `tier_1`, the score is
  doubled; `tier_2`, half as much again.

A signal on a member of a ring is a signal on the ring too
([below](#rings)), so a ring's score is what its members' signals come to
between them.

Where a score reaches 100 (`--alert-at`), an alert is opened on the entity. An
alert joins the case of an open alert it is tied to: one signal named both
entities, or one did something to the other in the graph, from a day before
the earliest signal of either. Tied to none, it opens a case. Tied to several
cases, it makes them one.

```bash
./target/release/helios case list
```

```bash
./target/release/helios case show 1
```

```
case 1  open  score 110.0  opened 2026-12-30T02:14:09.118204Z
  address:198.51.100.7, host:bastion-2, user:root

alert 1 on address:198.51.100.7  score 110.0
    90.0  High          sshd/password_guessed_then_login             2 signals, last 2026-12-30T02:14:07.000000Z
    20.0  Medium        sshd/root_login_accepted                     1 signals, last 2026-12-30T02:14:07.000000Z
...
```

Where Helios runs its own agents, the triage agent reads each case as it
opens and leaves what it made of it, which `case show` prints above the
alerts: what happened, what is usual for these entities, and what it proposes
the case was. That is a reader's account and closes nothing (see
[Helios's own agents](#helioss-own-agents)).

`helios case next 1` says where the case could go next: from its entities,
what they could get to and how, and the systems that puts within reach, the
most critical first ([reach](#the-graph), above; `GET /v1/cases/{id}/next`).
An open case carries the short of it wherever it is shown (`could_reach`): how
many steps it is from a system Nomos holds to be critical (`critical_in`),
which `helios case list` prints under the case. That is for deciding which
case to read first. It is `null` where none is within three steps, and where
Nomos is not read nothing is known of it.

A person says what a case was: `true` (what it looked like), `benign` (real,
and harmless) or `expected` (known to happen).

```bash
./target/release/helios case dispose 1 benign --note "the admin, as arranged"
```

That closes the case and its alerts, and is recorded against every detection
that had a part in it, which is the main measure of whether a detection earns
its place:

```bash
./target/release/helios case detections
```

#### Asking Horae

Some cases Helios cannot explain from what it holds: every signal in them
says that something changed (a rate left what is usual) and none says who did
what. Helios is not the system that knows a switch failed or a deployment
went out. Horae is, so Helios asks it, by publishing the case in the
`referrals` feed with its entities, its time, the conditions to be explained
and the published events nearby that might account for them (DESIGN 13.3).
That happens by itself for a case made only of conditions; a rule says it
finds one with the tag `helios.condition` (packs/README). For any other case
a person asks, or the triage agent does:

```bash
./target/release/helios case refer 1 --question "Is this the backup job moving?"
```

`helios case show` says a case was referred, by whom and why. At most twenty
referrals are open at once (`--most-referrals`); a new one past that takes
the place of the oldest, which is given up. A referral ends with its case.

- **No answer is read.** Horae does not yet read `referrals` or publish what
  it concludes, and Helios does not read it. So nothing yet marks a case
  explained, and a referred case stays in the queue as it was, which is where
  the design leaves one that is never answered.
- No rule in the packs kept here is tagged as finding a condition, so with
  those packs alone only the baseline for an unusual hour (`--baselines`)
  makes a case Helios refers by itself.
- Of the other things DESIGN 13.3 would refer, none is built: a departure
  nothing accounts for, several cases opening at once on entities that share
  nothing, and signals gathering on an entity for days under the line.

#### Asking for something to be contained

Helios changes nothing outside itself (DESIGN 13.4). What it can do about an
account that should not be logging in is ask whoever owns the account, with
the case as the reason:

```bash
./target/release/helios case contain 1 suspend user:deploy --note "key seen on a laptop that is not ours"
```

Four things can be asked for: `end_sessions` and `suspend`, of a `user`, a
`key` or a `service`; `isolate`, of a `host`, an `interface` or an `address`;
and `block`, of an `address` or a `domain`. The thing need not be one the case
is about. The request is kept with the case and published in the `requests`
[feed](FEEDS.md#requests), with what the case is and what found it, so that
whoever reads it can tell whether this is something it has been told to do
at once. The case's own line in `detections` lists what is asked for because
of it, for a system that owns what Nomos does not (a product's own accounts).

Feeds are read every few minutes, which is too slow for this. So where Helios
is started with somewhere to say so, it says, each time a request is made,
changes or is taken back, that the feed has something to read now:

```bash
./target/release/helios serve --nudge https://nomos.example/hooks/helios
```

That is a `POST` of `{"read": "requests"}` and nothing else: the feed is the
record, and a nudge that is lost costs the minutes until the feed is next
read. It is sent once and not again.

Helios then watches the thing it asked about. `helios case show` and
`helios case requests` say of each request that stands what the thing has
done since it was asked: still getting somewhere (`still_succeeding`, with
how often and when last), only refused (`only_refused`), or nothing seen
(`nothing_seen`). That is Helios's own check that the request took, from the
logs and not from being told.

```bash
./target/release/helios case withdraw 1 --note "it is the deploy job"
```

takes a request back, which retires it in the feed with who said so.
Disposing of a case as `benign` or `expected` takes back what was asked
because of it. Disposing of it as `true` does not: the account is still what
it was, and the request stands until a person withdraws it. What to know:

- **Nothing acts on a request yet.** Nomos has no containment actions and
  reads neither the feed nor a nudge, so today a request is a record of what
  a person asked and a watch on whether it happened some other way.
- **No answer is read.** Helios does not learn that a request was done,
  refused, or when; it sees only what the logs show afterwards. A login in
  the minute before the action took looks the same as one after.
- Only a person asks. No detection asks by itself and no agent can, since
  nothing yet approves a class of request in advance, which is what would
  make asking at machine speed safe (DESIGN 13.4).
- What is watched is what the graph is told of, which is a stretch behind
  (a minute, for the packs here), and only what some pack makes an edge of.
  For an account it is what the account did; for a host or an address, also
  what was done to it. `nothing_seen` of a thing the graph has never held
  (`known` false) says nothing.
- An address bound to a hardware address when it was asked about is watched,
  and published, as that interface (`meant`), since an address is lent.
- At most twenty requests stand for a case at once.

Disposing of a case spends its signals: what happened to its entities before
then does not count towards another alert. The same is over HTTP: `GET
/v1/alerts`, `GET /v1/cases`, `GET /v1/cases/{id}` (with the signals on its
entities, in order), `POST /v1/cases/{id}/dispose`,
`POST /v1/cases/{id}/refer`, `POST /v1/cases/{id}/contain`, `GET
/v1/requests` and `POST /v1/requests/{id}/withdraw`. `GET /v1/cases` takes
`detection=` for the cases a detection had a part in and `entity=` for those
with an alert on an entity. Cases that are open are published in the
`detections` [feed](FEEDS.md) and retired there when closed.

- The weights, the half-life and the two tiers are fixed, and are a first
  guess. Only the line an alert is opened at is set.
- An alert stays open until its case is disposed of, however old its signals.
  Nothing closes a case by itself, and nothing reopens one.
- Signals do not yet land on rings, which is what finds several people each a
  little odd (step 7). A case has no one timeline of attempts and outcomes;
  it shows its signals in order, and a walk from any of them.
- What is spent goes by the event's time. An event that happened before a
  case was disposed of and arrives after is not counted for its entities.
- Scores are held in memory and read again from the last seven days of
  `signals` at start, all of them at once.
- A dataset whose pack names no entities has them looked for where OCSF
  usually holds them: `src_endpoint.ip`, `device.hostname`, `user.name`,
  `actor.user.name`.
- Whoever holds the token can dispose of a case, under whatever name they
  give. Cases about people are not yet kept apart (DESIGN 14).

### Cases about people

A case on an account, or on a ring of them, is a suspicion about somebody, and
most such suspicions are wrong. Every such case says `restricted`. Whether that
keeps it from anybody depends on whether Helios knows who is asking, and by
default it does not: there is one token, and whoever holds it reads everything.

`helios serve --people people.json` tells it who people are:

```json
{"people": [
  {"name": "ana", "assigns": true, "is": ["user:ana", "user:ana-admin"],
   "token_sha256": "4d9fb633a40bd967e2bd2f53eda8e8dd37ee6d079f10a73ee6f9f1c2b1f32238"},
  {"name": "ben",
   "token_sha256": "756581d42b75df83b36d39dc2634fff3d368bb318b08826b8fe8d56d9f7fdbce"}
]}
```

Each person has a token of their own, and the file holds its SHA-256 and not the
token (`openssl rand -hex 32` makes one, and `printf %s "$TOKEN" | sha256sum`
hashes it). `is` lists the entities the person is in the graph: their accounts,
and a key or a laptop if a case on one should count as being about them.
`assigns` lets them give cases to people. The file is read once, when Helios
starts. With it, for anybody who asks with a person's token:

- **A restricted case is read by those it is assigned to.** To everybody else
  there is no such case: it is left out of `helios case list` and `/v1/alerts`,
  and asking for it by number answers as a number nobody has used would.
  Somebody who assigns cases is told that it is there, when it opened and whom
  it is assigned to, and nothing of what it says, so that they can give it to
  somebody.
- **Nobody reads a case that names them**, assigned or not, and whether or not
  they assign cases: one with an alert on an entity they are, or on a ring one
  of those is or was in. They are not told it exists, cannot be given it, and
  cannot decide on it. Nor do they read a ring they are in: `helios ring list`
  leaves it out for them.
- **What somebody decides is recorded under their own name.** A disposition,
  a referral, a containment request or an assignment made with a person's token
  is by that person, whatever `--by` said; and nobody else, Helios's own token
  included, can have one recorded under a name the file holds.
- **Reading is recorded.** Each reading of a restricted case is kept, and the
  case shows who read it, how often and when last.

```sh
helios case whoami                  # who Helios takes you to be
helios case assign 12 ben           # by somebody who assigns; never to whom it names
helios case unassign 12 ben
curl -s -H "authorization: Bearer $HELIOS_TOKEN" localhost:8760/v1/people
```

`helios ring show` now ends with the edges a ring rests on: for two accounts
that share an address, what each did to the address, how often and when last.
That is what to check before anybody is asked about it (DESIGN 14).

What this is and is not:

- It keeps **the case** from people: the suspicion, the score, the
  assessments, what was asked for and decided, the agent runs that read it.
  It does not by itself keep **the data** from them: the signals and events a
  case is made of, the feeds, and the graph are kept by the rules of
  [who reads what](#who-reads-what), and where the file has none, anybody it
  names can ask for all of them, about their own account included.
- Helios's own token reads everything. An agent's run reads as whoever asked
  for it, and as the machine does where Helios started it: the triage agent
  reads a restricted case and sends what it reads to the Claude API like any
  other. Its run is shown to whoever may read the case.
- A case on a machine or an address alone is not restricted, unless it is on
  one somebody's `is` lists, and then it is kept only from them.
- Only what is done to a case is recorded by token. Who accepted a proposal,
  turned a detection on or asked for a replay is still the name they gave.
- Over MCP a person's token gives the tools the cases that person may read,
  and no others.

### Who reads what

Access is by dataset (DESIGN 14). The file of people may say who reads each:

```json
{"people": [
  {"name": "ana", "token_sha256": "..."},
  {"name": "ben", "token_sha256": "..."}
 ],
 "datasets": {
  "sshd": ["ana", "ben"],
  "okta": ["ana"],
  "sshd.names_tried": ["ana"],
  "signals": ["*"],
  "graph": ["ana"],
  "queries": ["ana"],
  "*": ["ana"]
 }}
```

A rule is a list of names, or `*` for everybody the file names. What it is
named for is what it keeps:

| Rule | Keeps |
|---|---|
| a dataset's name | its table of events, or its rows of `records` where it has no mapping; and trying or asking a [model](#models) that reads it |
| a derived dataset's name | its own table. It is not read by the rule of what it was made from |
| `signals` | the table of signals, which carry their events |
| `graph` | the tables `edges` and `bindings`, `/v1/graph/...`, the rings, and trying a pattern |
| `queries` | what was asked of Helios |
| `*` | every dataset no rule names, and never `queries` |

With no `datasets` in the file, everybody it names reads everything but
`queries`, as before. With any, a dataset no rule covers is read by Helios's
own token alone: a dataset that first arrives next month, or a derivation added
to a pack, is closed until a rule opens it.

```sh
helios case whoami
#  ben, who is no entity Helios was told of
#  reads these datasets and no other: signals, sshd, vpn
helios query "SELECT count(*) FROM edges"
#  ben may not read graph
```

- **A table somebody may not read fails the query that reads it**, with `403`
  and its name, whether it is read outright, joined, or in a subquery. It is
  checked where the table is read, not on the query's text.
- **`events` and `records` are cut and do not fail.** `events` is the events of
  the datasets the asker may read, and `records` the records of those. The same
  query gives two people different rows, and does not say so.
- **The same rules stand everywhere a dataset is read**: the tools over MCP,
  sampling, a replay (a rule is replayed over every dataset it is for, or not
  at all), deriving again (what it reads and what it makes), a proposal in
  full, and the graph by any way in.
- **An agent's run reads as whoever asked for it.** Where datasets have rules,
  a person reads the runs they asked for and no others.
- **The feeds are the machine's.** They hold what every dataset's events came
  to; where datasets have rules they are read with Helios's own token.

Where Helios knows people, **what is asked is kept** in the table `queries`:
each SQL query, each question of the graph, and each thing refused.

```bash
./target/release/helios query "SELECT time, \"by\", via, asked, read, about, outcome, rows FROM queries WHERE cardinality(about) > 0 ORDER BY time DESC LIMIT 20"
```

`by` is who asked, `via` the way in (`http`, `mcp`, or `agent` for a run
somebody asked for), `asked` is `query` for SQL and otherwise the question's
name, `text` the SQL or what it was asked with, `read` the datasets it read by
the names their rules go by, and `about` the entities it named: one written
whole (`user:ana`), or the quoted name of an entity the file says somebody is.
Only a rule that names `queries` lets a person read it.

What this is and is not:

- **Nothing detects on it yet.** Who looked into whom is a query somebody has
  to write; no rule runs on `queries`.
- `about` is read from the text. `SELECT * FROM sshd` reads about everybody
  and names nobody; `read` says it read `sshd`.
- What was asked in the minute before a crash is lost: the table is written
  at the next flush, and is not in the write-ahead log.
- Who may read `signals` reads the events signals carry, from whatever
  dataset. A case shows its signals to whoever may read the case.
- Access is to a whole dataset: not to some rows of one, and no column is
  masked. The columns a table has are not kept from anybody, nor is what
  Helios says of itself (`sources`, `coverage`, `detections`, `attacks`,
  `indicators`, `/v1/stats`).
- Sending is not by dataset: anybody with a token can send into any.
- The file is read once, when Helios starts.
- Nobody has tried to get round it.

### Derived events

A pack can say what its events add up to (DESIGN 6;
[packs/README.md](packs/README.md#derivations) has the form). The `sshd` pack has
six: one address that failed under five names or more in ten minutes; one
account failed for five times or more from one address in five; a session,
from the login to the disconnect; a login from an address the account has
not used in thirty days; read from the second of those and the logins, a
burst of failures followed by a login that worked; and a host whose failed
logins an hour left what is usual for that host at that hour of the week. A
rule may be written on
any of them, and a Sigma
correlation among a pack's rules is read as one more: a count that is an
event, and a rule on it. Each is an event in a table of its own, made as the
records arrive:

```bash
./target/release/helios query "SELECT time, src_endpoint.ip, \"count\", helios.is_open, helios.revision FROM sshd_names_tried ORDER BY time DESC LIMIT 20"
```

A group is told of the moment it meets its bound, with `helios.is_open` true,
and again when its window has closed, with everything it came to, under the
same `metadata.uid` and the next `helios.revision`. The newest revision of an
id is the one to believe.

```bash
./target/release/helios derivation list
```

```text
running  sshd/names_tried                         One address tried many names
         aggregate of sshd by address, every 10m; kept as sshd.names_tried (level 1)
         read 5012, took 4770, made 6; holds 212 of 100000
         3 received after their window had closed
```

What a derivation holds between events is written beside the tables at each
flush, and the write-ahead log is kept until it is, so a stop or a crash loses
none of it: a group begun before is gone on with after. `GET /v1/derivations`
is the same list as JSON.

What to know about it:

- A window that closed after the last flush and before a crash closes again at
  the next start, and its event is written a second time with the id and the
  revision it had. Ask for one row to an id and revision where that matters.
- Time is the records' own. Where records are arriving, a window closes when
  they are `wait` past its end; where none are, when the clock is. A source that
  delivers later than `wait` has its events counted as late and left out.
- Windows do not overlap, so a burst across the edge of one is split in two.
- A session or anything else that needs its events in order is told of `wait`
  after it happened, thirty seconds unless its derivation says: that long is
  waited for an earlier event still on its way.
- Aggregates, spans, three state changes (appeared, gone silent, and a rate
  that left what is usual for it), sequences and fusions are built.
- A rate is judged against its own key's past and nothing else, three buckets
  late, and has been measured only on made-up series
  ([packs/README.md](packs/README.md#a-rate-that-departed) has the numbers).
  The buckets Helios was stopped for are not judged, so its own outage is not
  told of as every key going quiet. Something gone `silent` has no such care
  yet: a key quiet only because Helios was is told of as silent.
- A fusion's accounts are of one thing by having the same values in the same
  columns. Two logs that name a host differently are not fused until Helios
  knows they are one host (DESIGN 7).

### Deriving again

A derivation can be run again over what is stored, to see whether it makes what
it made, or what a change to it would change:

```bash
./target/release/helios derivation replay sshd/password_guessed --from 7d
```

```bash
./target/release/helios derivation replay sshd/password_guessed --from 1h --as my_password_guessed.yml
```

```text
sshd/password_guessed  One address kept failing to log in to one account
aggregate as sshd.password_guessed, run as the text given has it
events that began from 2027-01-01T04:28:08.354075Z to 2027-01-01T05:28:08.354075Z
read 6 of sshd, from 2027-01-01T04:22:38.354075Z to 2027-01-01T05:28:08.374498Z
makes 1; the table holds 1
         0 the same
         1 changed
         0 made now and not stored
         0 stored and not made now
stored: 1 made by the text f1f2b9de6a92
changed: 2027-01-01T05:25:00Z {"address":"203.0.113.9","user":"root"}, of 5
  severity: was "Medium", now "High"
  severity_id: was 3, now 4
```

(The layout is what a test's run printed; the names and numbers here are put in
by hand to show it.)

It starts with nothing held, reads the events the derivation reads in the order
Helios received them, and closes windows as they were closed when the events
arrived. Events are matched by `metadata.uid`, which is the same whatever the
text, and the newest telling of each is compared, leaving out when Helios said
it and which text did. `--from` and `--to` are by when a derived event began;
reading starts earlier and ends later by as long as the derivation may hold
anything. `--json` gives it all, with a few events of each kind whole.
`POST /v1/derivations/{pack}/{name}/replay` is the same.

What to know about it:

- Nothing is written. It says what differs; it does not correct the table, and
  it does not run by itself when a derivation changes.
- It runs one derivation. Where that reads another's events, it reads them as
  they are stored.
- Events are as they were mapped when they were stored. It says nothing of what
  a changed mapping would change.
- What learns what is usual (`new`, `silent`, a rate) begins with nothing at the
  start of what it reads, where the running one has learnt for as long as it
  has run. The answer says so, and differences at the start may be that alone.
- An event still open says as much as there was when it was told of, which
  depends on how events arrived together. The answer counts those.
- Interactions and bindings make rows of the graph's tables and not events, and
  are not run again.
- One replay takes ten minutes at most and compares 200,000 events at most.
- `--as-it-happened` takes the events in the order they happened and not the
  order they were received, as history is taken in (below): what that would
  make, beside what the table holds.

### Taking history in

Derived events and edges are made of events as they arrive, and an event that
arrives after its window has closed is late and makes nothing. So the old logs
of a source that has just been connected are kept, under the times they say,
and nothing is made of them: no edges, no sessions, no counts. `helios
derivation list` says so, as `received after their window had closed`.
Taking their history in makes what they would have made (DESIGN 6.7):

```bash
./target/release/helios derivation backfill sshd/user_to_host --from 31d --to 2027-01-02T14:29:00Z --by ada --note "a made-up month"
```

```text
interaction sshd/user_to_host: An account was logged in to on a host over SSH, or tried
names mean what dhcp/lease said they did
2026-12-02T14:29:00Z to 2026-12-03T14:29:00Z: read 0, made 0, 0 held already, 0 new in 0 rows, nothing to write
2026-12-03T14:29:00Z to 2026-12-04T14:29:00Z: read 881, made 881, 0 held already, 881 new in 881 rows, written
2026-12-04T14:29:00Z to 2026-12-05T14:29:00Z: read 893, made 893, 0 held already, 893 new in 893 rows, written
...
2027-01-01T14:29:00Z to 2027-01-02T14:29:00Z: read 936, made 936, 0 held already, 936 new in 936 rows, written
in all: read 20637, made 20637, 0 held already, 20637 new in 20637 rows
note: nothing is said of what was written: no rule, baseline or pattern was asked about it, it is not in the feeds, and what reads this dataset has not been given it
```

(From a run on a made-up month of logins, sent that day: `helios bench
--logins 300 --moved 12`.)

It runs the derivation over what is stored in the order it happened, each
event as if Helios had received it then, starting with nothing held, and
writes what it makes that the derivation's table does not hold: events to its
own table, an interaction's rows to the table of edges, which the graph takes
at once. It asks a day at a time (`--at-a-time`); each asking reads a little
before and after its day, by as long as the derivation may hold anything.
`--to` must be far enough back that the running derivation is done with that
time: no later than now less its window and its wait. `--dry-run` says what
would be written and writes nothing. `POST
/v1/derivations/{pack}/{name}/backfill` with `{"from", "to", "by", "note",
"write"}` is one asking.

What to know about it:

- What the table holds is left as it is. A derived event is known by its id,
  which is the same whenever it is made, so asking twice writes once, and
  history taken in never changes what was made as events arrived. It does
  not correct either: send all the old logs first, then take their history
  in. Logs of another source that arrive after a stretch was taken in are
  not added to the events already made of it.
- Nothing is said of what is written. No rule, baseline, pattern or ring is
  asked about it, nothing of it is in the [feeds](#feeds), and no signal is
  made. To ask a detection about history, [replay it](#detections-and-signals).
- It runs one derivation. What reads another's events is taken in after it,
  and reads what was written for it.
- Names mean what they meant: the bindings that are running run beside it
  over the same time, so an address in an old login is the interface it was
  lent to then. Bindings themselves are not taken in, and `/v1/graph/meant`
  does not learn from it what a name meant a month ago.
- It believes the time an event says. What learns what is usual (`new`,
  `silent`, a rate) begins with nothing at the start of what it reads.
- Each asking that wrote anything is kept, with who asked: `helios derivation
  backfills`, `GET /v1/backfills`. It is the only account of which rows were
  not made as their events arrived. Whoever asks must be allowed to read what
  the derivation reads and what it makes, which for edges is the graph.
- One asking writes half a million rows at most and takes ten minutes at
  most; it writes nothing unless it finishes. It is asked of the node that
  keeps the store.
- Sending the old logs is as it was: each is an event as it arrives, and a
  detection that is on is asked about it then.

### The graph

A pack's interactions say of an event who did what to what, and how it went
([packs/README.md](packs/README.md#interactions); DESIGN 7). Each is an edge
between two entities, counted by the minute and kept as a row of the table
`edges`. The `sshd` pack has three: the address a login came from, and the
account it named, each to the host, with whether it worked; and the account
to the address it came from, which it `used`.

A pack's bindings say what a name meant, and from when
([packs/README.md](packs/README.md#bindings); DESIGN 5.3). The `dhcp` pack has
one: the address a DHCP server lent, and the interface it lent it to, by its
hardware address. An edge whose end is a name that was bound when it happened
is an edge of what the name meant: a login from `10.0.4.17` at nine is the
login of the interface that had `10.0.4.17` at nine, whoever has it now. The
row keeps the name (`subject_was`, `object_was`), and every change of what a
name means is a row of the table `bindings`.

```bash
curl -sS 'http://127.0.0.1:8760/v1/graph/neighbours?entity=host:web-1&direction=in&outcome=failed'
curl -sS 'http://127.0.0.1:8760/v1/graph/between?subject=address:203.0.113.9&object=host:web-1'
curl -sS 'http://127.0.0.1:8760/v1/graph/meant?name=address:10.0.4.17&at=2026-12-29T09:30:00Z'
curl -sS 'http://127.0.0.1:8760/v1/graph/walk?entity=address:203.0.113.9&from=2026-12-29T09:00:00Z&outcome=succeeded,unknown'
curl -sS 'http://127.0.0.1:8760/v1/graph/path?subject=address:203.0.113.9&object=host:db-1&from=2026-12-29'
./target/release/helios query "SELECT subject, object, outcome, sum(\"count\") FROM edges GROUP BY 1, 2, 3"
```

`neighbours` gives what an entity did (`out`) and what was done to it (`in`):
each other entity, what was done, how it went, how many times in the time
asked about (`from`, `to`), when first and last, and when first ever.
`between` gives what one entity did to another, in the time asked about and
ever, with how many entities have done that to the object and to how many the
subject has done it: whether the edge is new, and whether it is one of few.
`meant` gives what a name meant at a time, or now: what it was bound to, what
that comes to once every name on the way is followed, and what else it has
meant in the last three days. Both of the others give, with each entity, the
names it went by in the events (`written_as`). An entity is written
`kind:name`. Agents ask the same questions over MCP (`graph_neighbours`,
`graph_between`, `graph_meant`, `graph_walk`, `graph_path`, `graph_reach`,
`graph_shares`, `graph_profile`, `graph_resembles`, `rings`).

`walk` follows edges from an entity, and only ever in the order they happened
(DESIGN 7.4). Forward (the default) it gives what followed: each entity that
could have been reached, the edge it was reached by, and the earliest that
could have been. With `way=backward` it gives how something came about: who
did something to the entity, who had done something to them before that, and
the latest each could have set out. A host's connection at noon did not follow
from a login to it at one, and is not in the answer. `path` asks the same of
two entities: whether a chain of edges leads from one to the other, each later
than the one before, and which chain arrives first.

- Begin a forward walk at `from` and a backward one at `to`. Left out, a walk
  takes in everything ever held.
- `outcome` and `predicate` keep a walk to the edges that went one of those
  ways or did one of those things, with commas between several:
  `outcome=succeeded,unknown` leaves out what was refused.
- `depth` is how many steps, four unless given and eight at most. `deeper` says
  the walk stopped there with further to go. `limit` is how many entities a
  walk gives, a hundred unless given; `more` says there were others.
- A step is what could have followed, not what did: Helios knows that the
  login came before the connection, and not that one caused the other.
- `approximate` on a step says the edge was seen many times in a stretch the
  walk came into part way, and only its first and last times are kept. The time
  given is the one that is certain, so a walk never claims an order it cannot
  show, and may miss a step that was really in order. Edges are kept by the
  minute for two days, by the hour for ninety and by the day beyond, so this
  is rare for what is recent and usual for what is old.
- A walk reads half a million edges at most. Past that a walk says `more`, and a
  path says it is not `whole`: no path found is then not no path.

`reach` asks something else: not what happened, but what could
(DESIGN 7.1, 7.5). From one entity or several, with commas between them, it
gives what they could get to and how many steps away each is:

```bash
curl -sS 'http://127.0.0.1:8760/v1/graph/reach?entity=host:web-1,user:deploy&depth=4'
```

Three things make a step possible, and each thing reached says which (`how`)
and from what (`from`):

- `did`: the one before did this to it, and it worked, so it can again. The
  account that logs in to the database host can log in to it tomorrow.
- `left_there`: it is an account, a key or a service that logs in to the one
  before, and whoever holds a host can take what logs in to it.
- `rests_on`, `connects_to`: Nomos says it rests on the one before (it runs
  on it, is part of it, depends on it), or that the one before connects to
  it. `is` joins an entity to the item of Nomos's it is, at no steps.

`systems` is the systems of Nomos's that puts within reach, the most critical
first and each at its nearest, and `nearest_critical` the nearest of `tier_1`.
What to know about it:

- It is what is possible by what Helios has seen and what Nomos describes. It
  does not say a step will be taken, nor that a control would not stop it, and
  it knows of no way in that has never been used and Nomos does not state.
- What was done counts for ninety days, or since `from`. `depth` is three
  steps unless given and six at most; `deeper` says there is further to go.
  Fifty ways are followed from any one thing and a hundred things given
  (`limit`), and `more` says there were others.
- `nearest_critical` is `null` where no critical system is that near. Where
  `nomos` is false, or `more` or `deeper` true, that is not there being none.
- Only an interface is an item of Nomos's to Helios, by its hardware address,
  so a host a log names does not yet lead into Nomos's structure.

`shares` asks what an entity has in common with others that few have
(DESIGN 7.1). An entity carries what it `used` and it worked: the address an
account came from, a key it presented. Two that carry the same thing share
it:

```bash
curl -sS 'http://127.0.0.1:8760/v1/graph/shares?entity=user:deploy'
```

```json
{"entity": "user:deploy", "known": true, "carries": 3, "too_common": 1, "bound": 5,
 "shares": [{"with": "user:ann", "weight": 1.0,
             "through": [{"observable": "address:10.0.4.17", "carriers": 2, "weight": 1.0,
                          "both_since": "2026-12-29T09:14:02.000000Z",
                          "both_until": "2026-12-30T17:40:11.000000Z"}]}],
 "more": false, "from": "2026-10-01T00:00:00.000000Z", "to": null}
```

- **Only the rare counts.** A thing more than five carry joins nobody
  (`bound`, up to fifty): the office's outbound address is carried by
  everyone behind it and says nothing. `too_common` is how many of the
  entity's things that left out. A thing only two carry weighs 1, and one
  that five carry 0.25.
- **A share accuses nobody.** One person has two accounts and a household one
  address. It is something for a reader or a detection to weigh, and it is
  what rings will be found from (step 7).
- Only use that worked counts. An address that tried three names and was
  refused each time has not made three accounts share it.
- It looks back ninety days unless `from` says, over the edges in memory, and
  through the thousand things the entity used last.
- Where DHCP said which machine held an address, what is carried is that
  machine's interface and not the address, which is lent to the next.
- An address the whole Internet is behind (a carrier's gateway, a VPN's exit)
  can be carried by just two of your accounts and look rare. Helios knows how
  many of *its* entities carry a thing, and nothing of the world's.

`profile` sums up what an entity did over a time (DESIGN 7.2): how many
times, on how many days and to how many things, how many were refused, at
what hours of the day and days of the week, what it did to what kind of thing
and how it went, and day by day.

```bash
curl -sS 'http://127.0.0.1:8760/v1/graph/profile?entity=user:deploy&from=2026-12-01'
```

`resembles` asks who acts like an entity beyond what its peers do
(DESIGN 7.1):

```bash
curl -sS 'http://127.0.0.1:8760/v1/graph/resembles?entity=user:deploy'
```

An entity's peers are the others of its kind that did at least twenty things
in the time asked about. How alike two are is how far their hours of the day
and their mix of what they did point the same way, from nothing to one. That
is set against how alike each of the two is to everybody else. A team that all
keep office hours are alike, and none resembles another, since that is what
their peers do. Two that keep the same odd hours where nobody else does
resemble each other: `resembles` lists those whose likeness is three spreads
past what is usual, for the entity and for the other both.

`takes_turns` lists those busy on its quiet days and quiet on its busy ones,
where the two together are at least twice as steady as either alone: accounts
worked in shifts, or one load split across several to keep each under a line.

- **A resemblance accuses nobody**, as a share does not.
- Both look back ninety days unless `from` says. That is as long as the hour
  of a thing is kept: edges are by the minute for two days, by the hour for
  ninety and by the day beyond, so a profile of last year says the days and
  has `hours_of` at nothing, and likeness there is by the mix alone.
- Hours are by the clock in UTC. Nothing knows where an account's person is.
- A profile counts what the entity did, and not what was done to it.
- With fewer than ten peers nothing is known of what peers usually are:
  `usual` is null and nobody resembles anybody. `enough` is false where the
  entity itself did too little. At most two thousand peers are compared, those
  that did the most (`peers_left_out`).
- Because a likeness must be rare, three accounts alike among a dozen are not
  found, and the same three among thirty are. Taking turns needs fourteen days
  between the first and the last of either.
- The thresholds (twenty, ten, three spreads, minus a half, twice as steady)
  are guesses, and have been tried on made-up activity only.
- It is worked out when asked, from the edges in memory, by reading every
  edge of every peer. Profiles are not yet kept, so one is only as old as
  the edges are.

#### Rings

A ring is a set of entities tied together more tightly than chance allows
(DESIGN 7.3): accounts that come from one address nobody else does, two that
each approve the other's changes, accounts worked in shifts. Helios looks for
them once an hour over the last ninety days of the graph, and when asked:

```bash
helios ring find          # look now
helios ring list          # those that stand; --all for those gone too
helios ring show 1        # who is in it, since when, and what ties them
curl -sS http://127.0.0.1:8760/v1/rings
curl -sS 'http://127.0.0.1:8760/v1/rings?entity=user:deploy'
```

What ties two entities, and what each counts for:

| Tie | Counts for |
|---|---|
| They share a thing few carry (`shares`) | One over how many others carry it: 1 where only the two do, a half where three do, a quarter where five do. Several things add up |
| Each did to the other what the other did, and it worked | A half |
| They take turns (`resembles`) | A half |
| They act alike beyond what their peers do (`resembles`) | A quarter |

Two are **joined** when what ties them comes to a half. A ring is everything
joined to each other, directly or through others: two at least and fifty at
most. Acting alike is the least sure of the four, so alone it joins nobody; it
makes up the difference where four or five share one thing.

- **A ring accuses nobody.** Two accounts of one person that come from their
  home address are a ring. `bonds` says why each two are tied; read it first.
- **A signal on a member is a signal on the ring**, once however many members
  it names. The ring is named `ring:1` where an entity is named, and has a
  score, alerts and a place in cases as any entity does. So two detections
  that each fired once on a different member add up on the ring where neither
  member has enough. When a ring is found, or gains a member, its signals are
  added up again from the table: what was known of its members before counts.
- **A ring's marks are the things its members are joined by sharing.** When
  somebody who is not a member uses one and it works, that is a row of
  `signals` of kind `indicator`, `ring/mark_used`, of medium severity, on them,
  on the thing and on the ring (DESIGN 9.4). It is said once for the three of
  them from start to stop. Marks are kept with their rings, and are not rows of
  the table [`indicators`](#indicators).
- **A ring is the same ring while it keeps members.** Found again, it is the
  ring it shares the most members with, and keeps its number. Members are kept
  with when each joined and left. One that nothing found shares a member with
  is gone, and can still be read. Where two are found as one, the smaller is
  gone into the other.
- **A ring that stands holds more easily than one forms**: two of its members
  stay joined while what ties them comes to a quarter. Otherwise three that
  share one address would stop being a ring on the day a fourth came from it.
  The fourth is a signal on the ring that day, and is not a member: a third of
  a share does not join anybody without something else.
- A case that has an alert on a ring says under `rings` who is in it and what
  ties them, and its `signals` are those on the ring's members.
- Only accounts, services and keys are compared for how they act. Anything
  can share, and any two of one kind can do to each other.
- More than fifty joined is no ring, and is counted (`too_large`): something
  taken for rare was not.
- The search reads the whole graph and compares every two of a kind. While it
  reads, new edges wait to be added to the graph. How long that takes on a
  large graph is not measured.
- Every number here is a guess.

A pack's patterns say what to make of an edge and the graph around it
([packs/README.md](packs/README.md#patterns); DESIGN 9.2). Each is a file of
Rego that declares which edges it is about and what it needs to know of them:
what one end did in the hour before, whether the two have met, what led here,
what Nomos says of them. Helios answers those from the graph and hands the rule
the answers. The `sshd` pack has two: an address let in to a host within an
hour of being refused at three others, and a login made or tried to a decoy.
It has two more that are asked by the clock, below.

```bash
./target/release/helios pattern list
./target/release/helios pattern try sshd/let_in_after_refusals --from 7d
./target/release/helios pattern enable sshd/let_in_after_refusals --note "two found last week, both the scanner"
./target/release/helios query "SELECT time, detection, entities, json_get(event, 'found') FROM signals WHERE kind = 'pattern' ORDER BY time DESC LIMIT 20"
```

A pattern does nothing until a person turns it on, and is turned on only once
it has been tried, as the text it now is, over the edges that are stored:
`try` says how many edges it is about, in how many it found something, and
shows the first twenty. From then on it is asked about each such edge as the
edge is told of, and what it finds is a row of `signals` of kind `pattern`,
written in the same commit as the edge, which lands on its entities as any
signal does. The same is at `GET /v1/patterns` and
`POST /v1/patterns/{pack}/{pattern}/try`, `/enable` and `/disable`.

- A pattern has three answers and not two: found, nothing found, and nothing
  found where something it asked could not be fully answered. The third is
  counted apart (`unknown`) and is not a pass: a pattern that asks Nomos about
  a host Nomos cannot be matched to has not learnt that the host is fine.
A pattern **on a schedule** (DESIGN 9.7) is asked by the clock and not of an
edge: of each ring that stands, or each entity of a kind, over as much as
four hundred days of what the graph holds. `sshd/slow_guessing` is asked of
every address once a day and finds one refused a few times a day on a week
of days or more, which nothing that counts by the minute sees;
`sshd/ring_around_the_clock` is asked of every ring and finds accounts that
share an address and are used in eighteen hours of the day between them,
none of them alone. They are tried and turned on as the others are: a trial
asks now and makes no signal. Once on, one is asked when it is due (Helios
looks every five minutes for any that are), and `helios pattern run
<pack>/<pattern>`, or `POST /v1/patterns/{pack}/{pattern}/run`, asks it at
once. What it finds is a signal of kind `pattern` on the ring or the entity,
said once and not again while it goes on being found; what stood at the
last asking is kept in `patterns.json` with what was decided.

- `--pattern-data <file>` gives the patterns what the deployment says of
  itself, as JSON: `{"decoys": ["host:files-old", "user:svc-backup"]}` is what
  `sshd/decoy_login` reads. Without it that pattern finds nothing. The decoys
  are Nomos's to say (DESIGN 9.2), and it does not publish them yet.
- A trial judges each stored edge against the graph as it is now. A pattern
  looks back from its edge, so that is what it would have been answered then,
  except that an old edge is answered from stretches since widened to the
  hour or the day, and "how many others" counts those who came after. It
  stops at 200,000 edges and says so.
- A pattern is asked about an edge once, when the edge is told of, a minute or
  two after its events. What happens after that does not bring the question
  back: "let in, and then went on to three more hosts" is asked of the edges
  to those hosts, looking back.
- Edges are by the minute. Two things in one minute have no order within it,
  and a refusal in the same minute as the login counts as before it.
- A rule that takes more than a tenth of a second on an edge is stopped, and
  counted under `failed` with why. A pattern is run in the server and on every
  edge it is about, so one that asks for a wide neighbourhood of a busy
  entity costs what that costs: nothing yet measures a pattern before it is
  turned on but the time its trial takes.
- After a crash, edges that were only in the log are judged again when it is
  read, by the patterns that are on then and the graph as it is then.
- `GET /v1/stats` says under `patterns` how many there are, how many are on,
  and what they have made of the edges since start.

With `--baselines`, Helios says when an edge is new or at an odd hour
(DESIGN 9.3), by counting what the graph has seen. Each is a row of `signals`
of kind `baseline`, of low severity, with the two ends of the edge as its
entities:

- `baseline/new_edge`: a subject did something to an object for the first
  time, and one of the two has been seen for a week with no more than ten
  others of the kind. A third account logging in to a host two log in to is
  said; one more address reaching a web server thousands reach is not. The
  signal says which way it is new (`new_to_object`, `new_for_subject`) and
  how many others there were.
- `baseline/unusual_hour`: a subject did something in an hour of the day,
  by UTC, that it was not seen in or beside on any of the days it was seen in
  the four weeks before, having been seen on fourteen of them. It is said
  once for the hour.

```bash
./target/release/helios query "SELECT time, detection, entities, json_get(event, 'found') FROM signals WHERE kind = 'baseline' ORDER BY time DESC LIMIT 20"
```

A baseline does not alert by itself: its signals are weak, and are for adding
up with others on the same entity (see Alerts and cases). The counting goes on
whether or not
`--baselines` is given, so that turning it on has something to judge by.
`GET /v1/stats` says under `baselines` what they judge by and how many of each
they have found since start.

Told where [Nomos](https://github.com/mikecb/nomos) is, Helios reads what Nomos
says the estate is and says it of what it has seen (DESIGN 5.3, 13.1):

```bash
HELIOS_NOMOS_TOKEN=… ./target/release/helios serve --nomos-url https://nomos.example
```

It reads three of Nomos's feeds, `catalog`, `structure` and
`inventory-changes`: a snapshot of each once, then every five minutes
(`--nomos-every`) whatever came after the cursor it has. An interface whose
hardware address an item of Nomos's has is that item, and every answer above
then carries, beside the entity, `nomos`: the item's id, class and label, the
systems it is in with each one's name and how critical Nomos holds it to be,
and what the item rests on. `nomos` is `null` for an entity that matches
nothing, which is not Nomos saying there is no such thing. `GET /v1/stats`
says under `nomos` how much is held, where each feed was read to, and why the
last reading of a feed failed where it did. Helios writes nothing to Nomos.

The table is the record. The graph in memory is read from it at every start
and added to as rows are stored, and a row told of twice after a crash is
counted once. What to know about it:

- An edge is there a minute or two after its events: a row is written when
  its minute is over.
- A name is resolved once, when its edge is written, by what was known then.
  A lease heard of after the edge was written does not change the edge: the
  edge is of the address, and stays so. Nothing does it again.
- A name is resolved by when the first of a minute's events happened. An
  address that changed hands within the minute is the first holder's for that
  minute.
- What a name meant is held in memory for three days after it stopped, which
  is longer than any edge can wait to be written. Further back, the table
  `bindings` says.
- A DHCP server's log does not say how long a lease is for. The `dhcp` pack
  takes a day, renewed by every grant; a lease longer than two days that is
  never given up is forgotten a day after it was last granted.
- The name a client gives a DHCP server is not used: it is the client's word.
- Only a hardware address ties an entity to an item of Nomos's, since that is
  the one key Nomos's feeds give that a log also does. A host named in a log,
  an account and a cloud resource are not yet anything of Nomos's.
- What Nomos says is what it said at the last reading, said of every answer
  whenever the events were: an item that changed systems last week is shown in
  today's. A person who owns a system is not kept.
- An answer of Nomos's is taken whole or not at all, and a feed that cannot be
  read leaves what was held as it was. Nothing yet raises that beyond
  `GET /v1/stats` and the log.
- The token is sent only over https, or to this machine. What was read is one
  file in the data directory, written again whenever a reading changes it,
  which has been tried with a handful of items and not with a large estate.
- The reader has been run against a stand-in that serves feeds as Nomos's
  documents and code say it does, and not against a running Nomos.
- The baselines' week, ten others and fourteen days are fixed, and are
  guesses: they have been tried on made-up logins and not measured on real
  ones, and nothing yet replays a baseline over what is stored before it is
  turned on, as a rule is replayed.
- What is new is new since Helios began to count: the first week after a
  source is added, nothing about it is said. Peers are the others of one kind
  that did the same thing to the same object, or had it done by the same
  subject; a group Nomos knows, as the members of a system, is not used yet.
- An edge told of late, for a time before what is held, is not judged. A
  subject's hours are held for a quarter of a million subjects and things
  done unless told otherwise (`graph.hour_profiles_not_held`), and are by
  UTC: a subject whose day moves with the clocks in spring is an hour out,
  which the hour either side allows for.
- After a crash a change of what a name means may be in `bindings` twice.
- A stretch is kept as narrow as it was told of for two days, then by the
  hour for ninety, then by the day. A question about part of a wide stretch
  is answered with the whole of it, and `approximate` says so.
- It holds a million edges unless told otherwise, and says in
  `GET /v1/stats` how many rows it did not take (`graph.edges_not_held`).
  They are in the table. At start it reads the whole table, which will not do
  for a large one.
- No shipped pack makes an edge from one host to another, so a walk of more
  than one step, and a pattern that asks for one, have been tried on made-up
  edges and not on a pack's.
- The patterns DESIGN 9.2 lists that are not built: reaching a critical
  system from an entity with open signals, a grant never used and now used
  (Nomos publishes no grants), what is tried next following from what the
  last try revealed, and everything about rings.

### Models

A rule says what is wrong, and somebody had to know it to write it. A model is
told what to watch and learns from what is stored what is usual
([DESIGN](DESIGN.md) 9.3). A pack keeps its models beside its rules, each with
cases; [packs/README.md](packs/README.md#models) says how one is written.
There are three kinds: `sequence` and `embedding`, with a model of each in
the pack for an AI model's API, and `link`, with one in the pack for sshd:

```bash
helios model list
```

```text
off      ai-api/client_unlike_its_own             embedding  medium    An account was used by a client unlike any it has used
         reads ai.api by user, over 30d, asked every 1h
off      ai-api/order_of_requests                 sequence   medium    An account's requests came in an order no account's do
         reads ai.api by user, over 30d, asked every 1h
off      sshd/host_none_like_it_use               link       medium    An account logged in to a host that none like it use
         reads the edges sshd/user_to_host makes, user authenticated_to host, over 30d, asked every 1h
```

The second reads the last thirty days of requests and puts each account's in
order, each request called by what was asked of which model, how it went, how
much came back and how long after the account's last. From the first three
quarters it counts what follows what. Then every request has a surprise: little
for what nearly always comes next, much for what never has. An account's score
for an hour is the mean surprise of its five most surprising requests in a
row, and it is said of an account whose score is beyond 99.9% of the hours of
the last week and a half, which is the part it did not learn from. It reads no
prompt and no reply.

**Its baseline.** Beside every model Helios runs the simplest thing that could
be done in its place, on the same events and with a line drawn the same way.
For this one that is how rare each request is by itself, with nothing
remembered of what came before. What the baseline says is counted and shown
beside what the model says, everywhere: a model is worth turning on for what
it says that its baseline does not.

A model is held to what a rule is. It does nothing until it has been tried on
what is stored, as the text it now is, and a person has looked:

```bash
helios model try ai-api/order_of_requests --back 3d --by ada
```

```text
ai-api/order_of_requests, version be78301705785fc7
fitted on 190288 things done from 2026-11-30T01:28:53Z to 2026-12-22T13:28:53Z, which were 90 different things
its line is at 8.43 bits a thing done, which 99.9% of 10312 periods of what was usual were under; its baseline's is at 10.33
since 2026-12-30T01:28:53Z: 4176 periods of an entity's judged
the model says something of 14 entities, its baseline of 8, both of 2
  user:acct_ana: 15.3 bits a request over its worst run, beyond 100.00% of what was usual; its baseline says so too
      2027-01-02T00:37:40Z  messages.create large-2 answered 4000+ <10m           17.9 bits, 12.6 by itself; followed this 0 times of 32
      ...
  user:acct_r1: 15.2 bits a request over its worst run, beyond 100.00% of what was usual
      2026-12-31T10:23:40Z  messages.create large-2 answered 4000+ <1d            15.2 bits,  7.9 by itself; followed this 0 times of 0
      2026-12-31T14:23:40Z  messages.create large-2 answered 4000+ <1d            15.2 bits,  7.9 by itself; followed this 0 times of 0
      2026-12-31T18:23:40Z  messages.create large-2 answered 4000+ <1d            15.2 bits,  7.9 by itself; followed this 0 times of 0
      2026-12-31T22:23:40Z  messages.create large-2 answered 4000+ <1d            15.2 bits,  7.9 by itself; followed this 0 times of 0
      2027-01-01T02:23:40Z  messages.create large-2 answered 4000+ <1d            15.2 bits,  7.9 by itself; followed this 0 times of 0
  ...
only its baseline says something of: user:acct_u0058, user:acct_u0078, user:acct_u0198, user:acct_u0248, user:acct_u0278, user:acct_u0288
The trial is kept. `helios model enable ai-api/order_of_requests` turns it on.
```

That is a made-up month with a pack's planted attacks sent among it. `acct_r1`
is one account of a planted campaign: a long answer every four hours, round
the clock. Each request is one that plenty of accounts make, 8 bits by itself,
which is why the baseline says nothing of it. No account asks for long answers
hours apart, one after another, which is what the model says. `acct_ana`'s key
got out, and what was done with it is rare enough by itself that the baseline
says so too.

```bash
helios model enable ai-api/order_of_requests --by ada --note "tried over three days"
helios model run ai-api/order_of_requests
helios model disable ai-api/order_of_requests --by ada
```

Turned on, it is asked every hour by the node that leads, and what it finds is
a row of `signals` of kind `model`: the account, its score and the line, how
much of what was usual was under it, whether the baseline said so too, and the
five requests it rests on. A signal lands on its account as a rule's does and
adds up with the others there; a model tells nobody by itself. `helios model
run` asks it now. The same is at `GET /v1/models` and `POST
/v1/models/{pack}/{model}/try`, `enable`, `disable` and `run`, and a model is
tried and asked only by whoever may read its dataset
([above](#who-reads-what)).

An account it has said something of is not said again until a day has gone by
with nothing found of it. And it is left out of what is usual for as long as
the model reads back, or an attack that went on would become what is usual and
the accounts that joined it later would not be seen.

**The other kind weighs a text.** `client_unlike_its_own` reads what each
request says it was sent by, and weighs it against what the same account's
requests said before. A text is turned into numbers such that texts that are
alike come to numbers that are near each other; one the account has used
scores nothing, and one it has not scores its distance from the nearest it
has, between nought and about one. A program's next version is a little new.
Somebody else's program, using a key that got out, is new altogether. Its
baseline asks only whether the account ever used that client, which is true
of every new version of everything.

```text
ai-api/client_unlike_its_own, version 45eedcd71d476426
read 201276 events from 2026-12-01T02:34:44Z to 2026-12-23T14:34:44Z before it weighed any, in which were 56 different texts
weighs a text by how far it is from anything it had used, by local (trigrams of characters, 256 numbers)
its line is at 0.13, which 99.9% of 10391 periods of what was usual were under; its baseline's, which counts the texts of a period that were never used before, is at 1
since 2026-12-31T02:34:44Z: 2813 periods of an entity's judged
the model says something of 16 entities, its baseline of 0, both of 0
  user:acct_u0000: a text 1.06 from anything it had used, beyond 100.00% of what was usual
      2027-01-01T14:55:18Z  aiohttp/3.9.5                                1.06 from acme-sdk-js/0.30 node/22; in 44 of its 44 events of the period
  ...
  user:acct_u0084: a text 1.00 from anything it had used, beyond 100.00% of what was usual
      2027-01-01T10:17:37Z  okhttp/4.12.0                                1.00 from acme-sdk/1.3 python/3.13; in 16 of its 20 events of the period
      2027-01-01T09:56:47Z  acme-sdk/1.4 python/3.13                     used before; in 4 of its 20 events of the period
  ...
  user:acct_u0204: a text 0.14 from anything it had used, beyond 99.94% of what was usual
      2026-12-31T06:37:19Z  acme-sdk-js/0.32 node/20                     0.14 from acme-sdk-js/0.31 node/20; in 12 of its 12 events of the period
  ...
The trial is kept. `helios model enable ai-api/client_unlike_its_own` turns it on.
```

That is a made-up month in which twelve accounts' keys were used by somebody
else over the last day. The first twelve it names are those. The last four
are accounts that went over to a new version, which scored just over its
line: read the score, and not only who is named.

What turns a text into numbers is Helios's own unless it is given another,
and Helios's own counts every three characters in a row: it knows how texts
are spelled and nothing of what they mean. That is enough for what is named
by its maker and version. `helios serve --embedder-url
http://gpu.example:11434 --embedder-model all-minilm` asks something that
answers as Ollama does in its place, on the machine that has the GPU. What
is sent there is the texts of the one column the model names, a text once,
with nothing of who used it or when; whoever runs it sees them. By another
embedder a model is another model, and is tried again before it is on.

With `like` and a list of texts, a model of this kind asks the other thing
embeddings are for: how like something known a text is, whoever used it
([packs/README.md](packs/README.md#a-model-that-weighs-a-text)). No pack has
one yet.

`helios bench --ai-api 300` sends a running Helios a made-up month of such an
API, as three hundred accounts of a few kinds might use one, to try the models
on, and `--leaked 12` has twelve of their keys taken on its last day: see
[Measured so far](#measured-so-far) for what the models made of them.

**The third kind reads the graph.** `host_none_like_it_use` reads no events.
It reads the edges the derivation `sshd/user_to_host` has made of them: which
account logged in to which host, and when it first did. Most accounts log in
to the same few hosts as the people they work with, and a host new to one of
them is nearly always one the others use already. So each host that is new to
an account is weighed by who else logs in there. The accounts like it are
those that log in where it does, a host counting for less the more accounts
use it; the new host is as surprising as little of that likeness lies with
accounts that already use it; and an account's score for an hour is the
surprise of all its new hosts of the hour added up. Its baseline goes only by
how few accounts use the host at all.

```text
sshd/host_none_like_it_use, version 56f834374a19d306
read 13931 stretches of edges from 2026-12-01T03:46:12Z to 2026-12-23T15:46:12Z before it weighed any, to 262 different hosts
weighs an edge that is new by how many of those like its user have it
its line is at 6.14 bits, which 99.9% of 4045 periods of what was usual were under; its baseline's, which goes by how few have the edge at all, is at 10.87
since 2026-12-31T03:46:12Z: 1574 periods of an entity's judged
the model says something of 13 entities, its baseline of 18, both of 12
  user:u0189: new edges that come to 40.2 bits, beyond 100.00% of what was usual; its baseline says so too
      2027-01-01T12:04:11Z  host:h022-02                  13.5 bits,  8.6 by how few do; none of the 150 like it do
      2027-01-01T11:47:22Z  host:h009-00                   7.8 bits,  9.3 by how few do; 1 of the 150 like it do, user:u0097 the most like
      2027-01-01T12:22:59Z  host:h007-01                   7.8 bits,  8.3 by how few do; 1 of the 150 like it do, user:u0079 the most like
      2027-01-01T12:45:58Z  host:h010-02                   6.2 bits,  8.1 by how few do; 3 of the 150 like it do, user:u0007 the most like
      2027-01-01T12:08:11Z  host:h005-04                   4.9 bits,  7.5 by how few do; 4 of the 150 like it do, user:u0057 the most like
  ...
The trial is kept. `helios model enable sshd/host_none_like_it_use` turns it on.
```

That is a made-up month of three hundred accounts in teams of ten, in which
twelve were taken on the last day and used to get in to hosts of other teams.
`u0189` is one of them. The 150 like it are mostly not its team: half of
everybody comes in through the same gateway, which makes them all a little
alike, and that little is why a host one of them uses scores 7.8 bits and a
host none of them does scores 13.5.

A model of this kind needs the edges to be there, and edges are made of
events as they arrive. Where its derivation has not been running for as long
as the model reads back, a month of old logs sent today makes no edges at
all until [their history is taken in](#taking-history-in). `helios bench
--logins 300 --moved 12` sends a made-up month of logins that way, a month
late, and `helios derivation backfill sshd/user_to_host` makes its edges.
With `--into <dir>` it sends nothing: it puts the lines through the `sshd`
pack's own mapping and derivations, as if each arrived when it says it
happened, and writes the edges into a new data directory for `helios serve
--data-dir <dir>` to be started on. Whoever asks a model of this kind must
be allowed to read its dataset and the graph both.

What it does not do:

- It knows nothing it was not shown. An account that does something for the
  first time is surprising whoever it is: on a made-up month it named a
  handful of ordinary accounts beside the planted ones, mostly those that
  seldom ask anything. So it is one more thing that adds up on an account, and
  not something to wake anybody for.
- What is usual was made up here. The thresholds (`beyond`, `run`, what a
  request is called) have been tried on a month I invented and on nothing a
  real API logged.
- It weighs each account alone. That four accounts ask the same thing in
  turn, with their hours fitting together, is not something it sees: it found
  the planted campaign because each account's own rhythm was odd.
- It judges by when things happened, once an hour. A request that arrives
  after its hour was judged is learned from and never judged, and nothing is
  said sooner than the hour's end.
- Each asking reads the month again from the tables: a few seconds for three
  hundred thousand requests and eighteen for three million on this machine,
  and at most five million, beyond which it says so and nothing else. Nothing
  is kept between askings but who it said something of.
- A trial asks as if the model were first asked at the start of what it
  judges and not since. Turned on, it is asked every hour with what it has
  already said left out, which a trial does not copy.
- A client says what it likes of itself. Whoever takes a key and sends the
  account's own client's name is not seen by `client_unlike_its_own`, and an
  account on the day it is made has nothing of its own to be unlike.
- The embedder of Helios's own has been tried on clients and on nothing
  else. One reached over the network has been tried against a stand-in that
  answers as Ollama is documented to, and against no Ollama.
- A model that weighs texts weighs at most fifty thousand different ones at
  an asking. It is not for a column that is different in every event, which
  wants a search that does not compare every text with every other.
- A model of edges reads the edges there are. Of old logs it has nothing to
  say until [their history is taken in](#taking-history-in), which is a
  thing a person does and not something a model asks for. It has been tried
  only on made-up months.
- It goes by one derivation's edges, and by nothing else about who is like
  whom. An account that logs in once to another team's host to help them is
  weighed as one that was taken and did the same: on the made-up months the
  one or two ordinary accounts it named were mostly those.
- How it scores was changed once after it was first measured, on the month
  it was measured on ([Measured so far](#measured-so-far)). That is fitting
  a model to its test, and the months it was then run on unchanged were
  made by the same hand.

### Feeds

Helios publishes what the systems beside it read, in the shape they all
publish in ([FEEDS.md](FEEDS.md); DESIGN 13.2). Seven feeds so far: `agent-work` (what Helios's own agents did, with nothing anybody wrote), `events`,
the derived events of derivations that say `publish: true`; `series`, what
each dataset received an hour and what each key of a published rate did;
`detections`, the cases that are open; `referrals`, the cases Helios asks
Horae about; `usage`, what each account did to what and the day it last
did, for Nomos to set beside what the account is allowed; and `requests`,
what a case asks to have contained.

```bash
curl -sS http://127.0.0.1:8760/feeds/v1/events/snapshot
curl -sS 'http://127.0.0.1:8760/feeds/v1/events/changes?after=1834'
```

A reader takes a snapshot, keeps the cursor its last line names, and asks for
the changes after it. What to know about it:

- Nothing reads them yet but a test that reads as the convention says to.
  Horae reading them is a change to Horae, and Nomos reading `usage` or
  `requests` a change to Nomos.
- The three other feeds of DESIGN 13.2 are not built.
- `usage` says what an interaction's predicate says (`authenticated_to`,
  `read`), by the day. It does not say which permission was exercised in the
  provider's words, nor under which grant: Helios does not know grants.
- An event's `entities` and `system` are null until Helios binds what it sees
  to them.

### What it does not do yet

- More than one node can take records into a store, answer queries of it and
  share the deciding, with the catalog in PostgreSQL and the tables' files in
  S3. But the graph, the cases and the feeds are one node's, a deciding node
  with fewer than six others reads most of every event, and each node's log,
  what its derivations hold and the keeper's cases are on its own disk. Nothing notices a node stopping,
  nothing moves a stopped node's share to another, and what the keeper has
  decided does not move with the store.
- A replay is of one detection, takes ten minutes at most, and is not kept
  beyond its counts. A rule on a derived dataset replays over the events
  that were derived, and not over what the derivation would make now.
- Nothing weighs a replay but the one count that lets a new rule be turned on
  unseen. A person reads it and decides.
- A proposed detection is one Sigma rule for one dataset, in the pack that
  maps it.
- The planted attacks are few and synthetic, and are run through rules only,
  apart from stored events: there are no confirmed cases to draw them from,
  and nothing yet mixes them into history to see whether they stand out of it
  (DESIGN 12.4). A proposal is judged against the attacks of its own pack and
  that pack's rules; a rule in one pack that watches another's dataset is not
  tried when the other's mapping is proposed, and is not counted on.
- The detection agent is started by a planted attack nothing would catch, and
  not yet by a technique nothing watches, a Sigma release or a case no
  detection caught (DESIGN 12.1): Helios does not yet know which techniques
  its detections cover between them.
- A detection that fires on everything writes a signal for everything. Nothing
  bounds it yet but the count in `helios detection list`.
- Compaction merges files and does not sort across them. Rows stay in the order
  they were committed, which is nearly the order of their times.
- A search for part of a word (`raw LIKE '%allor%'`) reads every row in the time
  range. `has_word` and a column's whole value are what the indexes answer.
- The word filters are asked a file at a time. At millions of files they will
  need a summary for each hour or day, asked first (DESIGN 8.2).
- A proposal is for a pack of one dataset. A pack that defines several is
  changed by hand.
- A pattern on a schedule looks back over the edges there are. An event
  that arrives after its minute is over makes no edge, so old logs sent
  today give it nothing to look back over until [their history is taken
  in](#taking-history-in). The two the sshd
  pack ships have been run over months only in their cases, which are made
  up. Each is asked of twenty thousand entities at most, and says when
  there were more.
- The agents have been run only against a stand-in for the Claude API. How
  good a mapping a model writes with these tools, how sound an assessment of
  a case is, and what a run costs, are not measured: DESIGN 12.5's scenarios
  are not built.
- The triage agent reads a case through the same daily allowance of runs as
  every other role: a flood of cases uses it up, and the cases after that
  wait for a person unread. It can refer a case to Horae, and whoever a case
  is about can write what makes it want to: a referral changes nothing in
  Helios, and there are only so many at once.
- The tuning agent narrows a rule's condition and nothing else. It cannot
  change a derivation's threshold or make an exception that ends, and is not
  started by a detection that never fires or by more alerts than people can
  work (DESIGN 12.1).
- What a narrowed rule would stop finding is worked out over the events still
  stored for the time replayed, seven days for a proposal. A signal is
  looked for among true cases by the entities it names and the time it
  happened, and only the first 10,000 are. A true case older than the replay
  is not seen.
- The onboarding agent does not say who owns a source or which system Nomos
  knows it as, since Helios is not yet connected to Nomos. Where it says a
  source belongs in another dataset, that is advice: Helios cannot yet move
  a source's records between datasets.
- An agent's identity is a name Helios gives it. A run Helios starts acts for
  no principal and reads as the machine does, restricted cases included; one a
  person asks for reads as they do.
- People are a file read when Helios starts, each a name and a token: there
  are no groups, no roles beyond who may assign, no sign-in through an
  identity provider, and no changing them or the rules of
  [who reads what](#who-reads-what) without a restart. Access is to whole
  datasets, with no rule for rows or columns. What is asked is kept in a
  table, and no rule detects on it (DESIGN 14).
- Nothing searches what is stored when an [indicator](#indicators) arrives,
  and Helios fetches no feed of them (DESIGN 9.4).
- A decision on a proposal, a detection or a pattern is recorded with the
  name its maker gave and is not checked against anyone: whoever holds a
  token can accept. Of the rules about who may decide what (DESIGN 12.3),
  only the one about a case that names you is enforced.
- Coverage knows sources by the name they send under, not yet as systems
  Nomos knows, and has no list of who ought to be sending: it finds a source
  that stopped, not one that never started. A source going silent is logged
  and counted, and is not yet an event of its own.
- Records that arrived before their dataset had a pack are not made events
  afterwards.
- `events` has only the columns every event has. Asking every source at once for
  `user.name` is not built yet; ask each dataset's table.
- RFC 3164 syslog times carry no zone or year: UTC and the nearest year are assumed.
- An OTLP request is taken whole or not at all: Helios never answers with the
  protocol's partial success. How fast OTLP is taken has not been measured.
- The write-ahead log and the table are on local disk; object storage comes with
  scale-out.

## Working on it

Every pull request and every push to `main` must pass three checks, which are the
same commands to run before pushing:

```bash
cargo fmt --all -- --check
```

```bash
cargo clippy --workspace --all-targets --locked -- -D warnings
```

```bash
cargo test --workspace --locked
```

CI then runs the tests of the store and of the server a second time with the
catalog in PostgreSQL. To do the same, name a server the tests may make
databases in, one for each test:

```bash
HELIOS_TEST_POSTGRES=postgres://helios@127.0.0.1:5432 cargo test --locked -p helios-store -p helios-server
```

And with the tables' files in S3, with `HELIOS_TEST_FILES` naming a bucket the
tests may fill, reached as the `AWS_` variables say. CI uses
[moto](https://github.com/getmoto/moto) as the bucket; the tests that cut the
power or block a directory are of a disk, and pass without doing anything:

```bash
pip install -r interop/s3-requirements.txt
```

```bash
moto_server -H 127.0.0.1 -p 54330
```

```bash
curl -X PUT http://127.0.0.1:54330/helios-test
```

```bash
AWS_ENDPOINT_URL=http://127.0.0.1:54330 AWS_ALLOW_HTTP=true AWS_REGION=us-east-1 AWS_ACCESS_KEY_ID=x AWS_SECRET_ACCESS_KEY=x HELIOS_TEST_FILES=s3://helios-test cargo test --locked -p helios-store -p helios-server
```

The compiler is pinned in `rust-toolchain.toml`, so a checkout and CI build with the
same one; `rustup` fetches it on first use.

Everything that reads bytes from outside (the parsers, the syslog and HTTP framing,
the write-ahead log's reader, `json_get`, and the records a mapping is run on) is
also fuzzed, and so is the filter of words, which is trusted to say what a file
does not hold, briefly on each pull
request and for longer every night. [fuzz/README.md](fuzz/README.md) says what each
target checks and how to run one:

```bash
fuzz/run.sh
```

## Measured so far

DESIGN 17 asks step 1 to measure four things. These are from one cloud machine with
four cores of a 2.1 GHz Xeon, 15 GB of memory and a virtual disk, with the load
generator on the same machine competing for those cores. **They are not from the
NAS**, and not from the larger machine the design asks for; both are still to do.
The records are made up: JSON of 480 bytes, like a cloud audit trail, with about a
seventh of each record random so that it compresses like logs and not like a
repeated string. `helios bench` reproduces all of it.

| | 2,000 records a request, 8 in flight | 10,000 a request, 4 in flight |
|---|---|---|
| Ingest, receipt to queryable | 228,000 records/s, 110 MB/s | 337,000 records/s, 162 MB/s |
| Server cores busy | 1.2 | 1.9 |
| Raw bytes for each server core | 90 MB/s (7.8 TB/day) | 87 MB/s (7.5 TB/day) |
| Receipt to queryable, mean | 89 ms | 400 ms |
| Receipt to queryable, worst | 158 ms | 1.1 s |
| Peak memory | 0.8 GB | 1.2 GB |

Each run sent 5 million records, 2.4 GB. Nothing was refused in either. The first
is a steady load, held back by the generator's own eight requests at a time. The
second is this machine's ceiling: with three times as many requests in flight the
rate stayed at 340,000 records a second while Helios used fewer than two of the
four cores, and acknowledgements slowed to nearly a second while a flush ran. So
one node is limited by a stage that runs on one core (the log writer, the batch
builder or the flush; not yet profiled), not by the machine.

- **Against 8.4.** At about 90 MB/s a core, the 230 MB/s mean of 20 TB a day is
  three cores and the 700 MB/s peak is eight, for this step alone: receive, log,
  parse, buffer and write Parquet. Normalizing, resolving, deriving and detecting
  are not built and will cost more than this does. One node as built stops at
  about 160 MB/s, 14 TB a day, whatever its cores. The 20,000 events a second asked
  of the NAS is a tenth of the steady run here, which says nothing certain about
  four slow cores.
- **Stored size.** Parquet with zstd came to a sixth of raw (394 MB for 2.4 GB), not
  the tenth 8.4 assumes. Real logs may do better or worse; this is the assumption
  most in need of real data.
- **Against 9.7.** The budget is a signal within ten seconds of receipt. Getting an
  event to where a query or a rule could see it takes a tenth of a second at a
  steady load and about a second at worst when the machine is saturated. With one
  record and an idle server it is 58 ms, of which 50 is the wait to share a log
  write with others (`--linger-ms`).
- **Needle search.** Finding one string in 5 million records (2.4 GB raw) takes
  0.6 s: about 4 GB of raw log a second on four cores, reading every row, because
  there is no index. Naming the dataset cuts it to 0.23 s. Step 1 took 2.7 s for
  the same search, reading the table as a single stream; step 2 reads it on every
  core (DESIGN 8.1). That is still time in proportion to the data, so the indexes
  of step 2 are needed all the same.
- **Finding one value.** 4 million `sshd` events in 37 files, one of which holds
  the user asked for: `WHERE "user".name = '…'` takes 30 to 49 ms with the pack's
  index and 167 to 193 ms without, over three runs each. What is left is reading
  the one file. The filters add 3% to what is stored (8 KB a file for a column
  of 5,000 users), and no difference in the rate of ingest that I could tell from
  the difference between one run and the next. With one file in 37 to open, this
  is the least it will ever save: the gain is in proportion to the files left
  shut.
- **Finding a word.** The same 4 million `sshd` events, and 4 million JSON
  records of 480 bytes kept as they came, each with ids of its own. One file
  holds the needle. Two runs of each, against the same build without the
  filters:

  | | `sshd` events | JSON records |
  |---|---|---|
  | `has_word(…, needle)` | 21 to 34 ms | 126 to 132 ms |
  | `LIKE '%needle%'` | 169 to 192 ms | 517 to 576 ms |
  | A word no file has | 10 to 14 ms | 6 to 9 ms |
  | Filters, beside the Parquet | 8.7 MB beside 200 MB | 53 to 60 MB beside 316 MB |
  | Filters, as a share of what was sent | 2% | 3% |
  | Ingest, records a second | 151,000 and 159,000 (149,000 and 153,000 without) | 227,000 and 229,000 (227,000 and 229,000 without) |
  | Server CPU for the run | 81 and 84 core-seconds (82 and 84 without) | 28.7 and 28.6 (22.9 and 23.6 without) |

  What is left of a search is reading the one file. The filters are made on
  another core while a flush writes its Parquet, so they do not slow ingest
  while a core is free; what they cost is CPU, a quarter more for the JSON
  records, where every record brings some ten words no other has, and nothing I
  could measure for the `sshd` lines. A core makes filters of about 290 MB of
  such JSON a second. Their size goes with the distinct words: about eleven bits
  each.
- **Reaching into JSON.** A filter on two `json_get` calls takes 3.5 s over 5 million
  records, six times the cost of the string search, since each call parses the
  record. This is what a schema is for: the same question of 2 million mapped
  events, `"user".name = … AND status_id = 2`, takes 25 ms.
- **Restart.** 70 ms after a clean stop. After `kill -9` with 800,000 acknowledged
  records not yet in the table (208 MB of log), 0.7 s, with every record present
  once.

- **Mapping.** `helios pack measure packs/sshd` maps about 70,000 records a second on one
  core: syslog lines of about a hundred bytes, each tried against up to six regular
  expressions, parsed, mapped to OCSF and built into columns. Parsing the same
  lines alone is over a million a second, so mapping is by far the dearest thing
  done to a record. It divides across cores. DESIGN 5.2 has where the time goes.

- **Each pack's mapping**, on one core, by `helios pack measure`: `sshd` 68,000
  records a second; Home Assistant 55,000; CloudTrail 30,000 (27 MB/s, its records
  being 890 bytes); the kernel's firewall lines 29,000.
- **Mapping on the way in.** `helios bench --sshd` against `helios serve --packs`:
  2 million sshd lines of 107 bytes became OCSF events at 177,000 a second, with
  3.3 of the four cores busy. That is 18 microseconds of a core for each line,
  against 1.6 for the same line kept as it came: mapping is eleven times the cost
  of everything else done to a record, and one core maps about 0.5 TB a day of
  lines this short.
  Receipt to queryable was 0.54 s at that rate. An event is larger than its line:
  the names OCSF gives things, and the line itself kept in `raw_data`, came to 48
  bytes an event stored against 20 for the line alone.

- **Matching rules.** `helios rule measure`, on one core, over each pack's own
  sample records taken again and again. The made-up rules are none like another:
  each looks in three columns for strings that begin as real values do, and one
  in four also looks for a string anywhere in the record.

  | Rules | `sshd`, microseconds an event | CloudTrail, microseconds an event |
  |---|---|---|
  | The pack's own (2 and 3) | 0.34 | 1.8 |
  | and 10 made up | 0.9 | 6.6 |
  | and 100 | 0.6 | 4.0 |
  | and 1,000 | 0.55 | 5.9 |
  | and 10,000 | 0.8 | 4.9 |

  One run each, on a machine whose runs differ by half as much again from one
  to the next, so the table says two things and no more. Ten thousand rules cost
  about what ten do, which is what compiling them together is for (DESIGN 9.1).
  And matching is small beside mapping, which took 17 microseconds a record for
  `sshd` and 44 for CloudTrail on the same machine the same day. CloudTrail's
  step from 1.8 to about 5 is the first rule that looks anywhere in the record:
  from then on every value of every record is read, not only the fields rules
  name. Arranging 10,000 rules takes 44 ms, once.

  Before the record was read in one pass for only what rules ask of it, it was
  parsed whole, and CloudTrail's three rules cost 11 microseconds an event.

  Not measured: real rules in number. Rules from the public Sigma repository
  share strings and fields far more than made-up ones do, which should cost
  less, and lean on regular expressions more, which costs more.

- **Detections on the way in.** `helios bench --sshd`, 2 million lines, two runs
  of each:

  | | Records a second | Server CPU, core-seconds |
  |---|---|---|
  | No detection on | 130,000 and 142,000 | 47 and 44 |
  | The pack's two rules on, firing on nothing | 142,000 and 133,000 | 43 and 45 |
  | And a rule that fires on one line in twelve | 134,000 and 136,000 | 45 and 44 |

  No difference that can be told from the difference between two runs, which
  agrees with matching costing a fiftieth of what mapping does. The last wrote
  166,000 signals, 8 MB of Parquet beside the events' 100 MB: 48 bytes a
  signal, about what an event takes, since a signal is mostly its event. A
  signal was queryable 0.3 s after its event's time at the least.

- **Replay.** Over those 2 million stored events (100 MB of Parquet in 15
  files, on a warm disk), `helios replay` of each of three rules, twice: 0.5 to
  0.9 s by the clock and 1.5 to 2.2 core-seconds, which is a million events a
  core-second. One of the three would have fired 166,000 times and was no
  slower. Nearly all of it is reading the events back, every column of them; a
  replay reads the whole event because a rule may ask about any of it.

- **A receiver apart from the node that decides** (step 8). `helios bench --sshd`,
  2 million lines of 107 bytes, against the sshd pack as it now is: its five
  rules on and its ten derivations running. Everything was on the one machine:
  the generator, PostgreSQL for the catalog, and a stand-in for S3 that is a
  Python program keeping objects in memory. So nothing here is S3's speed, or
  a network's, and every process had the others to share four cores with.

  | | One node doing everything, files on disk | A node that only takes records (`--roles ingest,query`), files on disk | The same, as the receiver of a store in the stand-in, a keeper beside it |
  |---|---|---|---|
  | Lines a second | 21,000 to 29,000 (three runs) | 157,000 | 121,000 to 135,000 (three runs) |
  | Server cores busy | 1.5 | 3.1 | 2.7 |
  | Core-seconds for the 2 million | 134 to 138 | 40 | 41 to 44 |
  | Receipt to queryable, mean | 5 s | 0.6 s | 0.8 s |
  | Receipt to queryable, worst | 33 to 40 s | 0.8 s | 1.1 s |

  The keeper took the receiver's 2,000,030 events from 16 commits and had every
  one of them 1.7 to 2.7 s after the receiver's last flush, for 11 to 13
  core-seconds: 6 microseconds of a core for an event, to read it back from its
  file and put it through the rules and the derivations, against 20 to make it
  an event in the first place. Closing the derivations' windows afterwards, and
  making and writing the 400,000 events that came of them, took 52 more. With
  two receivers and two generators, each receiver took 82,000 lines a second,
  and the keeper had all 2,000,060 events from their 16 commits 4.9 s after the
  last flush. Nothing could not be read and no commit was lost to another.

  What that says:

  - **Taking records apart from deciding is some six times quicker to take
    them, and does not stall.** One node waits on its derivations: when they
    close their windows nothing else is taken, a request waited up to 28 s, and
    a record was as much as 40 s from queryable. A receiver never waits for
    that.
  - **One node with this pack is a sixth of what the figures above say**
    (130,000 to 177,000 a second), which were measured before the pack had
    derivations. It keeps 1.5 of four cores busy: a stage that runs one at a
    time. That is not profiled, and is the first thing to look at. (It has
    been since: the next item has what it was.)
  - **The keeper decides what one node would**, where the derivations can
    hold what they are given. With 40,000 lines each read 400,300 events and
    picked 240,180, none late, and made 147,740 (one node) and 147,697 (the
    keeper) derived events, and no signals either. The two runs' lines carry
    different times, so they are not the same lines. With 2 million they do
    not agree: a derivation holds 100,000 groups at most, this load has
    millions, and which are left out depends on the order events come in. A
    followed commit's come in the order its file was sorted in, and the
    keeper's clock, held back for the others, keeps more groups open at once.
    There one node made 700,000 derived events and no signals, and the keeper
    400,000 and 90.

- **Deciding shared, and a deciding node on all its cores** (after step 8).
  The same machine, load and pack: 2 or 6 million `sshd` lines, five rules on,
  ten derivations, with the generator, PostgreSQL and the stand-in for S3 all
  on the four cores. "Before" is deciding shared as first built: every
  deciding node read every event, and a node's derivations took a batch one
  after another.

  | | Before | Now |
  |---|---|---|
  | One deciding node, started with 2 million events already committed by a receiver: until it has them all | 16.2 s | 10.2 s |
  | The same with 6 million | not run | 17.0 and 19.1 s |
  | Of that, starting and finding the commits (a run of 20,000) | 6.2 s | 6.2 s |
  | Events a second once started | about 200,000 | 460,000 and 555,000 |
  | Core-microseconds an event | 5.5 | 3.9 to 5.0 |
  | One node doing everything, files on disk: lines a second | 21,000 to 29,000 | 73,800 |
  | Receipt to queryable there, mean and worst while lines came | 5 s, 33 to 40 s | 1.4 s, 2.4 s |
  | Two nodes, each taking half the lines and deciding half the groups: lines a second, each | 35,000 to 38,000 | 45,000 |
  | Rows a deciding node read of those another took, with two shares | all | 98% |
  | With four shares | all | 82 to 88% |
  | A receiver's core-seconds for 2 million lines, marking them for two shares | 44.0 | 46.1 |

  Three things changed, found by stopping a deciding node forty times while it
  worked and looking at what it was doing:

  - *A node's derivations take a batch side by side.* Each holds its own
    groups, so ten of them need not wait for each other. Of a deciding
    node's time with the events, two fifths went to asking each derivation's
    `where` of every row, two fifths to finding each row's group by its key,
    and the rest to reading the keys, all of it on one core. It is now on as
    many as the machine has, and what is made is the same, in the same order
    (a test holds the two against each other).
  - *A file another node committed is read 32,768 rows at a time*, not 1,024.
    Everything done to a batch is done column by column, and cost more for
    being done to many small ones.
  - *What the derivations hold is copied on all the cores at a flush.* One
    node doing everything stopped taking records while each flush copied and
    sorted every group every derivation held, on one core; that was the stall
    that kept it to a sixth of a receiver's rate. Over 600,000 lines that
    change alone took it from 56,000 lines a second to 88,000. The copy is
    still done with nothing else taken, and is of everything held at every
    flush, where it wants to be of what changed.

  And one thing changed less than hoped. A node now marks each event it takes
  with the shares that hold a group it is counted in, and a deciding node reads
  only the rows marked for it. But this pack counts an `sshd` event under about
  five different keys, and each key may be another node's: with two shares
  nearly every row is wanted by both, and with four a node still read 82 to
  88%. The reading falls as about six over the number of shares, so it is the
  sixth share and after that begin to spare a node anything. Marking cost the
  receiver a twentieth more, which one run each does not tell from nothing.

  What was made did not change. With 40,000 lines and nothing left out, two
  nodes with a share each made 147,624 derived events between them (73,071
  and 74,553) where one made 147,527 from another run's lines: 30,095 and
  30,071 sessions, 117,529 and 117,456 edges, in the same proportion to the
  lines.

  Against 20 TB a day (DESIGN 8.4: 460,000 events a second at the mean, 1.4
  million at the peak), which **is still not shown**, though less is now
  missing:

  - *Taking it in.* At 20 microseconds of a core a line, the mean is ten cores
    of receivers and the peak thirty, over however many nodes. Lines this short
    are more of them to the terabyte: 44 cores and 132. What is shown is one
    receiver, and two sharing a machine. Several machines, a real bucket, and a
    catalog that is not on the same host are not.
  - *Deciding on it.* One deciding node now goes through 460,000 to 555,000
    of this pack's events a second on four cores it shares with everything
    else in the run: the mean, and a third of the peak, for rules and for
    counting into groups. That is not all of deciding. Closing the windows
    and making the events that come of them cost about 100 microseconds of a
    core for each derived event (42 core-seconds for 400,000 of them), which
    at one derived event to five lines is nine cores at the mean. That part a
    share does divide, each node making the events of the groups it holds;
    the reading a share divides only past six of them. So the mean wants
    several deciding nodes of more cores than four, and that arithmetic is
    all there is for it: nothing here ran on more than one machine, on a
    machine with more cores, or with more than four shares, and a pack that
    counts under fewer keys, or more, moves every figure.
  - *Within ten seconds* (DESIGN 9.7). The keeper decides on a receiver's
    events when the receiver has committed them, which is a minute as shipped.
    Receivers that flush every five seconds would meet it, with twelve times
    the commits and files.

- **Searching what is stored for an indicator** (step 9). 2 million `sshd`
  events from a million addresses on local disk, 128 MB in their files, on a
  node running no derivations; then told of indicators, one run each:

  | Told of | Telling took | Searched, from the telling | The search cost | Found |
  |---|---|---|---|---|
  | One network of 256 addresses | 2 ms | 3.5 s | 2.3 core-seconds | 481 events |
  | 10,240 addresses | 0.06 s | 4.5 s | 3.2 core-seconds | 19,540 events |
  | 100,000 addresses that name nothing | 0.8 s | 4.4 s | 2.2 core-seconds | none |

  So it is by the events and not by the indicators: about a core-microsecond
  an event to read the columns that can hold an address, and a further
  core-second for the twenty thousand events it then read whole and made
  signals of. Two to three of the seconds by the clock are the wait to be sure
  that everything received before the indicator took effect has been taken.
  The same on a node whose derivations were still closing their windows from
  the load took 6.5 to 26 s by the clock, behind that work. A month of 20 TB a
  day is not 2 million events: at this rate it is some three hundred
  core-hours to read, and is the case for the files' filters, which the search
  does not use. Not measured: files in S3, a table of many hours' files, a
  wider table than `sshd`'s, a million indicators.

- **A model against its baseline** (step 9). `helios bench --ai-api` sends a
  made-up month of an AI model's API: accounts of five kinds (an application
  people use by day, a job that runs once a day, a poll on the hour, a
  developer trying things, a program that writes long documents), about a
  thousand requests an account. Among them the three planted attacks of the
  `ai-api` pack, ending as the month does: eight accounts, four of them the
  campaign through accounts that share nothing, which no rule or pattern of
  the pack sees. Then `helios model try ai-api/order_of_requests --back 3d`,
  which asks the model and its baseline of the last three days:

  | Accounts | Requests | The model says | Its baseline says | The campaign's four | The trial took |
  |---|---|---|---|---|---|
  | 300 | 294,000 | 14: the 8 planted, 6 others | 8: 1 planted, 7 others | model 4, baseline 0 | 1.7 s |
  | 300, made up again | 298,000 | 14: the 8 planted, 6 others | 5: 1 planted, 4 others | model 4, baseline 0 | 2.0 s |
  | 300, and again | 296,000 | 12: the 8 planted, 4 others | 7: 1 planted, 6 others | model 4, baseline 0 | 1.8 s |
  | 3,000 | 2,960,000 | 40: the 8 planted, 32 others | 57: 1 planted, 56 others | model 4, baseline 0 | 17.6 s |

  So on this month the model says every planted account and its baseline one,
  the account whose key got out and was used from everywhere. The campaign's
  accounts each ask for a long answer every four hours: each request is 8
  bits by itself, since the document writers ask for long answers all day, and
  15 bits after the one before, since nobody asks for them hours apart. Beside
  them it names one or two in a hundred of the ordinary accounts over three
  days, nearly all of the kind that asks something on a few days of the
  month, whose every visit is a little new. The baseline names as many of
  those and more.

  What that is worth: the month, the attack and the model have one author. No
  made-up account asks on a timer with long answers, and a real customer who
  did would be named until a month of it had been learned. The line is where
  99.9% of usual account-hours fall under it, so a thousand times the
  accounts is a thousand times the names, and on a real API that is a count
  to add up on an account and never a page. The trial reads the month from
  the tables each time: six microseconds a request, and the server's memory
  went from 1.5 GB to 1.9 GB for three million. Past five million it says so
  and nothing else. Not measured: anything a real API logged, a month that
  has compacted (this one had ten small files an hour), the model asked hour
  after hour as it would be in use, or asked in S3.
- **Taking history in** (after step 9). `helios bench --logins 300 --moved
  12` sends the made-up month of logins described in the next entry to a
  running Helios with the shipped packs, as old logs are sent: today, a
  month late. Then `helios derivation backfill sshd/user_to_host --from 31d`,
  a day at a time, and `helios model try sshd/host_none_like_it_use --back
  2d`:

  | Accounts | Logins sent | Edges made as they arrived | Rows of edges taken in | Taking in | Server's peak memory | The model names | Its baseline names |
  |---|---|---|---|---|---|---|---|
  | 300 | 20,637 | none: all late | 20,637 | 6.5 s | 275 MB | 13: 12 taken, 1 other | 18 |
  | 3,000 | 206,214 | none: all late | 206,214 | 20 s | 559 MB | 131: 120 taken, 11 others | 153 |

  The model's answers are those of the next entry's first and last rows,
  where the same months' edges were written into a store before Helios
  started: the months are made up again at each run and differ by the
  seconds between runs, so the answers were compared and not the rows. Asked
  again for the whole month at once at 300 accounts, it read the 20,637
  logins, found all 20,637 rows held and wrote nothing. No signal was made.
  A test does the same with a handful of lines sent three days late: an
  aggregate, a sequence that reads it, two interactions, and a login from an
  address a DHCP lease of an hour before gives to an interface. Not
  measured: real logs of any kind; history beside events that did arrive in
  time for the same windows, beyond one event in that test; a stretch
  with more rows than one asking writes; a derivation that learns; more than
  one node; S3.
- **A model of the graph's edges, against how rare an edge is** (step 9).
  `helios bench --logins 300 --moved 12 --into <dir>` makes up thirty days
  of logins over SSH: accounts in teams of ten, each using three to five of
  its team's six to ten hosts and, on half its days, one of two gateways;
  one account in twenty-five looking after hosts of three other teams; an
  account taking up another of its team's hosts now and then; teams getting
  a new host or two, which some of them take up;
  three accounts in a hundred starting mid-month; and, twice in a thousand
  days of an account's, a single login to some other team's host. Twelve
  accounts are then taken over the last day: a login to a host of their own
  from a new address, and from there to two to six hosts of other teams, a
  few minutes to half an hour apart. The lines go through the `sshd` pack's
  mapping and derivations as if they arrived when they happened, and the
  edges made are written to a store. Then `helios model try
  sshd/host_none_like_it_use --back 2d`:

  | Accounts | Taken | The model names | Its baseline names | Every account with a host new to it |
  |---|---|---|---|---|
  | 300 | 12 | 13: 12 taken, 1 other | 18: 12 taken, 6 others | 28: 12 taken, 16 others |
  | 300, made up again | 12 | 14: 12 taken, 2 others | 22: 11 taken, 11 others | 29: 12 taken, 17 others |
  | 300, and again | 12 | 14: 12 taken, 2 others | 14: 12 taken, 2 others | 20: 12 taken, 8 others |
  | 3,000 | 120 | 131: 120 taken, 11 others | 153: 118 taken, 35 others | 280: 120 taken, 160 others |

  The last column is asked of the table with no model: whoever logged in
  somewhere for the first time in those two days. The model names every
  taken account, and of the others between a sixteenth and a quarter as
  many as that does. Its baseline, which goes by how few accounts use a host
  and is held to a line drawn the same way, names three to six times as many
  others as the model in three of the four and the same two in the other,
  and misses three taken accounts between them. Of the five
  ordinary accounts the model named at three hundred, three had logged in
  once to another team's host, which the month has people do and which is
  the thing looked for, and two had taken up a host of their own team's that
  only one colleague yet used. They scored 5.7 to 6.6 bits against lines of
  5.4 to 6.1. The taken accounts there scored 6.0 to 40, all but one over 9.
  At three thousand the line was at 9.0, the taken scored 9.7 to 57, and the
  eleven others 9.0 to 10.7 but for two at 19 and 20, which I did not look
  into.

  **The first row is not a fair one.** As first written, the model scored a
  period by its single most surprising new host, and a host nobody had yet
  logged in to was the most surprising of all. Run on the first row's month
  it named 6 accounts, none of them taken: a new host's first login set the
  line at 15.7 bits, above every taken account. I then changed two things: a
  host new to everybody is not weighed, and a period's new hosts are added
  up. Both can be argued for without the month, and the first row is what
  they were fitted to all the same. The other three rows were run once,
  after, with nothing changed for them; but the same hand made all four
  months, and made the takers go to several hosts, which is what adding up
  rewards. Somebody who takes an account and gets in to one host of another
  team is not told from the colleague who does that to help, here or
  anywhere: at three hundred accounts both score about six bits.

  The trial took 0.5 to 0.8 s and the server at most 290 MB, at 3,000
  accounts and 206,000 logins; making the month's edges took 24 s. Not
  measured: any real host's logins, where accounts are shared, named
  differently on each host, or used by programs; a month in which teams are
  not so tidy; a month of edges made by a running Helios as the logins
  arrived (the entry above has it make them of the month sent late, and a
  test has the model read one edge made as it arrived among those written);
  the model asked hour after hour; more than one derivation's edges at once.
- **A model that weighs texts, against counting them** (step 9). The same
  made-up month, now with clients: each account's program says what it is,
  one in four goes over to its next version within the month, one in fifty is
  written again in something else, and a developer tries another tool one
  day in fifty. `helios bench --ai-api 300 --leaked 12` has twelve accounts'
  keys used over the last day by somebody else, from another address, by one
  of seven common clients. Then `helios model try
  ai-api/client_unlike_its_own --back 2d`:

  | Accounts | Keys taken | The model names | Its baseline names | Every account with a client it never used |
  |---|---|---|---|---|
  | 300 | 12 | 17: 11 taken, 6 others | 1: 1 taken | 19: 12 taken, 7 others |
  | 300, made up again | 12 | 21: 12 taken, 9 others | nobody | 21: 12 taken, 9 others |
  | 300, and again | 12 | 16: 12 taken, 4 others | nobody | 18: 12 taken, 6 others |
  | 3,000 | 120 | 136: 119 taken, 17 others | 1: 1 taken | 174: 120 taken, 54 others |

  Three things are in that. Held to the line the model is held to, its
  baseline says nothing: what it scores is a count, new versions make one new
  client in an hour usual, so its line is one, and a taken key is one new
  client. The last column is that count with no line at all, asked of the
  table directly: whoever used a client for the first time. At three hundred
  accounts the model does hardly better than it. Its line falls among the
  distances of new versions (0.13), and a new version scores 0.14 and is
  named. At three thousand the line is drawn through ten times the hours and
  sits just above them, and the model names 17 accounts that were not taken
  where the count names 54.

  What the model has and the count has not is the score. Of the taken keys it
  named, all but two scored over 0.6, and new versions scored 0.14 to 0.2. Of
  the accounts that scored over 0.5 across the four runs, 152 were taken and
  13 were not: developers with a new tool, and programs written again in
  something else. The key it missed was a developer's, taken by somebody
  whose client was the developer's own a version on.

  What that is worth: the month, the takers and the model have one author,
  and a taker need only send the account's own client's name to be missed.
  Seven clients that are none of the accounts' own is a kind assumption.
  `order_of_requests` named between 8 and 12 of the same twelve, and 119 of
  the 120, by what was asked with the keys, so on this month the two find
  much the same accounts by different means. The trial took 1.3 to 1.6 s
  for 300 accounts and 13.5 s for 3,000. Not measured: an embedder over the
  network, which was tried against a stand-in and against no Ollama; any
  text but a client's; the model asked hour after hour.

Not measured: real logs, real S3, more than one machine, syslog at a rate, a run
of hours (so nothing is known about many small files or a long history of
snapshots), and reads from a cold disk.

MIT licensed.
