# Packs

A pack is what Helios needs to understand one source: for each of its datasets, a
mapping from the source's records to OCSF events, and sample records that test
the mapping. It also carries the source's rules, its derivations, its
patterns on the graph and its models, each with cases that test it. (Later
its baselines too; DESIGN 4.)

The packs here:

| Pack | Dataset | Its records | Become |
|---|---|---|---|
| [sshd](sshd) | `sshd` | OpenSSH's lines in syslog | Authentication |
| [aws-cloudtrail](aws-cloudtrail) | `aws.cloudtrail` | One record of a trail to a line, as JSON | API Activity; Authentication for a sign-in to the console |
| [linux-kernel](linux-kernel) | `linux.kernel` | The kernel's lines in syslog | Network Activity for a firewall's log of a packet, as a UniFi gateway, ufw and `-j LOG` write it |
| [dhcp](dhcp) | `dhcp` | The lines of ISC dhcpd and of dnsmasq's DHCP server in syslog | DHCP Activity |
| [home-assistant](home-assistant) | `home_assistant` | Events from Home Assistant's bus, as JSON | API Activity for a service called, Application Lifecycle, Account Change; a change of state is a Base Event, since OCSF has no class for the state of a physical thing |
| [ai-api](ai-api) | `ai.api` | An AI model's API's log of its requests and of what is done to its accounts, as JSON, in [a shape of the pack's own](ai-api/README.md) | API Activity for a request, Account Change, Entity Management for a key or a payment method |

What a record of a known source does not fit is a Base Event with the record kept,
in every pack.

The samples of `sshd` and `linux-kernel` follow what those programs write, which
is fixed by their source. The samples of `aws-cloudtrail` and `home-assistant`
were written from those formats as documented, not captured from a real account
or a real house, and those of `dhcp` from the lines those two servers are known
to write, not from a running server. Those of `ai-api` are in a shape the pack
made up, since no provider publishes its own. For all of these the first
records from a real one are the test that counts, and `helios pack test --show`
on a file of them is how to run it.

```text
sshd/
  pack.toml          what it is, and the datasets it defines
  sshd.vrl           a dataset's mapping
  samples/sshd.json  records of that dataset, and the event each must become
  rules/*.yml        Sigma rules for its datasets
  rules/*.json       for each rule, records and whether it fires on each
  derivations/*.yml  events made from the datasets' events, edges, and what names mean
  derivations/*.json for each derivation, records and the events they must make
  patterns/*.rego    conditions on the graph, in Rego
  patterns/*.json    for each pattern, edges and what it must find in them
  models/*.yml       what to learn is usual, and whose doing otherwise to say
  models/*.json      for each model, what is usual, what is then done, and who it must say
  attacks/*.json     what an attack left, and the rules that must see it
```

## pack.toml

```toml
name = "sshd"
version = "1"
description = "OpenSSH server: logins, failed logins and sessions, from syslog"
ocsf = "1.9.0"

[[dataset]]
name = "sshd"
format = "syslog"
mapping = "sshd.vrl"
personal = ["user.name", "src_endpoint.ip"]
index = ["user.name", "src_endpoint.ip"]
syslog_app = ["sshd", "sshd-session"]

[dataset.sigma]
logsource = [{ product = "linux", service = "sshd" }]
```

| Field | Meaning |
|---|---|
| `ocsf` | The version of OCSF the datasets are mapped to. Helios holds 1.9.0 |
| `dataset.name` | The dataset: 1 to 64 of `a-z 0-9 _ . -` |
| `dataset.format` | How its records are read, `json`, `syslog` or `text`, where that is not as they arrive. A syslog line sent over HTTP is still a syslog line |
| `dataset.mapping` | The mapping, a file in the pack |
| `dataset.columns` | Columns the mapping fills that Helios cannot see it fill. Needed for one thing: a list of objects built from a list in the record, as `map_values` does. `columns = ["resources.uid", "resources.type"]`. Each must be an attribute in OCSF |
| `dataset.personal` | The columns that identify a person (DESIGN 14). Each must be one the mapping fills |
| `dataset.index` | The columns searched for one value among very many: an address, a user, a request id. Every data file then keeps a filter of the values it holds in each, and a search for a value opens only the files that could hold it. Each must be a column of text the mapping fills, outside any list. Name the columns people look things up by, not every column: a filter costs about ten bits for each distinct value in a file, and a column of few values gains nothing |
| `dataset.syslog_app` | Programs whose syslog messages are this dataset's, by the name each gives itself. A syslog listener hears every program on one port, and this is how a message finds its mapping. No two datasets may claim one program |
| `dataset.sigma.logsource` | The kinds of log this dataset is, as a Sigma rule names them: any of `category`, `product` and `service`. A rule is for the dataset if each of the three it names is the same in one of these. See [Rules](#rules) |
| `dataset.sigma.fields` | Which column each of the log's own field names is, for a rule written in those names: `[dataset.sigma.fields]` then `User = "user.name"`. Each column must be one the mapping fills |

## Records that come by OTLP

A program instrumented with OpenTelemetry, or a Collector, sends log records
rather than lines. Helios writes each as one JSON record, and a mapping for its
dataset reads it like any other (`format = "json"`):

```json
{
  "time": "2026-12-30T12:00:00.123456789Z",
  "severity_number": 9,
  "severity_text": "INFO",
  "event_name": "user.login",
  "body": "login ok",
  "attributes": { "user": "jo", "attempt": 2 },
  "trace_id": "5b8efff798038103d269b633813fc60c",
  "span_id": "eee19b7ec3c1b174",
  "resource": { "attributes": { "service.name": "gate", "host.name": "web-1" } },
  "scope": { "name": "auth", "version": "1.2" }
}
```

What the sender left empty is left out. Attributes are an object, keyed as sent,
so one with a dot in its name is written `.record.resource.attributes."host.name"`.
Bytes are base64. `observed_time` is there when it differs from `time`.

The records go to the dataset named by the resource's `helios.dataset` attribute,
which a Collector sets with its `resource` processor, and to `otlp` where there is
none. The source is the resource's `host.name`, else the sender's address.

## Using a pack

```bash
helios serve --packs ./packs
```

uses every pack in that directory: each directory in it that holds a `pack.toml`.
Their mappings are compiled and run inside Helios, so the directory should hold
only packs you have read; `helios pack test`, below, tries one out in a process of
its own first.

Each dataset a pack maps gets a table named for it (`.` and `-` become `_`), with a
column for everything its mapping fills. From then on:

- A record sent to the dataset is an event in that table. So is a syslog message
  from one of the dataset's programs, whatever dataset the listener puts syslog in.
- What arrived before the pack was there stays in `records`.
- A new table is made only once everything Helios had already taken is written to
  the tables it was bound for. If that fails at start, Helios logs why, carries on
  without the new table, and tries again the next time it starts.
- A new version of the mapping that fills more adds columns to the table, the next
  time Helios starts. Columns are never removed, and none changes its type.
- If the pack is taken away the table stays, and goes on taking the dataset's
  records as Base Events: what the parser found, in `unmapped`.

A pack that does not load, two datasets whose tables would have one name, and a
dataset called `events` or `records`, each stop Helios starting, with the reason.

## A mapping

A mapping is a [VRL](https://vrl.dev) program that turns one record into one
event. It starts with an event that holds only `.record`, the fields the parser
found, and writes OCSF attributes beside it:

```coffee
.class_uid = 3002
.activity_id = 1
.user.name = del(.record.user)
.src_endpoint.ip = del(.record.ip)
```

**Take what you understand with `del`.** Whatever is still in `.record` when the
program ends was not placed, and Helios keeps it in the event's `unmapped`. A
mapping says nothing about the fields it has no use for, and none is lost.

`.record` is the object itself for a JSON record, and for syslog the parts of the
message: `host`, `app`, `procid`, `msgid`, `structured_data`, `message`,
`facility` and `severity`. For text nobody has parsed it is empty, and the program
reads `%raw`.

Beside the event, to read:

| | |
|---|---|
| `%raw` | The record as it was received |
| `%dataset`, `%source`, `%format` | Where it is filed, who sent it, how it was read |
| `%received_at` | When Helios received it |
| `%time` | The record's own time, where the parser found one, else null |

### What Helios fills in

The program must set `class_uid`. Helios then sets what follows from it:
`class_name`, `category_uid`, `category_name` and `type_uid`. It sets `activity_id`
and `severity_id` to 0, unknown, where the program did not, and gives
`activity_name`, `type_name` and `severity` their names from the numbers unless
the program gave its own, as it must for 99, "Other".

`time` is the program's `.time` if it set one, as a timestamp or as OCSF's
milliseconds since the epoch; else the time the parser found; else the time
received. A time more than 400 days before the record was received or a day
after it is not believed: the time received is used and the event says so.

What Helios knows of a record that the record does not say goes where OCSF has a
place for it, and is Helios's to say whatever the program wrote there:

| | |
|---|---|
| `raw_data` | The record as received, as text |
| `metadata.logged_time` | When Helios received it |
| `metadata.log_source` | Who sent it |
| `metadata.log_format` | How it was read: `json`, `syslog` or `text` |
| `metadata.version` | The version of OCSF the event is in |
| `metadata.debug` | Anything that went wrong on the way, in order: the parser's complaint, the mapping's failure, a time not believed, a value of the wrong type. A program's own notes there are kept, ahead of these |

So `WHERE metadata.debug IS NOT NULL` finds every event that did not come through
cleanly, in any dataset.

### Columns

A dataset's table has a column for each OCSF attribute its mapping assigns, typed
as OCSF types it and nested as OCSF nests it, and no others. The columns are read
from the program when it is compiled, so there is no list to keep in step. Assign
attributes by name: `.device = some_object` leaves Helios unable to know which
attributes will be there, and it says so.

One thing cannot be assigned by name: a list as long as a list in the record.

```coffee
.resources = map_values(array!(del(.record.resources))) -> |r| {
    { "uid": r.ARN, "type": r.type }
}
```

The compiler does not say what such a list holds, so its columns are named in
`pack.toml`: `columns = ["resources.uid", "resources.type"]`.

Written to an attribute that is not in OCSF, or that has no column, a value is
kept in `unmapped` under `_unplaced`. So is a value of the wrong type, and that
one is also noted in `metadata.debug`: `wrong type for src_endpoint.port`. Text
is not turned into a number for you; a number is written as text where OCSF has
text.

A record that is not valid UTF-8 has its bad bytes replaced in `raw_data`, which
is text, and is kept exactly, in base64, in `unmapped` under `_raw_base64`.

### When it goes wrong

Nothing a mapping does can lose a record.

| What happens | What is stored |
|---|---|
| The program fails, or calls `abort` | A Base Event holding the record as parsed in `unmapped`, with the reason in `metadata.debug` |
| No `class_uid`, or one that is not a class | A Base Event with what the program wrote, and the reason |
| The record could not be parsed | Whatever the program makes of `%raw`, with the parser's reason |

### What a mapping may not do

A mapping shapes one record, and the record was written by whoever is being
watched. It cannot reach the network, the environment or the host: those functions
are not built in. Beyond that:

- **No clock and no dice**: `now`, `uuid_v4`, `uuid_v7`, `random_*`, and the three
  parsers that take a missing year from today, `parse_syslog`,
  `parse_linux_authorization` and `parse_klog`. The same record must always become
  the same event, or replaying history proves nothing. Helios's own syslog parser
  has read the line already, and takes the year from when it was received.
- **No Grok**: `parse_grok`, `parse_groks`. They match by backtracking, which a
  chosen input can hold for minutes. `parse_regex` runs in time proportional to
  its input and does the same work.
- **No decompression**: `decode_gzip`, `decode_zlib`, `decode_zstd`,
  `decode_snappy`, `decode_lz4`. A few bytes become gigabytes.
- **Nothing that nests as deep as its input**: `parse_xml`, `parse_ruby_hash`,
  `unflatten`, and `set`. Each goes as deep into the stack as a record tells it to,
  and a stack that overflows takes the process with it. `parse_json`, `parse_yaml`
  and `parse_cbor` stop at a depth and are there to use. For `set` with a path you
  can write out, write the assignment.
- **No `log`.** A mapping writes events, not the server's log.

And three bounds on a run, each of which costs the record its mapping and nothing
else:

- **50,000 steps.** A program has no loop that is not over its record; `sshd.vrl`
  takes about a hundred.
- **One second.** Steps do not measure time. A loop that copies what it has built
  so far on each turn, as `list = push(list, x)` does, is quadratic in the record,
  and on a record with ten thousand elements that is seconds. Prefer `map_values`
  and `filter`, which do not copy.
- **160 levels** of nesting in what the program leaves.

A time written with no zone is read as UTC.

Write patterns for input an adversary chose. `sshd.vrl` has an example: a login
name is whatever the client sent, so a client that logs in as
`root from 10.0.0.1 port 22` is hoping to be read as coming from that address.

None of this makes it safe to compile a mapping nobody has read. VRL's compiler
takes seconds over a long chain of operators and overflows its stack on deep
nesting, and a program can be written to fill memory. So a mapping is compiled and
tested by `helios pack test`, in a process of its own, before a person approves
it, and the server loads only what has been approved.

## Samples

`samples/<dataset>.json` is a list. Each entry is a record as it would arrive and
the whole event it must become:

```json
{
  "name": "a wrong password for a user that does not exist",
  "record": "<38>Dec 31 03:00:03 web-1 sshd[814]: Failed password for invalid user admin from 203.0.113.9 port 4243 ssh2",
  "event": {
    "class_uid": 3002,
    "class_name": "Authentication",
    "activity_id": 1,
    "status_id": 2,
    "status_detail": "no such user",
    "user": { "name": "admin" },
    "...": "and every other column that is not null"
  }
}
```

| Field | Meaning |
|---|---|
| `name` | What the sample is there to show |
| `record` | Text, or for a JSON record the JSON itself |
| `event` | The event as stored and read back: every column that is not null, `unmapped` as the JSON it holds, and no `raw_data`. What should go wrong for this record is in its `metadata.debug` |
| `format`, `source`, `received_at` | Where they matter. A sample is taken as received at 2026-01-01T00:00:00Z unless it says |

The event is compared whole. That is the point: a change to a mapping then shows
as a change to events, which is what a person approving it should read.

To write samples, give each its `name` and `record` and let Helios fill in the
rest, then read what it wrote:

```bash
helios pack test packs/sshd --bless
```

To check a pack, as CI does for every pack here:

```bash
helios pack test packs/sshd
```

To see what a mapping costs on one core:

```bash
helios pack measure packs/sshd
```

## Rules

A rule is a condition on one event, written in [Sigma](https://sigmahq.io) as it
is written everywhere else. A pack keeps its rules in `rules`, one to a file, and
beside each a file of the same name ending `.json` with the records that test it:

```yaml
title: A CloudTrail trail was stopped, deleted or narrowed
level: high
tags:
  - attack.defense_evasion
  - attack.t1562.008
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
  refused:
    errorCode|exists: true
  condition: selection and not refused
```

```json
[
  { "name": "a user stops it", "record": { "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging" }, "fires": true },
  { "name": "a user reads its settings", "record": { "eventSource": "cloudtrail.amazonaws.com", "eventName": "DescribeTrails" }, "fires": false }
]
```

Each case is a record as it would arrive. It is read and mapped as it would be,
and the rule is run on the event it becomes, so a case tests the mapping and the
rule together. A rule must have a case it fires on and one it does not: a rule
that fires on everything passes the first kind alone, and one that fires on
nothing the second. A case names its `dataset` where the rule runs on several of
the pack's, and its `format` where that is not the dataset's.

### A rule that finds a condition

Most rules find something somebody did: a login, a call, a file written. Some
find that something changed and say nothing of who changed it: a rate that
left what is usual, a source that went silent. A rule of the second kind says
so with a tag:

```yaml
tags:
  - helios.condition
```

It matters to what Helios does with a case (DESIGN 13.3). A case in which
every signal is a condition is one Helios cannot explain by itself, and it
asks Horae, in the `referrals` feed. A case with one signal that says what
somebody did is never asked about unless a person asks. So the tag is for a
rule that really names no actor, and leaving it off is the safe mistake.

### A rule on what a derivation makes

What a [derivation](#derivations) makes is a dataset, and a rule is written on
it as on any other: for the product `helios`, with the dataset as its service,
in OCSF's names.

```yaml
title: One address tried many user names over SSH
logsource:
  product: helios
  service: sshd.names_tried
detection:
  first_told:
    helios.revision: 1
  condition: first_told
level: medium
```

A derived event is what several records come to, so a case of such a rule
gives `records` in place of `record`, and the rule fires on the case if it
fires on anything they make:

```json
[
  {
    "name": "six names from one address in six minutes",
    "records": [
      { "record": "<38>Dec 31 04:10:00 web-1 sshd[910]: Failed password for invalid user admin from 198.51.100.44 port 5100 ssh2" },
      { "record": "<38>Dec 31 04:11:00 web-1 sshd[911]: Failed password for invalid user test from 198.51.100.44 port 5101 ssh2" }
    ],
    "fires": true
  }
]
```

The rule is asked of every telling of an event: of one told of open and again
when it closes, both. So a rule that should fire once says which it wants:
`helios.revision: 1` is the first telling, whichever that is, and
`helios.is_open: false` the last, with everything counted. A rule on what the
event counts (`count|gte: 20`) may fire on either or both, and says nothing of
which unless it should.

The derivation has done the counting. A rule on its events says which of them
matter, and how much: the same event may be nothing from an office's address
and an incident from anywhere else.

`helios pack test` runs every rule over its cases. To see where a rule from
somewhere else would run, and where it would read each field:

```bash
helios rule check rules/*.yml --pack packs/sshd --pack packs/aws-cloudtrail
```

### Where a rule reads its fields

A Sigma rule names fields as its log does: `eventName`, not `api.operation`.
For each field of a rule, in this order:

1. If the dataset's `[dataset.sigma.fields]` names it, it is that column.
2. If the dataset's records are JSON (`format = "json"`), it is read from the
   record itself, by its dotted path: `userIdentity.type`, `requestParameters.name`.
   A list on the way is any of its elements, or the one a number in the path
   picks. A key that itself holds a dot is found as well as the keys the dot
   would divide. A key written twice in a record is read both times, so that a
   second copy cannot hide the first from a rule. A path that ends at an object
   finds that it is there (`exists`) and no value.
3. Otherwise the rule cannot run on the dataset, and is refused saying so. It is
   not left to never fire.

A rule with no field, only strings to look for, is run on the whole record: its
text as it came, and every value in it too if it is JSON.

So a rule written for CloudTrail runs on CloudTrail's records with nothing said
about fields at all, and what the mapping does or does not carry over cannot make
it miss. The table of fields is for logs that are not JSON, where a column is the
only place a field is.

A rule can instead be written against the events, in OCSF's names, so that it
does not care how the record was written. It says so with the product `helios`
and the dataset as its service:

```yaml
logsource:
  product: helios
  service: sshd
detection:
  selection:
    class_uid: 3002
    status_id: 1
    user.name: root
  condition: selection
```

Every field of such a rule must be a column of the dataset's table.

### What of Sigma is read

| | |
|---|---|
| Selections | A map of fields (all of them), a list of maps (any of them), a list of strings looked for anywhere in the record |
| Conditions | `and`, `or`, `not`, brackets, `1 of`, `all of`, with `*` in a name and `them`. A list of conditions is any of them |
| Values | Text without regard to case, with `*` and `?`; numbers; `true` and `false`; `null` for a field that is absent. A list is any of its values |
| Modifiers | `contains`, `startswith`, `endswith`, `all`, `cased`, `re` (with `i`, `m`, `s`), `cidr`, `exists`, `fieldref`, `lt`, `lte`, `gt`, `gte`, `windash`, `base64`, `base64offset`, `utf16le`, `utf16be`, `utf16`, `wide` |

Not read, and refused with the reason: the old `| count()` conditions and
`timeframe`, `expand` (placeholders filled from lists kept elsewhere), the
modifiers that take part of a time, and rule collections (`action:`). A modifier
Helios does not know is an error, never ignored: a rule that silently means
something else is worse than one that does not load.

### Correlations

A Sigma correlation counts what other rules fire on. It is a file among the
pack's rules, and names the rules it counts by Sigma's `name`, by `id`, or by
the name of their files:

```yaml
title: Root logged in to one host from several addresses
correlation:
  type: value_count
  rules:
    - root_login_accepted
  group-by:
    - dst_endpoint.hostname
  timespan: 1h
  condition:
    field: src_endpoint.ip
    gte: 3
level: high
```

Helios reads it as what it is here: a [derivation](#derivations) that makes the
count an event, and a rule on that event. So the burst is an event whether or
not anyone is alerted to it, in a dataset named for the pack and the file
(`sshd.root_from_several_addresses`), and the rule is the correlation's own
title, level and tags, firing once when the count is first met. Its cases give
`records`, as any rule's on a derived dataset do.

| `type` | Counts |
|---|---|
| `event_count` | The events its rules fire on |
| `value_count` | The different values of the condition's `field` among them |
| `temporal` | How many of its rules fired: all of them, unless the condition says |
| `temporal_ordered` | Nothing: its rules fired one after another, in the order given |

A field in `group-by`, and a `value_count`'s field, is found as a rule's fields
are: the column the dataset's `[dataset.sigma.fields]` says it is; a column,
where the rules counted are written in OCSF's names; or the record itself,
where records are JSON. From a record it is the one value at that path, by
keys alone: text, a number, or true or false.

The event is an OCSF Detection Finding (class 2004), with what it is a count
for in `helios.key`. The correlation's title reaches it as data: nothing the
correlation says is written into the program that makes the event.

What differs from Sigma, and what is not read:

- **Windows are fixed.** The `timespan` is a window that begins on a multiple
  of its length, as an aggregate's does. Three events inside five minutes that
  fall either side of where one window ends and the next begins are two counts
  and not one. It may be `1d` at most.
- **A correlation with no `group-by` is refused.** Helios counts for each of
  something.
- **`temporal_ordered` is a [sequence](#sequences)** whose steps are the rules
  in the order given, and not an aggregate: it is found whenever they fired in
  that order within the `timespan`, wherever in the clock's windows that fell.
- **Refused:** `aliases`, a correlation of correlations (write a derivation that reads the
  other's dataset), `neq`, and the sums, averages and percentiles of Sigma 2.1.
- **The rules it counts are rules of the pack like any other,** with cases of
  their own, on or off as a person decides. The correlation counts what they
  would fire on either way.

A regular expression is [Rust's](https://docs.rs/regex/latest/regex/#syntax):
it has no lookaround and no backreferences, and takes time in proportion to what
it reads whatever the expression. A rule that uses either is refused.

### What rules cost

All the rules that run on a dataset are compiled into one matcher. Whole values
are looked up, parts of values are found by one automaton that knows every
string any rule looks for, and patterns are run as sets; a record that is JSON
is read once, for only the fields rules name. So a rule added costs almost
nothing to run, and what costs is the kind of thing rules ask:

- A string with no field makes Helios read every value of every record, where
  rules that name fields read only those. One such rule costs what a thousand do.
- A regular expression costs more than a string, and many different ones on one
  field more again.
- `fieldref`, comparisons (`lt`, `gte`) and networks (`cidr`) are asked one at a
  time, so a list of ten thousand networks is ten thousand questions of every
  address.

```bash
helios rule measure --pack packs/aws-cloudtrail --made-up 10000
```

times it on one core, with the pack's own rules, any rule files you name, and as
many made-up rules as you ask for.

### Turning a rule on

A rule in a pack does nothing until someone turns it on, with
`helios detection enable <pack>/<rule>`, where the rule's name is its file's
without the ending. It then runs on the events of every dataset it is for, in
any pack, and writes what it finds to the table `signals`. Changing the rule's
file turns it off until it is turned on again.

It is turned on only after `helios replay <pack>/<rule>` has run it, as it now
is, over the events already stored. While writing one, `helios replay --rule
<file>` does the same for a rule that is in no pack yet: `helios rule test` says
whether it fires on the cases written for it, and a replay says how often it
would have fired here. The README has the rest.

A rule can also be proposed, over MCP with `propose_detection`, with its cases
in the same form as the file beside a rule. Helios tries it with this pack,
replays it, and keeps it for a person, who by accepting it puts it here under
`rules/` and turns it on. A proposed mapping is tried with the pack's rules
over their cases, so a mapping that breaks a rule says so before it is
accepted.

## Derivations

One failed login is what every host on the internet logs all day. Eight
failed logins under eight names from one address in ten minutes is something
that happened, and no record says it. A derivation makes the event the records
add up to (DESIGN 6), and keeps it in a dataset of its own, where it is
queried, and read by other derivations, as any event is.

A pack keeps its derivations in `derivations`, one to a file, and beside each
a file of the same name ending `.json` with the records that test it:

```yaml
title: One address tried many names
kind: aggregate
dataset: sshd.names_tried
reads: sshd
where:
  failed_login:
    class_uid: 3002
    activity_id: 1
    status_id: 2
  condition: failed_login
key:
  address: src_endpoint.ip
within: 10m
measures:
  names:
    distinct: user.name
carry:
  host: dst_endpoint.hostname
when:
  names:
    gte: 5
emit: |
  .class_uid = 3002
  .activity_id = 1
  .status_id = 2
  .src_endpoint.ip = .record.key.address
  .dst_endpoint.hostname = .record.first.host
```

| | |
|---|---|
| `kind` | `aggregate`: one event from many alike. `span` and `state_change` are below. The other kinds of DESIGN 6.1 are not built |
| `dataset` | The dataset its events are, which must be no other's. Its table is that name with `_` for `.` and `-` |
| `reads` | One dataset or a list: mapped datasets, or ones other derivations make |
| `where` | Which events it takes, as a Sigma detection (`condition` and what it names), in the events' own column names. Left out, it takes them all |
| `key` | What a group is about: a name for each part, and the column it is read from. An event with no value in one is left out, and counted |
| `within` | How long a window is: `30s`, `10m`, `1h`, up to `1d`. Windows do not overlap, and begin on the multiples of their length since 1970 |
| `wait` | How long after a window ends an event of it may still be received. 30 seconds unless said, a day at most |
| `measures` | Beside the count, for each name: `distinct: column`, how many different values, or `sum: column`, of a number |
| `carry` | For each name a column, whose value in the group's first and last event the event made can use |
| `when` | Which groups are told of: for `count` or a measure, `gte`, `gt`, `lte`, `lt` or `eq`. Left out, every group is |
| `most` | The most groups held at once, 100,000 unless said. An event that would begin one more is left out, and counted |
| `emit` | A VRL program that writes the event, as a mapping does, with the group as `.record` |

`.record` in `emit` holds `id` (the event's), `name` and `title` (the
derivation's), `key` (each part by its name), `count`, `measures`,
`first` and `last` (what `carry` named), `start` and `end` (the times of the
first and last event), `window` (`from` and `to`, for an aggregate), `outcome`
(for a span or a state change), `open`, and `full`: the measures that stopped
counting at 10,000 different values.

What `emit` writes is checked against the schema as a mapping's is. Helios then
fills in what is not the program's to say: `time` and `start_time` (the first
event), `end_time`, `duration`, `count`, `metadata.uid` (the same for a group
however often it is told of), `metadata.product.name` (`Helios`) with the
derivation and its version as `metadata.product.feature`, and `helios`, an
object that is Helios's own extension to OCSF: `kind`, `level`, `revision`,
`is_open`, `key` and `derived_from`.

**A group is told of twice at most.** Where every bound in `when` is one that
stays met once met (`gte` or `gt`), the group is told of the moment it is met,
with `helios.is_open` true and revision 1, and again when its window closes,
with everything it came to, as revision 2 under the same id. Otherwise it is
told of once, when its window closes. A window closes when the records being
received are `wait` past its end, or, where none are arriving, when the clock
is.

**What is left out is counted.** `helios derivation list` shows, for each
derivation: events received after their window had closed (`late`: a longer
`wait` would have kept them), events that were in time when their window had
already been closed by newer ones (`missed`), and events left out for `most`.

**Old logs are late, and are taken in afterwards.** Logs sent long after
they happened are kept under the times they say, and every one of them is
late: nothing is made of them as they arrive. `helios derivation backfill
<pack>/<name> --from <time> --to <time> --by <who>` runs the derivation over
what is stored in the order it happened, as if each event had been received
then, and writes what it makes that its table does not hold. It asks a day at
a time. What the table holds is left as it is, so asking twice writes once.
What reads another derivation's events is taken in after it. No rule, baseline
or pattern is asked about what is written, and nothing of it is published:
history is there to be read. `--dry-run` says what would be written.
A binding is not taken in, but runs beside what is, so that a name in an old
event means what it meant then.

**A change can be seen before it is made.** `helios derivation replay
<pack>/<name> --from 7d --as <file>` runs the text in the file over what is
stored, in place of the pack's, and says which events it would make that the
table does not hold, which the table holds that it would not make, and which it
would make differently, with a few of each. Without `--as` it runs the pack's
own text, and anything but "the same" is worth reading. Nothing is written.

**Windows do not overlap.** Five failures in a minute that fall either side of
a window's edge are three in one group and two in the next, and a bound of five
is met by neither. A case in `sshd/derivations/password_guessed.json` shows it.
Sliding windows are not built.

A derivation that reads what another makes is given each of its events once.
Unless it says, that is when the event is final, counted at the time it became
so and not at the time what it tells of began: a session that ran from nine to
five is one of five o'clock's. With `takes: first` it is when the event is
first told of instead, which for a burst is as its bound is met and for a
session as it opens: sooner, and of something still open only as much as there
was then. Derivations that read each other in a circle are refused.

### Spans

A span is one event with a length: a session, from the login to the
disconnect.

```yaml
kind: span
dataset: sshd.session
reads: sshd
where:
  of_a_session: { class_uid: 3002, activity_id: [1, 2], status_id: 1 }
  condition: of_a_session
starts:
  login: { activity_id: 1 }
  condition: login
ends:
  logout: { activity_id: 2 }
  condition: logout
key:
  user: user.name
  address: src_endpoint.ip
  port: src_endpoint.port
within: 1d
```

| | |
|---|---|
| `starts` | Which of the events it takes begins a span, as `where` is written. Left out, the first event for a key does |
| `ends` | Which ends one. Left out, only `gap` or `within` does |
| `gap` | How long with no event ends one. A span must have `ends` or `gap` |
| `within` | The longest a span may run, up to `30d`. One that reaches it is closed as it stands, and what comes next begins another |

A span is told of when it begins, open, and again when it ends, under one id.
`.record.outcome` says how it ended: `ended` by an event, `quiet` for `gap`,
`unfinished` at `within`, or `replaced` where another began for the same key
before it ended. (One begun twice in the same instant is begun once: a line
logged twice is not two sessions.) `when` is not for a span, which is told of
before anything of it can be weighed.

An event that would end a span where none is open, and one that falls outside
every span where spans begin by an event, are counted and left out.

### State changes

A state change is an event the stream implies and no record states.

```yaml
kind: state_change
change: appeared
dataset: sshd.new_address
reads: sshd
where:
  login: { class_uid: 3002, activity_id: 1, status_id: 1 }
  condition: login
key:
  user: user.name
  address: src_endpoint.ip
within: 30d
learn: 7d
```

| `change` | Tells of | `within` is |
|---|---|---|
| `appeared` | The first event of a key not seen before | How long a key is remembered since its last event, up to `90d`. One not seen for longer appears again |
| `silent` | A key that has sent nothing for `within`, open; and its return, closing it under the same id, with the silence as its length | How long a silence must be |
| `departed` | A key whose events came far faster or far slower than is usual for it, open; and its coming back, closing it under the same id | What the rate is counted over: a bucket, from `1m` to `1d` |

`learn`, for what appears, is how long after the first event read nothing is
told of, everything being new to what has only begun to look: as long as
`within` unless said. `after`, for what goes silent, is how many events a key
must have sent for its silence to be one: 2 unless said. Something silent for
thirty times `within` is forgotten, and never returns.

#### A rate that departed

```yaml
kind: state_change
change: departed
dataset: sshd.failures_departed
reads: sshd
where:
  failed_login: { class_uid: 3002, activity_id: 1, status_id: 2 }
  condition: failed_login
key:
  host: dst_endpoint.hostname
within: 1h
learn: 1d
```

No one number of failed logins an hour is too many: a bastion has thousands
and a build host has none. This judges each key against itself. Its events are
counted in buckets `within` long, and each bucket, once it is over, is held
against what that key has had **in that hour of the week**. Three buckets in a
row further out than `beyond` times the spread, the same way, are a departure:
told of then, open, with `.record.outcome` `above` or `below`; and told of
again, closed, when three in a row have been back inside. That is Horae's rule
for a sustained departure, and Horae's numbers: `beyond` is 4 unless said, and
`learn`, how long a key is watched before anything is judged, is `1d`.

`emit` is given what it was a departure from:

| `.record.` | Is |
|---|---|
| `outcome` | `above` or `below` |
| `count` | How many events the buckets outside had between them |
| `rate.usual` | How many events a bucket was expected to have, when it began |
| `rate.spread` | The spread it was judged by |
| `rate.furthest` | The bucket furthest from usual: how many events it had |
| `rate.buckets` | How many buckets were outside |
| `rate.per` | `within`, as written |
| `rate.settled` | True where it ended by staying, and not by coming back |
| `start`, `end` | The beginning of the first bucket outside, and the end of the last |

What to know about it:

- **A bucket with nothing in it is a bucket.** A key that stops is `below`,
  where what was usual for it was far enough from nothing. That is about
  sixteen events a bucket: with fewer, nothing is within chance of usual, and
  `silent` is the change to ask for.
- **The spread is never less than chance.** It is the wider of what the key's
  own past shows and the square root of what was expected, and never under 1:
  three a bucket, every bucket, does not make four a departure.
- **What is usual is learnt, and not from what is told of.** A bucket becomes
  part of what is usual no further out than the edge it was judged by, and the
  buckets of a burst are judged by what was usual before it began and not by
  each other. So a burst does not make the next one ordinary. What is usual is
  what about the last four weeks were.
- **An hour of the week is on its own after two weeks.** Until a key has been
  seen in that hour for two weeks, a bucket is held against every hour
  together, so a key that is busy by day is told of on its first mornings.
- **Something that begins to come round is told of for about three weeks**,
  each time, before it is what that hour is: a job newly run every night, say.
  A rule on the dataset decides what that is worth.
- **A level that stays is settled after a week.** The departure is ended with
  `rate.settled` true, what was usual is forgotten, and the key is learnt
  again from there.
- **It is told of late by design**: three buckets and the `wait`. For a burst
  that should be told of in seconds, an aggregate with a bound is the kind.
- **A key costs memory**: what is usual for each of the 168 hours of its week,
  about 2 KB. `most` is 1,000 unless said and 20,000 at most; one more key than
  that is left out and counted. A key that sends nothing for two weeks is
  forgotten. `carry` and `measures` are not for it.
- **Helios being stopped is not a key going quiet.** The buckets it was not
  listening for, and the one it began again in, are not judged and not learnt
  from.
- A departure is of one key against itself. Many unlike things departing
  together, for one cause, is not found here: that is Horae's, which is sent
  these (DESIGN 13.2).

How far to trust it, measured on made-up series with a working day and a
quiet weekend in them, six weeks each, the events arriving by chance about a
rate (`cargo test -p helios-derive ordinary_weeks -- --nocapture`):

| Events a bucket, off hours (five times that in working hours) | Ordinary weeks called a departure | An hour at ten times the rate found | At three times | At twice | An hour of nothing found |
|---|---|---|---|---|---|
| 0.05 | 0 in 60 series | 2% | 0% | 0% | 0% |
| 0.5 | 0 in 60 | 62% | 0% | 0% | 0% |
| 5 | 0 in 60 | 100% | 47% | 13% | 47% |
| 50 | 0 in 60 | 100% | 100% | 93% | 98% |

So it finds what is large against the key's own rate, says little of a key
that hardly sends anything, and was not seen to cry wolf on series like
these. Real series are not like these: they have holidays, deploys and
retries in them, and nothing here has been run on any.

### Sequences

A sequence is one named thing from different events in order.

```yaml
title: A password was guessed at, and then the login worked
kind: sequence
dataset: sshd.guessed_then_in
reads: [sshd.password_guessed, sshd]
takes: first
key:
  user: user.name
  address: src_endpoint.ip
within: 30m
steps:
  - name: guessed
    in: sshd.password_guessed
    where:
      burst: { class_uid: 3002 }
      condition: burst
  - name: logged_in
    in: sshd
    where:
      accepted: { class_uid: 3002, activity_id: 1, status_id: 1 }
      condition: accepted
carry:
  host: dst_endpoint.hostname
```

Each step has a `name` and a `where`, and may say which dataset its events are
`in` when the derivation reads several. There are from two to eight. The
sequence is one event, told of once, when its last step happens: its `count`
is its steps, it runs from the first to the last, and `.record.steps` has each
by its name, with when it happened and what was carried from it
(`.record.steps.logged_in.host`).

- **It is found wherever its steps happened in order** for one key within
  `within`, whatever else happened between them and however often a step was
  repeated. Of the ways there are to find it, it is the one that began last. An
  attacker who repeats the first step, or scatters other things between the
  steps, does not throw it off.
- **One event is one step.** Two steps that the same events could be take two
  of them.
- **Events of one instant are taken in the order the sequence asks for.** A log
  that keeps time to the second says nothing of which of two came first.
- **What made it is used up.** After a sequence, the next needs its first step
  again: a second login after one burst is not a second sequence. And none
  begins in the instant the last one ended, so no two of a key begin together.
- **The key is the same columns in every dataset it reads.** What the firewall
  calls `src_endpoint.ip` the proxy must too, which is what mapping to one
  schema is for.

A rule on it, and a planted attack that rule catches, are in the `sshd` pack:
`rules/password_guessed_then_login.yml`.

### Fusions

A fusion is one event from several datasets' accounts of the same thing: the
firewall, the proxy and the agent on the host each logged one connection.

```yaml
kind: fusion
dataset: edge.connection
reads: [edge.firewall, edge.proxy]
key:
  from: src_endpoint.ip
  to: dst_endpoint.ip
  port: dst_endpoint.port
within: 5s
carry:
  product: metadata.product.name
when:
  sources:
    gte: 2
```

It reads two datasets or more, and the key is what makes two accounts
accounts of one thing. The first account of a key opens an event, which takes
every account of that key in the `within` after it, an hour at most, and is
then told of, once. It does not stretch: a connection made again every second
is not one event without end.

`.record.sources` has each dataset that gave an account, by its name, with
when its first was and what was carried from it
(`.record.sources."edge.proxy".time`), and `.record.missing` names those that
gave none. `when` may say how many `sources` there must be; left out, what
only one of them saw is an event too, and says who did not see it. That is
often the one worth having: a connection the firewall passed and the proxy
never saw did not go by the proxy.

No pack kept here has two accounts of one thing yet, so there is no fusion
among them: the one above is in `crates/helios-derive/tests/fusion.rs`.

### Interactions

An interaction says of an event who did what to what, and how it went. What
it makes is not an event: it is an **edge** between two **entities**, a row of
the table `edges`, and the graph Helios answers questions from (DESIGN 7).

```yaml
title: An address logged in to a host over SSH, or tried to
kind: interaction
reads: sshd
where:
  login:
    class_uid: 3002
    activity_id: 1
  condition: login
subject:
  kind: address
  is: src_endpoint.ip
predicate: authenticated_to
object:
  kind: host
  is: dst_endpoint.hostname
outcome:
  of: status_id
  succeeded: [1]
  failed: [2]
```

| Field | Says |
|---|---|
| `reads`, `where` | Which events, as for any derivation |
| `subject`, `object` | The entity at each end: its `kind`, and the column that names it (`is`) |
| `predicate` | What the subject did to the object |
| `outcome` | How it went. One word for all its events, or a column (`of`) and the values of it that mean `succeeded`, `failed` or `denied`. Any other value, and none, is `unknown`; so is everything where `outcome` is left out |
| `within` | The stretch edges are counted over. A minute unless it says, and from `1s` to `1h` |
| `wait`, `most` | As for an aggregate |

The words are closed sets, so that two packs that mean one thing say one word:

- **Kinds:** `address`, `host`, `user`, `process`, `resource` (anything a
  provider gives an id to), `domain`, `file`, `key` (a credential that is not
  a password), `service`, `interface` (a network interface, by its hardware
  address).
- **Predicates:** `authenticated_to`, `connected_to`, `spawned`, `assumed`,
  `read`, `wrote`, `resolved`, `used`.
- **Outcomes:** `succeeded`, `failed` (tried, and it did not work), `denied`
  (tried, and something said no), `unknown`.

An event is one edge. Events with the same two ends that went the same way in
the same stretch are one row with a count, the first time and the last time:
forty failed logins in a minute are a row that says forty. The row is written
when its stretch is over, so an edge is there to be asked about a minute or
two after its events.

**`used` says what was acted by means of.** Its subject did something by way
of its object: an account and the address it came from, the key it presented,
the device it was on. That makes the object something the subject carries,
and two entities that carry a thing few others do share it (DESIGN 7.1;
README, "The graph"). Say it of the thing an actor holds, and not of what the
actor did something to: everyone who logs in to a host has not thereby got
the host in common. The `sshd` pack says it of an account and the address a
login came from.

**Say the failures.** An attempt that was refused is an edge. An attacker
fails far more often than it succeeds, and the failures are most of the trail
(DESIGN 7.5). An interaction that only tells of what worked leaves most of it
out.

**An entity is a name and no more.** `web-1` in one log and `WEB-1` in another
are one host: the case of a host, a domain or an address is dropped, with the
dot a full domain name ends in, and a hardware address is written with colons
however the log wrote it. Nothing else is: `root` on one host and `root` on
another are one `user:root`, and `alice` and `CORP\alice` are two, until
Helios is told which names are whose. A [binding](#bindings) is how it is told
that a name meant something else for a time, and an end that is such a name is
an end of what it meant: the row says the entity, and keeps the name in
`subject_was` or `object_was`. An event whose column for either end is
empty makes no edge, and is counted as without a key.

The cases beside an interaction say the rows it must make, by the table's
columns:

```json
"emits": [
  { "subject": "203.0.113.1", "object": "web-1", "outcome": "failed", "count": 2 }
]
```

What to know:

- What it reads should already be one account of each thing. Two interactions
  that tell of one connection from two logs are both counted; a fusion in
  front of them makes it one.
- Nothing reads `edges` as a derivation reads a dataset, and no rule is
  written on it yet.

### Bindings

`10.0.4.17` is one laptop at nine and another at two. A binding says of an
event that from then a name means something, so that what the name did is
what that did (DESIGN 5.3). What it makes is not an event: every change of
what a name means is a row of the table `bindings`.

```yaml
title: The address a DHCP server lent an interface
kind: binding
reads: dhcp
where:
  lease:
    class_uid: 4004
    activity_id:
      - 5
      - 7
  condition: lease
name:
  kind: address
  is: src_endpoint.ip
means:
  kind: interface
  is: src_endpoint.mac
lasts: 1d
ends:
  of: activity_id
  is:
    - 7
```

| Field | Says |
|---|---|
| `reads`, `where` | Which events, as for any derivation |
| `name` | The name: its `kind`, and the column that holds it (`is`) |
| `means` | What it means from the event's time: likewise |
| `lasts` | For how long, unless it is said again: a time, from `1m` to `30d`, and a day unless it says. Or `{seconds: column, or: 8h}`, where the event says for how long |
| `ends` | The events that end it: a column (`of`) and the values of it that do (`is`) |

A name means one thing at a time. An event that says it means what it meant
already makes it last longer and is no change. One that says it means
something else ends what it meant, then. An event that ends it and names what
is giving it up ends it only if that is what has it. What is older than what
is already known of a name is left out and counted, so a binding is as good
as the order its events arrive in.

**Bind to what the source knows.** A DHCP server knows which hardware address
it lent an address to. The name beside it is what the client called itself,
and a client may call itself `web-1`. The `dhcp` pack binds to the first and
not the second, and anything else that binds should ask the same of its
columns: which of them could the other end have chosen?

Names are followed: an address that means an interface that means a host is
the host's, four names deep at most. An interaction asks when it writes an
edge, by the time of the first of the edge's events. What is bound after the
edge is written does not change it.

A case says the rows that must be made, by the table's columns, and `null`
for a column that must be empty:

```json
"emits": [
  { "from_kind": "address", "from": "10.0.4.17", "to_kind": "interface", "to": "aa:bb:cc:00:11:22" },
  { "from": "10.0.4.17", "to": null }
]
```

### Publishing

```yaml
publish: true
```

A derivation that says this has its events published in the `events` feed
([FEEDS.md](../FEEDS.md)), for the systems beside Helios to read as things that
happened: a session, a deployment, a restart, a rate that left its usual. Each
telling of an event is a line, under the event's id. A published rate also has
what each of its keys did, hour by hour, in the `series` feed. Publish what
another system would want to know took place, and not the counts that are only
matter for a rule here.

### In order

Every kind but the aggregate takes its events in the order they happened, whatever
order they arrived in: a disconnect is no end to a session whose login has not
been read. So an event waits until the records being received are `wait` past
it, and is then taken in its turn. Two things follow. These kinds tell of
nothing sooner than `wait` after it happened, where an aggregate tells at
once. And an event received more than `wait` after it happened is late, and
left out, as it is for an aggregate whose window has closed.

A case may end before the end of time with `until`, and say what is then
still open:

```json
{
  "title": "A session nothing has ended is open, and says so",
  "records": [
    { "record": "<38>Dec 31 09:00:00 web-1 sshd[700]: Accepted password for root from 203.0.113.9 port 4243 ssh2" }
  ],
  "until": "2025-12-31T12:00:00Z",
  "emits": [],
  "open": [ { "user.name": "root", "helios.is_open": true } ]
}
```

(A sample is taken as received on 1 January 2026, so a line that gives no
year is of 2025.)

The cases beside a derivation are records and the events they must make:

```json
[
  {
    "title": "Eight names from one address in eight minutes",
    "records": [
      { "record": "<38>Dec 31 04:10:00 web-1 sshd[900]: Failed password for invalid user admin from 198.51.100.44 port 5100 ssh2" }
    ],
    "emits": [
      { "src_endpoint.ip": "198.51.100.44", "count": 8, "helios.key": { "address": "198.51.100.44" } }
    ]
  }
]
```

Each record is of the dataset the derivation reads, or says which with
`dataset`, and is taken as received when it says it happened unless it says
otherwise with `received_at`. `emits` is the events there must be once every
window has closed, each given by the columns that matter: there must be as many
as are listed, and each must have those values. `helios pack test` runs them,
and a derivation with a failing case fails the pack.

A proposed mapping is tried with the pack's derivations over their cases as it
is with its rules, so a mapping that moves a column a derivation reads says so
before it is accepted. Derivations themselves are written by hand: nothing
proposes one yet.

## Patterns

A rule reads one event. A pattern reads an edge and the graph around it
(DESIGN 9.2): an address let in to one host after being refused at several is
nothing in any one event, and is plain in the edges. A pattern is a file of
[Rego](https://www.openpolicyagent.org/docs/latest/policy-language/) under
`patterns/`, written as Nomos writes its norms, so that whoever can write one
can write the other:

```rego
# METADATA
# title: An address is let in after being refused at several other hosts
# description: What goes from door to door, and finds one open.
# custom:
#   helios:
#     select: {predicate: authenticated_to, subject: address, object: host, outcome: succeeded}
#     needs:
#       refused: {ask: neighbours, of: subject, direction: out, predicate: authenticated_to, outcome: [failed, denied], within: 1h}
#     severity: high
#     techniques: [T1110, T1021.004]
package helios.patterns.sshd.let_in_after_refusals

elsewhere contains refusal.entity if {
	some refusal in input.answers.refused.neighbours
	refusal.entity != input.edge.object
}

signal contains found if {
	count(elsewhere) >= 3
	found := {"reason": sprintf("%s was let in to %s after being refused at %d other hosts", [input.edge.subject, input.edge.object, count(elsewhere)])}
}
```

The comment at the top says what the pattern is about and what it needs to
know; the rule says what to make of it. The pattern does no walking of its
own: it declares its questions, Helios answers them from the graph for each
edge the pattern is about, and the rule is handed the answers.

| Under `custom.helios` | |
|---|---|
| `select` | The edges it is about, by `predicate`, the kind of `subject` and of `object`, and `outcome`: one word or a list, and any where left out. A pattern is asked only about these |
| `needs` | Up to eight questions, each under the name its answer is given by |
| `severity` | `informational`, `low`, `medium`, `high` or `critical`: what a signal of it weighs |
| `techniques` | ATT&CK techniques, as a rule's tags name them |

The package begins `helios.patterns.`, and the rule is `signal`: a set, each
member of it one thing found, with a `reason` in words. A member may name the
`entities` it is about, as `kind:name`, eight at most; left out, they are the
edge's two ends. Whatever else it holds is kept with the signal.

| A question | Asks | Is answered |
|---|---|---|
| `ask: neighbours` | What one end (`of: subject` or `object`) did (`direction: out`), had done to it (`in`) or `both`, in the time `within` before the edge, kept to an `outcome` and a `predicate` where given | `neighbours`: each other entity with `direction`, `predicate`, `outcome`, `count`, `first`, `last`, `first_ever`, `approximate`; and `more` where there were over `limit` (50 unless given, 200 at most) |
| `ask: between` | What the subject had done to the object before this | `before`: for each thing done and how it went, `count`, `first`, `last`, and how many others have done it to the object (`subjects_of_object`) and to how many the subject has (`objects_of_subject`). Empty where the edge is new |
| `ask: walk` | What led to one end (`way: backward`, the default) in the time `within` before the edge, or followed from it (`forward`) in the time after, in `depth` steps (3 unless given, 8 at most), each no earlier than the one before | `steps`: each with `depth`, `subject`, `predicate`, `object`, `outcome`, `at`, `approximate`; with `more` and `deeper` |
| `ask: nomos` | What Nomos says of the two ends | `read`, whether Nomos is read at all; `subject` and `object`, each what Nomos holds of it (its `item`, `class`, `systems` with how critical each is, what it `rests_on`, whether it is a `decoy`) or `null`; and `related`, the ways Nomos says the two are tied, either way round, or `null` where one of them is nothing of Nomos's |

`within` is a length of time as `90s`, `10m`, `1h` or `7d`, thirty days at
most. The rule reads:

| In `input` | |
|---|---|
| `edge` | `subject`, `predicate`, `object`, `outcome`, `count`, `first`, `last`, `said_by` (the interaction that made it), and `subject_was` and `object_was`, the names the ends went by where a binding resolved them |
| `subject`, `object` | Each end's `entity`, `kind`, `name` and `first_seen` |
| `answers` | Each question's answer, under its name |

Every time is a whole number of seconds since 1970, so that two can be taken
from each other. `data.deployment` is what whoever runs Helios says of their
own estate, from the file given to `helios serve --pattern-data`: which hosts
and accounts are decoys, for one, which `decoy_login` reads as
`data.deployment.decoys`.

A pattern has three answers for an edge, and not two. It finds something; or
it finds nothing and every answer it was given was whole, which is a pass; or
it finds nothing and something it asked could not be fully answered, which is
**unknown** and is counted apart. Nomos not being read, an end of the edge
being nothing Nomos can be matched to, an answer cut off at its limit, and
edges the graph had no room for, each make it so. "Nomos holds no tie between
these two" is a finding only where Nomos was asked and knew both; where it
did not, a pattern that says so is guessing, and `input.answers.<name>.related
== null` is how the rule tells the two apart from an empty list.

### A pattern's cases

Beside a pattern is a file of the same name ending `.json`: the edges there
were, the one the pattern is asked about, and how many things it should find.

```json
[
  {
    "name": "refused at three hosts, then let in to a fourth",
    "before": [
      {"subject": "address:203.0.113.9", "predicate": "authenticated_to", "object": "host:db-1", "outcome": "failed", "ago": "40m"},
      {"subject": "address:203.0.113.9", "predicate": "authenticated_to", "object": "host:db-2", "outcome": "failed", "ago": "30m"},
      {"subject": "address:203.0.113.9", "predicate": "authenticated_to", "object": "host:mail-1", "outcome": "failed", "ago": "20m"}
    ],
    "edge": {"subject": "address:203.0.113.9", "predicate": "authenticated_to", "object": "host:web-1"},
    "finds": 1,
    "says": "refused at 3 other hosts"
  }
]
```

| Key | |
|---|---|
| `before` | The edges the graph held: `subject`, `predicate`, `object`, with `outcome` (`succeeded` unless given), how long before the judged edge (`ago`, at the same time unless given) and a `count` |
| `edge` | The edge the pattern is asked about. Left out for a [pattern on a schedule](#a-pattern-on-a-schedule) |
| `nomos` | Lines of Nomos's feeds as it publishes them, each with its `feed`, where the pattern asks Nomos. Left out, Nomos is not read |
| `deployment` | What `data.deployment` is for this case |
| `finds` | How many things it should find |
| `says` | Something every reason should hold |
| `unknown` | `true` where finding nothing here would not be a pass |

`helios pack test` runs them, and wants of every pattern a case where it finds
something and a case where it finds nothing: a pattern that cannot fire, and
one that cannot keep quiet, both pass a file of cases that only asks one of
them.

### Turning a pattern on

A pattern in a pack does nothing until someone turns it on, with
`helios pattern enable <pack>/<pattern>`, and only after `helios pattern try
<pack>/<pattern>` has run it, as it now is, over the edges already stored and
shown what it would have found. Changing its file turns it off until it is
tried and turned on again. From then on it is asked about each edge it is
about as the edge is told of, and what it finds is a row of `signals` of kind
`pattern`, which lands on its entities as a rule's does.

### A pattern on a schedule

Some things no edge shows and a month of them does (DESIGN 9.7): an address
refused twice a day for weeks, or accounts that between them keep one
machine busy around the clock. A pattern that says what it is `about` is
asked by the clock and not of an edge:

```rego
# METADATA
# title: An address was refused a few times a day, on many days
# custom:
#   helios:
#     about: address
#     over: 30d
#     every: 1d
#     severity: medium
#     techniques: [T1110]
package helios.patterns.sshd.slow_guessing

most := max([day.count | some day in input.profile.days])

signal contains found if {
	input.profile.active_days >= 7
	input.profile.refused >= 10
	input.profile.refused * 10 >= input.profile.events * 9
	most <= 20
	found := {"reason": sprintf("%s was refused %v times on %v days", [input.entity, input.profile.refused, input.profile.active_days])}
}
```

| Under `custom.helios` | |
|---|---|
| `about` | `ring`: it is asked of each ring that stands. Or a kind of entity (`address`, `host`, `user`, `process`, `resource`, `domain`, `file`, `key`, `service`, `interface`): it is asked of each one that did anything in the time it looks back over, twenty thousand at most, in the order of their names |
| `over` | How far back it looks, from `1d` to `400d`: ninety days unless given |
| `every` | How often it is asked, from `1h` to `30d`: a day unless given |

It has no `select` and no `needs`, which are of an edge. The rule is handed
the thing it is about, with what that did over the time:

| In `input`, about a ring | |
|---|---|
| `ring.name` | As `ring:7` |
| `ring.members` | Each with `entity`, `kind`, `name`, `since` (when it became a member) and its `profile` |
| `ring.bonds` | The ties between two members, each `a`, `b`, `weight`, and `why` as `GET /v1/rings/{id}` gives them |
| `ring.marks` | What the members are joined by sharing, as `address:198.51.100.23` |

| In `input`, about an entity | |
|---|---|
| `entity`, `kind`, `name` | What it is |
| `profile` | What it did over the time |
| `shares` | Whom it shares something with that few carry: each `with`, `weight`, and `through` (`observable`, `carriers`, `weight`) |
| `rings` | The rings it is in, as `ring:7` |

In both, `about` is `ring` or the kind, `now` is when it is asked and `over`
how far back it looks, in seconds. A `profile` is what
`GET /v1/graph/profile` gives: `events`, `first`, `last`, `active_days`,
`others` (how many things it did anything to), `refused`, `hours` (twenty-four
counts by the hour of the day in UTC, of the `hours_of` events whose hour is
still kept, which is ninety days' worth), `weekdays` (seven, from Monday),
`did` (each `predicate`, kind it was done `to`, `outcome` and `count`) and
`days` (each `day` and `count`).

What it finds is a signal on the ring, or on the entity, and then on any
`entities` the finding names. It is said **once**: found again at the next
asking, it is not a second signal, and it is one again only after an asking
that did not find it. A reason's numbers may change from day to day; it is
the entities a finding is of that say whether it is the same one.

Its cases have no `edge`. One about rings is asked of the rings that are
found in the case's `before` edges, and one about a kind of each entity of
the kind in them; `finds` is how many things it finds of them all. `ago` may
be as long as `400d`.

It is tried and turned on as any pattern is: `helios pattern try` asks it now
and shows what it finds, and makes no signal. Once on, it is asked when it is
due, and `helios pattern run <pack>/<pattern>` asks it at once.

It looks back over the edges there are. An event that arrives after its
minute is over makes no edge, so a month of old logs sent today is not a
month a pattern can look back over until its history is taken in (`helios
derivation backfill`, above) for each interaction the pattern goes by.

### What a pattern may not do

A pattern reads what it is handed and nothing else. It cannot fetch anything,
read the clock or draw a random number: the same edge in the same graph gets
the same answer. A rule that runs longer than a tenth of a second on an edge,
or on one ring or entity, is stopped and counted as having failed on it, and `helios pattern list` says
so. That catches a rule that loops; it does not make a pattern safe to take
from a stranger, any more than a mapping is
([above](#what-a-mapping-may-not-do)): a pack is something
whoever runs Helios has read.

A pattern and a rule of one pack cannot have the same name, since both are
detections named `<pack>/<name>`.

## Models

A rule says what is wrong. A model is told what to watch and learns from what
is stored what is usual, and says something of whoever does otherwise. It is a
file under `models/`. Helios has three kinds: `sequence`, the order an entity
does things in; `embedding`, what a text an entity used is like; and `link`,
who an entity has to do with in the graph. This is a `sequence`; the other
two have parts of their own below.

```yaml
title: An account's requests came in an order no account's do
kind: sequence
severity: medium
techniques: [T1020]
reads: ai.api
where:
  request:
    class_uid: 6003
  condition: request
entity:
  kind: user
  is: actor.user.uid
symbol:
  - api.operation
  - ai_model.name
  - status_code
  - column: message_context.completion_tokens
    under: [256, 1024, 4000]
  - since_last: [1s, 1m, 10m, 1h, 1d]
order: 2
run: 5
over: 30d
every: 1h
beyond: 0.999
least: 100
```

| Key | |
|---|---|
| `title`, `description`, `severity`, `techniques` | As a rule's |
| `kind` | `sequence`, `embedding` or `link` |
| `reads` | The dataset whose events it reads, one of the pack's |
| `where` | Which of them, written as a Sigma rule's `detection`. Left out, all of them. Not of a `link` |
| `entity` | Whose doings are put in order: the `kind` of entity, and the column that names it (`is`). An event with nothing there is left out. Not of a `link`, whose entity is the subject of its edges |
| `symbol` | Of a `sequence`. What one event is called, from these parts in turn. A column's name is its value. A `column` with `under` is a number, called by the first bound it is under (`<256`, `<1024`, `<4000`, `4000+`). `since_last` is how long since the same entity's last event, called the same way (`<1s` … `1d+`, and `first`). A part with nothing in it is `-` |
| `order` | Of a `sequence`. How many events back what came before is remembered: 1 to 4, 2 unless given |
| `run` | Of a `sequence`. How many events in a row are judged together: 2 to 50, 5 unless given |
| `value`, `against`, `like` | Of an `embedding`: see below |
| `edge`, `outcome` | Of a `link`: see below |
| `over` | How far back it reads |
| `every` | How often it is asked, and how long one period of an entity's is. `over` is at least eight of these |
| `beyond` | How much of what was usual a run must be more surprising than, to be said: above 0.5, 0.999 unless given |
| `least` | How many periods of what is usual there must be before it says anything of anybody: 10 at least, 100 unless given |

Keep what an event is called coarse. Every part multiplies how many different
things there are to learn, and a model that has seen each thing twice knows
nothing: a few values to a part, and a handful of parts.

Each time it is asked, it reads its dataset's events from `over` back and puts
each entity's in order. On the first three quarters it counts what follows
what: after these two things, how often this one. Then each event has a
surprise, in bits: little for what nearly always follows, much for what never
has. Where it has seen a context seldom it leans on the shorter one, and in the
end on how common the thing is by itself. An entity's score for a period is the
mean surprise of its most surprising `run` events in a row, since one odd
thing is an accident and five in a row are somebody doing something else. The
scores of the last quarter are what is usual, and the line is drawn where
`beyond` of them are under it. Whoever scores beyond the line in the period
just gone is said.

**Its baseline.** Beside every model the simplest thing that could be done in
its place is run on the same events, and drawn its own line the same way. For
a sequence that is how rare each thing is by itself, with nothing remembered
of what came before. Only what the model says is a signal, but what the
baseline says is counted and shown wherever the model's is. A model is worth
its keep for what it says that its baseline does not, and a pack should say
so with a case of each.

### A model that weighs a text

```yaml
title: An account was used by a client unlike any it has used
kind: embedding
severity: medium
techniques: [T1078]
reads: ai.api
entity:
  kind: user
  is: actor.user.uid
value: http_request.user_agent
against: own
over: 30d
every: 1h
```

| Key | |
|---|---|
| `value` | The column whose text is weighed. An event with nothing there is left out, and only the first 512 characters of a text are weighed |
| `against` | Whose past a text is to be unlike: `own`, what the entity itself used before, or `all`, what anybody did. `own` unless given |
| `like` | Texts that are known, up to a thousand. With these the model asks something else: how like the nearest of them a text is. Nobody's past comes into it, and `against` is not given |

A text is turned into numbers such that texts that are alike come to numbers
that are near each other, and the distance between two texts is between
nought, for the same, and about one, for nothing in common. Each time the
model is asked, a text an entity used in a period is weighed against every
text used in an earlier period: one used before scores nothing, and one never
used scores its distance from the nearest that was. So a program's next
version is a little new, and somebody else's program is new altogether. An
entity's score for a period is that of its newest text. The periods of the
last quarter of what it reads are what is usual, and the line is drawn where
`beyond` of them are under it, as for a sequence. A text is new once: from the
next period it is one the entity has used.

Against its `own` past, an entity's first period has nothing to be unlike and
is not weighed: the model says nothing of an account on the day it is made.

With `like` a text scores by how near it is to the nearest of those listed,
from nought to one, and every period of what it reads is what is usual.

**Its baseline** is the same question with no notion of likeness: how many
texts an entity used in the period that were never used before, or that are
one of those listed letter for letter. Where accounts go over to new versions
of things now and then, one new text in an hour is usual and that baseline
can say nothing of it; where nobody ever changes anything, any new text is
beyond what is usual and the model says no more than its baseline does. The
pack `ai-api` has a case of each.

**What turns a text into numbers** is the server's to choose, and a pack says
nothing of it. Unless it is given another, Helios uses one of its own that
counts every three characters in a row of a text: it knows how texts are
spelled and nothing of what they mean, so `curl/8.5.0` is near `curl/8.6.0`
and two names for one thing are as far apart as any two words. That is enough
for what is named by its maker and version, as clients are. `helios serve
--embedder-url http://gpu.example:11434 --embedder-model <name>` asks
something that answers as Ollama does (`POST /api/embed`) in its place. What
is sent there is the texts of the column and those under `like`, a text once,
with nothing of who used it or when. A model is another model by another
embedder, and is tried again before it is on. `helios pack test` always goes
by the one that is Helios's own, so that a case comes out the same everywhere.

Not for a column that is different in every event. A model of this kind
weighs at most fifty thousand different texts at an asking, and says so and
nothing else where there are more.

### A model of the graph's edges

```yaml
title: An account logged in to a host that none like it use
kind: link
severity: medium
techniques: [T1021.004]
reads: sshd
edge: user_to_host
outcome: succeeded
over: 30d
every: 1h
```

| Key | |
|---|---|
| `edge` | The derivation whose edges it reads, by its file's name: one of the pack's, of kind `interaction`, that reads the dataset under `reads` and nothing else |
| `outcome` | Which of its edges: those that `succeeded`, `failed`, were `denied`, or whose outcome is `unknown`. Left out, all of them |

A model of this kind reads no events. It reads what its derivation has made
of them: each subject, the objects it did the thing to, and when it first
did. So it has no `entity` and no `where`. Its entity is the subject of the
edges, and which events count was the derivation's to say.

Each time it is asked, it goes through the periods in order, and in each one
looks at every edge that is new to its subject: an object the subject had
not done this to in anything the model read. It weighs that edge by asking
who else has it. Those like a subject are those that share its objects, and
an object shared counts for less the more subjects have it: two accounts on
the same three hosts of one team are much alike, and two that both pass
through the gateway everybody uses are hardly alike at all. The chance the
subject would come to have the new object is the share of that likeness that
lies with those who already have it. A small part is left for how common the
object is among everybody, so that nothing is impossible. The surprise of
the edge is the bits of that chance, and a subject's score for a period is
the bits of all its new edges of the period added up: one host none like it
use may be a favour done for another team, and four in an hour are somebody
going from host to host. The line is drawn as for the other kinds.

Three things are not weighed. An edge that is not new: what a subject does
every day says nothing here. A subject's first period, when it has no
objects to be like anybody by. And an object new to everybody: there is
nobody to be like or unlike in having it, and the first login to a host set
up yesterday is not news of whoever made it.

**Its baseline** goes by how few have the object at all, and nothing of who
the subject is. It is surprised by a host only three people use, even when
they are the subject's own team, and at ease with a host another team all
use. The pack `sshd` has a case of each way round.

**The edges have to be there.** Edges are made of events as they arrive, and
a month of old logs sent today makes none. Where the derivation has not been
running for as long as the model reads back, take the history in first:
`helios derivation backfill <pack>/<edge> --from 30d --to <time> --by <who>`
makes the edges the logs would have made. `helios model try` says how many
stretches of edges it read, and with too few it draws no line.

Whoever asks a model of this kind must be allowed to read its dataset and
the graph both.

### A model's cases

What is usual is weeks of events, too many to write down as records. So a case
is of one of two kinds. One gives records and what the model is to read them
as, which tests the mapping and the model's reading of it together:

```json
{
  "name": "what an account's requests are called",
  "records": [
    {"record": {"timestamp": "2025-12-31T09:00:00Z", "type": "request", "account_id": "acct_ana", "operation": "messages.create", "model": "large-2", "status": 200, "output_tokens": 412}}
  ],
  "reads": [
    {"entity": "user:acct_ana", "did": ["messages.create large-2 answered <1024 first"]}
  ]
}
```

For a `link` the records are put through the pack's mapping and then the
derivation, and `did` is the objects of the edges made, each with its kind
(`host:web-1`), in the order they were first done.

The other gives what is usual and what is then done, in what the model calls
things (for an `embedding`, the texts themselves; for a `link`, the
objects), and who the model and its baseline are each to say something of:

```json
{
  "name": "two models asked in turn, each request one every account makes: only the model says so",
  "usual": [
    {"entities": 30, "each": "1h", "did": ["messages.create large-2 answered <1024 <1d", "messages.create large-2 answered <1024 <1m"]},
    {"entities": 20, "each": "1h", "did": ["messages.create small-1 answered <256 <1d", "messages.create small-1 answered <256 <1m"]}
  ],
  "then": [
    {"entity": "user:mallory", "did": ["messages.create large-2 answered <1024 <1m", "messages.create small-1 answered <256 <1m", "messages.create large-2 answered <1024 <1m", "messages.create small-1 answered <256 <1m", "messages.create large-2 answered <1024 <1m"]}
  ],
  "says": ["user:mallory"],
  "baseline_says": []
}
```

| Key | |
|---|---|
| `usual` | What is done over and over, for as far back as the model reads: so many `entities` (or the one `entity` named), each doing the things in `did` in order once `each` so often (as often as the model is asked, unless given), one thing `apart` from the next (a second, unless given). With `for_last`, only for so long before what is then done: something that became usual lately. Entities are called by their place in the list unless `named` gives them a name, and two lines of the same `named` are the same entities, so that some can do one thing all along and lately another |
| `then` | What an `entity` does in the period that is judged, one thing `apart` from the next. An entity that `usual` names too did what is usual first |
| `says` | Who the model must say something of, and nobody else |
| `baseline_says` | The same for its baseline |

`helios pack test` runs them, and wants of every model a case where it says
something of somebody and a case where it says nothing.

### Turning a model on

A model in a pack does nothing until someone turns it on, with `helios model
enable <pack>/<model>`, and only after `helios model try <pack>/<model>` has
asked it, as it now is, of what is already stored: who it and its baseline
would each have said something of over the last week, with the run of events
each finding rests on. Changing its file turns it off until it is tried and
turned on again. From then on it is asked every `every`, and what it finds is a
row of `signals` of kind `model`, which lands on its entity as a rule's does.
It tells nobody by itself.

Somebody it has said something of is not said again until a day has gone by
with nothing found of them. And they are left out of what is usual for as long
as the model reads back: otherwise an attack that goes on would become what is
usual, and whoever joined it later would not be seen.

### What a model does not do

- It knows nothing it was not shown. What an entity does for the first time
  is surprising whoever does it, and a model says so of a new customer with a
  new habit as readily as of an attacker. Its signals are for adding up with
  others on an entity, and it is not for telling anybody by itself.
- It judges by when things happened. An event that arrives after the period
  it is of was judged is learned from and never judged.
- It reads at most five million events at an asking, and says so and nothing
  else where there are more: read over less, or of fewer events.
- It weighs each entity alone. That several accounts do the same odd thing in
  step is not something it sees.
- A model that weighs texts is told what a text says, and whoever sends the
  text chooses that. It finds those who did not think to say what the
  account's own programs say, and nobody who did.
- A model of edges knows one derivation's edges and nothing else: not what
  kind of thing an object is beyond its name, not who reports to whom, not
  any other way two accounts are alike. An edge is new to it once in as far
  back as it reads, so something done every other month is new every time.
  And it cannot tell why: somebody who logs in once to another team's host
  to help them is weighed as whoever took an account and did the same.

## Planted attacks

A rule's cases say what the rule does. A planted attack says what somebody did,
and asks of every rule whether it would have been seen. It is a file under
`attacks/`, holding the records the attack left, as they would arrive:

```json
{
  "title": "Passwords were guessed for root until one was right",
  "description": "One address tries password after password for root, is cut off, comes back, and gets in.",
  "techniques": ["T1110.001", "T1078.003"],
  "caught_by": ["root_login_accepted", "too_many_attempts"],
  "records": [
    {"record": "<38>Dec 31 03:00:01 web-1 sshd[814]: Failed password for root from 203.0.113.9 port 4242 ssh2"},
    {"record": "<38>Dec 31 03:00:11 web-1 sshd[815]: Accepted password for root from 203.0.113.9 port 4250 ssh2"}
  ]
}
```

| Key | |
|---|---|
| `title`, `description` | What was done, and how |
| `techniques` | The ATT&CK techniques it is an instance of |
| `records` | The records it left. Each has `record`, and may have `format`, and `dataset` where the pack has several |
| `caught_by` | Rules of this pack that must fire on it, by name. Leave it out to say nothing |
| `out_of_reach` | Why no rule on one event can catch it, where none can |

Each record is read and mapped as it would be, so an attack tests the mapping
and the rules together, and goes on testing them when either changes. A rule
catches an attack by firing on any of its records, or on any event the pack's
derivations make of them: a list of names tried one login at a time is no one
record, and is caught by the rule on the event the failures add up to.

```bash
helios pack test packs/sshd
```

```
  planted attacks: 3
    beyond  key_used_from_a_new_address: A person's key was used from somewhere they had never been (2 records)
        out of reach: The login is like every other login of this user. …
    caught  root_password_guessed: Passwords were guessed for root until one was right (7 records; root_login_accepted on 1, too_many_attempts on 2)
```

- **An attack nothing catches is not a failure.** It is a gap somebody wrote
  down, printed as `MISSED`, and worth more than one nobody has. Write the
  attack first, when a thing has happened; the rule can follow.
- **A rule named in `caught_by` that does not fire is a failure**, of
  `helios pack test` and of any proposal that would cause it.
- **Some attacks cannot be caught by a rule on one event,** nor on anything a
  derivation here makes. A slow one, or one that is two people's ordinary acts
  fitting together, is in the pack all the same, with `out_of_reach` saying
  what it waits for. The corpus is how it is known when something can catch
  it: `names_guessed_one_at_a_time` was out of reach until there were derived
  events, and is now caught.
- **Write what was done, not what a rule looks for.** An attack written from
  its rule tests nothing. Take the records from the case where there was one.

With Helios running, `helios attack list` and the table `attacks` say which
detections that are on see each, and which would if they were turned on. Nothing
an agent can call changes an attack: the corpus is what proposals are judged
by, so it is kept by hand.
