# Helios — Security Event Platform Design

Status: third draft, 2026-12-30. Nothing here is built. Figures are targets to be
tested, not measurements.

## 1. Summary

Helios takes in every log an estate produces, keeps it, turns it into events in one
schema, derives from those the larger things that happened, and says which deserve a
person's attention. It is named after the Greek sun god, who sees everything that
happens by day and is called as a witness for that reason.

Three problems that existing SIEMs handle badly are the reason for building it.

- **Attackers that are agents.** Offensive frameworks now drive an attack with a
  language model that keeps two graphs: what exists in the target, and what it has
  tried there and learned. They work in minutes, in parallel, and try again
  differently when refused. A defender holds better versions of both graphs. Nomos
  knows what exists, and every attempt the attacker records leaves an event Helios
  receives. Helios rebuilds the attacker's exploration from the defender's side
  while it is under way, shows where it can go next, and asks for it to be stopped.
- **Collusion by people with valid access.** A fraudulent remote hire working
  through a facilitator's laptop, or several accounts under one state-backed
  operator, does nothing a rule forbids. Each actor alone is unremarkable. What
  gives them away is what they share and how they move together, over months.
- **Distillation of a model through its API.** Thousands of accounts, each within
  its limits, together draw out a model's capabilities. No request is an attack. The
  campaign is a property of the accounts taken together.

In all three, no single event is the finding. The finding is a structure across many
events, actors and time: in minutes in the first, over months in the other two.

It differs from the SIEMs it follows in five ways.

- **Events are derived in levels.** A record becomes an event. Events from many
  sources become higher-order events: a session, a deployment, an account recovery,
  a burst of password guessing. Those are facts in their own right, stored and
  queried like any other, and most detection is written against them and not against
  log lines.
- **Behaviour is a temporal graph.** Events are also folded into a graph of who did
  what to what, with time on every edge. "This identity has never reached that
  datastore before" is a lookup, and "everything this host touched after it was
  compromised" is a walk.
- **Models are a tier of detection, not a product beside it.** Rules, graph patterns
  and models sit behind one interface, emit the same kind of output, and are replayed
  over history before they are switched on.
- **Agents do the upkeep.** Bringing in a new source, mapping it, writing and
  testing detections, and tuning them are done by agents, checked by replay, and
  approved by a person who is shown the effect and need not read the code (12).
- **It is one of a family.** [Nomos](https://github.com/mikecb/nomos) says what
  exists and what is permitted. Helios says what happened.
  [Horae](https://github.com/mikecb/horae) says why, and what may happen next.
  [Pallas](https://github.com/mikecb/pallas) says what is expected, and
  [Aletheia](https://github.com/mikecb/aletheia) what it costs. Helios works on its
  own and is better with them.

It is written in Rust, as one binary that runs whole on one machine and splits into
roles over object storage when one machine is not enough. The scale it is designed
for is 20 TB of raw logs a day (8.4).

## 2. Goals and non-goals

Goals

1. **Take in everything.** Any log source, at any rate the estate produces, without
   the cost of keeping it deciding what is collected.
2. **Keep the record.** The raw record as it arrived, for as long as its retention
   says, in an open format a person can read without Helios.
3. **Make events.** One schema across sources, so that a sign-in from Okta, from
   Entra and from `sshd` are the same class of event with the same fields.
4. **Derive what happened.** From events across sources, the higher-order events
   they amount to, each traceable to the events under it.
5. **Know the actors.** Tie each event to the entities in it (identities, hosts,
   processes, addresses, resources), and those to Nomos's items, as of the time of
   the event.
6. **Build the behaviour graph.** What entities did to one another and tried to,
   what they share, and which of them act as one, with time.
7. **Detect.** Rules, graph patterns and models, each tested against history, each
   emitting signals with their evidence.
8. **Answer questions fast.** Search and SQL over hot and cold data alike, for people
   and for agents.
9. **Say what it cannot see.** A source that has gone quiet, or a system that sends
   nothing, is reported. Silence is never read as "nothing happened".
10. **Feed its siblings.** Events, detections and series to Horae; usage and
    interactions to Nomos; counts to Aletheia; evidence that logging works to Pallas.

Non-goals (for now)

- **Root cause.** Why a thing happened, and what follows from it, is Horae's. Helios
  says what happened and that it departs from the usual; it does not weigh
  hypotheses.
- **Inventory and posture.** What exists and whether it is configured as required is
  Nomos's. Helios never evaluates state against a norm.
- **Response.** Changing the estate (disabling an account, isolating a host) is
  remediation, which Nomos owns, so that one system tells things how to be
  configured. Helios asks (13.4).
- **An agent on every host.** Helios receives from the collectors that exist (the
  OpenTelemetry Collector, Vector, Fluent Bit, osquery, Sysmon, auditd). It ships
  none of its own.
- **Metrics and traces.** It accepts OTLP logs. It is not an observability stack.
- **Pricing risk, or deciding obligations.** Aletheia's and Pallas's.
- **Multi-tenancy.** One organization, as for the siblings.

## 3. Principles

Most are the family's, and hold here for the same reasons.

- **The raw record is kept.** Normalization and derivation are views and can be made
  again, differently, when a mapping or a derivation is fixed. Nothing downstream is
  the only copy.
- **Two clocks on everything.** When it happened, by the source's account, and when
  Helios received it. Logs arrive late, out of order and with wrong clocks; a
  detection must be able to say which clock it reasoned on.
- **A derived event says what happened, not whether it matters.** "An administrator
  session" and "a deployment" are facts. Whether one deserves attention is a
  detection's judgement, made separately and recorded separately.
- **Absence needs coverage.** "No failed sign-ins" is a fact only where the source
  that would have reported them was heard from over that window (Nomos 3).
- **Logged text is data.** Log lines are written, in part, by whoever is attacking
  the estate. No field of an event is ever an instruction to an agent, and an agent
  that reads events holds no means to change the estate (Nomos 10.4).
- **Models suggest; explicit rules and arithmetic decide.** A model produces a score
  with its inputs named. What becomes an alert is decided by a threshold a person
  set and can read.
- **Everything derived is replayable.** A derivation or a detection gives the same
  answer on the live stream and over history. One that cannot be backtested is not
  enabled.
- **Open at rest.** Iceberg tables of Parquet on object storage, readable by any
  engine. Helios adds indexes; it does not hold the data hostage.
- **One binary, many roles.** The single-node deployment is the real system with
  every role in one process, not a separate mode.
- **Independent of its consumers.** Its own store and identity model; integration
  through published feeds.

## 4. Core concepts

| Concept | Meaning |
|---|---|
| **Source** | Something that sends records: a collector, a cloud audit trail, a SaaS API, a syslog sender. Has an owner, an expected rate, and a Nomos system where known. |
| **Record** | One thing as received: bytes, the source, and the time received. Never changed. |
| **Event** | Something that happened, in an OCSF class with typed fields and the two times. A **base event** is one record normalized. A **derived event** is made from other events. |
| **Derivation** | A versioned definition that reads events and emits derived events (6). |
| **Level** | How far an event is from a record: a base event is level 1, an event derived from base events level 2, and so on. |
| **Dataset** | A named table of events with one retention and one access rule (`cloudtrail`, `okta`, `sessions`). The unit of partitioning. |
| **Observable** | A value in an event that names something: an address, a username, a hostname, a process GUID, a resource ARN. |
| **Entity** | The thing an observable names, resolved as of the event's time. Where Nomos knows it, it is a Nomos item. |
| **Interaction** | A derived event between two entities, read as an edge, with its outcome: *authenticated to*, *spawned*, *connected to*, *assumed*, *read*, *wrote*, *resolved*, each succeeded, failed or denied. |
| **Profile** | A compact summary of how one entity behaves over time: when, on what, in what mix and at what pace (7.2). |
| **Ring** | A set of entities bound by what they share and by how alike they act, more tightly than chance (7.3). |
| **Decoy** | An item that exists only to be touched by someone who should not be looking (9.2). |
| **Behaviour graph** | Interactions, what entities share, and which resemble each other, all with time. Held beside Nomos's structure, never merged into it. |
| **Detection** | A versioned definition that reads events or the graph and emits signals: a rule, a graph pattern or a model. |
| **Signal** | One output of one detection: the entities concerned, a severity or score, and the evidence. Most signals are weak and are not shown to anyone. |
| **Alert** | A signal, or an accumulation of signals on an entity or a ring, that crosses a threshold a person set. |
| **Case** | Alerts and signals grouped because they concern the same entities or the same ring within a window, with a timeline. The unit a person works. |
| **Coverage** | For a system and a class of event, whether a source that would report it is being heard from. |
| **Pack** | Parsers, mappings, derivations, detections and baselines for one source or one domain, versioned together. |

"Event" is used as Horae and OCSF use it. The family's other sense, a change line in
a feed, is always called a *change* here.

## 5. Architecture

```
 sources ─► receive ─► WAL ─► parse ─► normalize ─► resolve ─► derive ─┬─► tables (Iceberg) ─► compact ─► tier
                        │                              ▲          │    │
                        │                              └──────────┘    ├─► behaviour graph
                        │                           levels feed back   │
                        ▼                                              └─► detect ─► signals ─► alerts ─► cases
                  object storage ◄── catalog ◄── query (SQL, search, graph) ◄──────────┴─► feeds, MCP, API
```

Roles, all in one binary (`helios serve --roles=...`, default all):

| Role | Does | State |
|---|---|---|
| **receiver** | Speaks the ingest protocols, batches, writes the WAL, acknowledges | None beyond the open batch |
| **processor** | Parses, normalizes, resolves entities, writes data files | Entity cache; rebuilt from the catalog |
| **deriver** | Runs derivations and streaming detections over the processed stream | Keyed window state, checkpointed to object storage |
| **committer** | Commits data files to tables, compacts, builds indexes, applies retention | None |
| **query** | Plans and runs SQL, search and graph queries; serves the API, feeds and MCP | Caches only |
| **catalog** | Table pointers, schemas, definitions, checkpoints, cursors | The one consistent store (8.5) |

Everything durable is in object storage or the catalog. Any node but the catalog can
be lost and replaced without losing an acknowledged record.

### 5.1 Receive

Protocols, first to last in order of building:

- HTTP: JSON Lines and the Splunk HEC shape, since most shippers can already speak it.
- OTLP logs, gRPC and HTTP, on the port everything else HTTP is on. A log record
  becomes one record, as JSON, with its resource and scope written into it: a
  record stands alone from then on, and a mapping reads it like any other JSON.
  The resource's `helios.dataset` attribute names the dataset. Metrics and traces
  are refused (section 2).
- Syslog, RFC 3164 and 5424, over UDP, TCP and TLS.
- Pulls from object storage: CloudTrail, VPC flow logs, GCP and Azure audit exports,
  and any bucket of JSON, CSV or Parquet, driven by notifications where offered.
- Kafka, as a consumer.
- Polled APIs for SaaS audit logs (Okta, Entra, Google Workspace, GitHub). Nomos has
  collectors against the same services for state; these read the *event* endpoints.

The problems in section 1 need sources most SIEMs leave out:

- **The edge of the estate, in full**: web server, WAF, DNS and gateway logs. Their
  volume is why they are left out, and they are where an exploring agent first
  shows.
- **People and process**: HR, payroll, recruiting, the shipping of equipment, code
  review, ticketing, door badges. Nomos holds the state these systems describe
  (Nomos 6.7); Helios takes their events.
- **Endpoint devices**: what is plugged in and what remote-control software runs,
  from osquery or an endpoint agent.
- **A product's own usage**, where the thing to protect is a service: requests by
  account and key, sign-ups, billing. For these Helios takes features of the
  content, computed upstream, and not the content (14).

Each source's **lag**, from the time on an event to its receipt, is measured and
kept, since a detection can be no faster than its slowest source (9.7).

A record is acknowledged only once its batch is durable in the WAL. The WAL is
segments written straight to object storage (a local directory on one node), closed
on size or after a short interval. This trades a few hundred milliseconds of latency
for receivers that hold nothing, the same trade the diskless Kafka replacements make.
Backpressure reaches the sender as a slow acknowledgement or a 429, never a silent
drop; what was refused is counted per source.

How far the tables cover the WAL is written into the table itself: each commit
carries, in its snapshot's summary, the number of the last segment whose records it
holds. The commit and the checkpoint are then one atomic fact, a segment is removed
only after a commit that covers it, and a restart reads the number and replays what
follows. A crash at any point loses nothing acknowledged and repeats nothing.

### 5.2 Parse and normalize

- A **parser** turns bytes into fields: JSON, key-value, CEF, LEEF, CSV, Windows
  event XML, and patterns for free text. Free text that matches no pattern goes
  through a template miner (Drain, as Horae 4.2), so each line becomes a template id
  and parameters, and an unknown format is still searchable and countable.
- A **mapping** turns fields into an OCSF event: class, activity, and the typed
  attributes. Mappings are written in **VRL** (Vector's remap language): it is in
  Rust, it is the language most people who shape logs already know, it cannot loop
  without bound, and a program that could fail must say what happens when it does.
  Each mapping is tested against sample records kept beside it.
- What a mapping does not place is kept in an `unmapped` column, so no field is lost
  and a query can still reach it.
- A mapping marks which fields identify a person (14). This is recorded from the
  first mapping written, though nothing reads it until later.
- A record that fails to parse is stored as a record with the error, in its dataset,
  and counted. It is never dropped.

**What a mapping is given and what it leaves.** The program starts with an event
that holds one thing, `.record`, the fields the parser found, and writes OCSF
attributes beside it. It takes what it understands with `del(.record.x)`. Whatever
is still in `.record` when it ends was not placed, and goes to `unmapped`. So the
rule "no field is lost" needs nothing from whoever writes the mapping: a field is
either taken or kept, and a mapping that forgets one loses nothing. The record as
received, its dataset, source and format, the time it was received and the time the
parser found are beside the event to be read and cannot be written.

**What Helios does, so that mappings need not.** The program must say which class
the event is. Helios fills in what follows from that (the names of the class and
category, and the type), sets activity and severity to unknown where the program
was silent, and decides the time: the program's if it gave one, else the parser's,
else the time received, and in every case not more than 400 days before the record
was received or a day after. Each of these was a line every mapping would otherwise
repeat and some would get wrong.

**What Helios knows of a record goes where OCSF has a place for it.** The record
itself is `raw_data`. When it was received, from whom, and how it was read are
`logged_time`, `log_source` and `log_format` in OCSF's `metadata`, with the OCSF
version. Whatever went wrong on the way, from the parser's complaint to a value of
the wrong type, is a list of notes in `metadata.debug`, which OCSF has for exactly
this. So a table of events has no columns of Helios's own: an outside engine reads
plain OCSF, and one question, whether `metadata.debug` is null, finds every event
in any dataset that did not come through cleanly.

**A dataset's columns are read from its mapping.** VRL knows, when it compiles a
program, every path the program can assign. Each one that is an OCSF attribute
becomes a column, typed as OCSF types it and nested as OCSF nests it (8.1). There
is no list of columns to keep in step with the mapping, and the difference between
two versions of a mapping is a difference between two sets of columns, known before
either has run. A value written to something OCSF does not have, or of a type the
column cannot hold, is kept in `unmapped` and the event says so.

**What a mapping cannot do.** The records a mapping runs on are written by whoever
is being watched, so the question asked of each of VRL's functions was what such a
record could make it do. A mapping is built with none of the functions that reach
the network, the environment or the host, and without these:

- A clock, random numbers and new identifiers, and three parsers that take a
  missing year from today. The same record must always become the same event, or
  replay (9.6) proves nothing. A time with no zone is UTC, where VRL's default is
  the zone of the machine.
- Grok. It matches by backtracking, on text the adversary wrote. VRL's regular
  expressions run in time proportional to their input.
- Decompression, where a few bytes become gigabytes. That belongs where a record
  is received, with a limit.
- Four functions that go as deep into the stack as their input is nested. A stack
  that overflows cannot be caught: the process ends, and meets the same record
  again when it replays its log. Each was tried and each did.

Three bounds apply to a run, and meeting one costs the record its mapping and
nothing else: 50,000 steps, which is the same on every machine; one second, since
a step can cost as much as the value it handles is large and a loop that copies
what it has built is quadratic in the record; and 160 levels of nesting in what
the program leaves, measured before anything walks it. A panic inside the program
or its functions is a mapping that failed on that record, not a process that died.

What is not bounded is memory. A program written to double a string forty times
will, and nothing inside the process can stop it. This and the compiler set the
line between two kinds of trust:

- **A record is hostile**, and everything above is so that no record can make an
  approved mapping do worse than fail on that record.
- **A mapping's text is untrusted until a person approves it, and trusted after.**
  VRL's compiler was not written for hostile programs: its time grows with the cube
  of a chain of operators, so a few hundred take seconds, and deep nesting
  overflows its stack. So text nobody has read is compiled and tested in a process
  of its own, which is what `helios pack test` is, and which can be given a limit
  on memory and time and be killed. The server compiles only what was approved.
  An agent's draft (12.4) is the first case of this: it is never compiled inside
  the server.

**When a mapping fails**, on a record or by design with `abort`, the record is
stored as an OCSF Base Event with everything the parser found in `unmapped` and the
reason in `metadata.debug`. Nothing the program did before it failed is kept, since half a
mapping is worse than none.

**Packs.** A mapping lives in a pack (4) with sample records and, for each, the
whole event it must become. `helios pack test` runs them, and CI runs every pack in
the repository. The samples are compared whole, so a change to a mapping shows as a
change to events, which is what a person approving it reads (12.2). How to write
one is in [packs/README.md](packs/README.md).

VRL works a record at a time on a tree of values, which is the slow way to do
anything at this rate. Measured on the `sshd` pack, whose mapping tries six regular
expressions against a line of about a hundred bytes: **about 70,000 records a second on
one core**, parsing, mapping and building columns, where parsing alone is over a
million. Of the time, the program is half (and its regular expressions a third of
that), building columns a quarter, and parsing with the passing of fields between
the two the rest. Records are mapped independently, so this divides across cores,
and 20 TB a day of such lines is some tens of cores. That is acceptable, and it is
the dearest stage in ingest by a wide margin. The known waste, in the order it
would be removed: fields are passed from parser to mapping as JSON text and read
again; columns are filled by looking each up in the event, where both are sorted
and could be walked together; a mapping tries its patterns in turn where one
automaton could choose. Beyond those, mappings that only rename and cast can be
compiled to columnar operations and the rest left as they are.

OCSF is the schema because Amazon Security Lake, Splunk, CrowdStrike and most
vendors now publish mappings to it, and because its classes (Authentication, Process
Activity, Network Activity, API Activity) are close to the interactions the graph
needs. Helios pins one OCSF version per dataset.

### 5.3 Resolve

An observable is tied to an entity **as of the event's time**. `10.0.4.17` is one
laptop at 09:00 and another at 14:00; the answer comes from DHCP and VPN events
Helios has seen and from Nomos's history, which can be read as of any date.

- Helios keeps a temporal table of bindings (address to host, session to identity,
  process GUID to process, access key to principal), each with the interval it held
  and the event that established it.
- Where an entity matches a Nomos item by a key Nomos publishes (MAC, resource id,
  verified email, hostname), the entity carries that item's id and its `sys_` system.
  Helios proposes no identity links of its own: an internal entity it cannot place
  is offered to Nomos as a lead, as Horae's are.
- **Things outside the estate are Helios's own.** External addresses, domains, file
  hashes, certificates and accounts at other organizations are most of the nodes in
  the graph and are not inventory. Helios keeps them as entities with no Nomos item
  and sends no lead for them, until a connection for them is built in Nomos.
- Resolution is recorded on the event as entity ids with the binding used, so it can
  be explained and, when a binding is corrected, redone.

**As built, Nomos** (step 5). Helios reads `catalog`, `structure` and
`inventory-changes` over HTTP by the family's convention, a snapshot once and then
the changes after its cursor, and keeps what they say in one file beside the tables.
An `interface` whose hardware address an item has is that item, and an answer about
the graph says so beside the entity: the item, its systems with their names and
criticality, and what it rests on.

- **Said of the answer, not written on the edge.** An edge is of
  `interface:aa:bb:…`, and which item that is is looked up when a question is
  asked. So a correction in Nomos corrects every answer, and nothing stored has to
  be redone; and what is said is Nomos's present account, whenever the events were.
  Deciding by what Nomos held at the time of the event needs its history, which
  `structure` carries (`since`, `ended`) and Helios does not yet keep.
- **One key.** A hardware address is the one key Nomos's feeds give that a log
  also does. Resource ids, verified emails and hostnames are in this section's
  intent and not in those feeds' records, so a host, an account and a cloud
  resource are not yet tied to anything. An entity that matches nothing is said to
  match nothing, which is different from Nomos being unread.
- **Whole answers.** An answer without its trailer was cut short and is not taken;
  the cursor moves only with a whole answer. A feed that fails leaves what was held.
- **A type it does not know is left.** The feeds' sets of event types are open, and
  a line of a later version or an unknown type is counted and passed over.
- **People are not kept.** A system's owner is in `catalog` and is not read into
  what Helios holds.

**As built** (step 5). A binding is a file in a pack, with the pack's derivations:
which events, the kind of thing the name is and the column that holds it, the kind
of entity it means and the column that holds that, how long it lasts where nothing
says again, and which events end it. Every binding says into one record of what
names mean, kept with the derivations' state and so across a restart, and every
change of what a name means is a row of the table `bindings`: the name, what it
means from then or that it means nothing, until when, and the binding that says so.

- **Resolved on the edge, not on the event.** An interaction asks, as it writes an
  edge, what each end meant when the first of the edge's events happened, follows
  that to the end (an address to an interface, and in time an interface to a host),
  and writes the edge of what it found with the name beside it (`subject_was`,
  `object_was`). Events are not rewritten: they say what the log said.
- **Once.** A binding heard of after the edge was written does not change the edge.
  The name is kept on the row so that it can be done again; nothing does it yet.
- **The network's word, not the client's.** The `dhcp` pack binds an address to the
  interface's hardware address, which is the server's own account, and not to the
  name the client gave, which is the client's. `interface` is a kind of entity for
  this. Which machine an interface is comes from Nomos, which holds hardware
  addresses (above).
- **An ending is its holder's.** An event that ends a binding and says of what ends
  it only if that is what the name means: an address given up by an interface that
  does not have it is still the one's that does.
- **Three days in memory.** What a name meant is forgotten three days after it
  stopped, which is past the longest an edge can wait to be written. The table has
  the rest.

## 6. Derived events

A log line is rarely the thing anyone cares about. What happened is "Jo signed in
from a new laptop and stayed three hours", and the estate reports it as an Okta
authentication, a device-trust check, a VPN connect, eleven Kerberos tickets, and a
VPN disconnect. Helios turns the second into the first, keeps it, and lets everything
downstream work at that level.

### 6.1 Kinds

| Kind | Makes | Examples |
|---|---|---|
| **Fusion** | One event from several sources' accounts of the same occurrence | The firewall, the proxy and the endpoint agent each logged one connection. A sign-in seen by the identity provider and by the application |
| **Span** | One event with a duration, from a start and an end or a run of activity | A sign-in session. A VPN session. A process lifetime. A backup run. A build |
| **Sequence** | One named activity from different events in order | Password reset, then a new MFA device, then a sign-in from a new device: an *account recovery*. Download, write, execute. A chain of role assumptions |
| **Aggregate** | One event from many alike | 482 failed sign-ins for one account from one address in three minutes: a *guessing burst*. One host tried 900 ports: a *scan*. One principal read 40,000 objects |
| **State change** | An event the stream implies but no record states | First event from a host never seen: *appeared*. A source that reports every minute has said nothing for ten: *went silent*. A rate left its usual range: *departed* (9.3) |
| **Interaction** | An edge between two entities, with its outcome | *authenticated to*, *spawned*, *connected to*, *assumed*, *read*; succeeded, failed or denied (7) |

Derivations read derived events too. A *session* (span) made from a fused sign-in,
containing a *guessing burst* (aggregate) that ended in success, followed by an
*account recovery* (sequence), is a level-4 event called something like *account
takeover pattern*, and it is still only a statement of what happened.

### 6.2 What a derived event carries

- An OCSF class where one fits, and otherwise a class from a Helios extension to
  OCSF, defined in the pack that derives it.
- An interval, start and end, and whether it is still open.
- The entities concerned, resolved as any event's are.
- The derivation and its version, and the level.
- `derived_from`: the events under it. For an aggregate of thousands, the count, the
  selection that finds them, and a sample.
- For a fusion, which sources reported it and which that should have did not. A
  connection the firewall saw and the endpoint agent did not is worth knowing.
- A revision number. A span is emitted when it opens and again when it closes; a late
  event can change a derived event after the fact. A later revision supersedes an
  earlier one with the same id; both are kept until compaction.

### 6.3 Rules

- **Nothing is replaced.** The events under a derived event stay. Detection and
  people may work at any level.
- **Levels form a graph without cycles**, checked when a pack is loaded.
- **Every derivation is bounded.** It declares its key (usually an entity), its
  longest window and the most state it may hold per key. A span that outlasts its
  window is closed as *unfinished* and a new one opened.
- **Event time, with a watermark.** A derivation across sources waits for the
  slowest source it reads, up to a stated limit, then emits and revises if more
  arrives.
- **Deterministic.** The same events give the same derived events, live or in
  replay. When a mapping or a derivation changes, the span it affects is derived
  again and the difference reported.
- **Derived events may outlive what they rest on.** A year of sessions is small; a
  year of the tickets under them is not. `derived_from` then names events that have
  aged out, and says so.

### 6.4 How one is written and run

A derivation is data in a pack: its kind, what it reads, its key and window, the
conditions that pick its events, and the fields of what it emits. The fields are a
VRL program, as a mapping is. The conditions were first to be VRL too, so that a
mapping's author met one language; as built (6.6) they are Sigma's, for the reasons
given there. A sketch from before anything was built, not a specification:

```yaml
derivation: identity.account_recovery
version: 1
kind: sequence
reads: [account_change, authentication]
key: user
within: 1h
steps:
  - reset:    .class_name == "Account Change" && .activity_name == "Password Reset"
  - enrolled: .class_name == "Account Change" && .activity_name == "MFA Factor Enable"
  - signed_in: .class_name == "Authentication" && .status == "Success" && .device.is_new
emits:
  class: helios.account_recovery
  fields: { device: steps.signed_in.device, reset_by: steps.reset.actor }
```

The six kinds are a closed set of operators in the engine: keyed state, windows and
timers on event time, checkpointed so a restart loses nothing. They are the same
operators replay uses over stored tables. Whether a derivation may also be written
as SQL, or as code, is open (20).

### 6.5 Why it is a layer of its own

- Detections get shorter and survive a change of vendor. "A session from a new
  device reached a tier-one system" names no log source.
- A person reads a timeline of twenty things that happened, not four thousand lines.
- Horae's search for what changed before an anomaly wants exactly these: a
  deployment, a restart, an account change, a session (13.2).
- The behaviour graph is built from them, so it has one edge per connection and not
  one per source that noticed.
- It is where cross-source knowledge lives once, in a pack, and not in every rule.

Zeek is the model: packets become connections, connections become protocol events,
and those become notices, each level a log of its own.

### 6.6 What is built

The aggregate, the span, two state changes (appeared, and gone silent), the
sequence and the fusion, and what every kind stands on: derivations in packs with records that test them, the engine
that runs them as events arrive, their state kept across a restart, and their
events in tables of their own. `packs/README.md` has the form
as it is written; what follows is what was decided in building it.

- **A derivation's events are a dataset.** It names one, no other may write to it,
  and its table is made as a mapped dataset's is, from the columns its `emit`
  writes. It is queried, read by other derivations and watched by rules, by the
  means anything else is.
- **A rule on a derived dataset is asked of every telling.** It is a native rule
  (the product `helios`, the dataset as its service), compiled with the others
  into that dataset's matcher and run on each batch the engine makes, and on the
  table when it is replayed. An event told of open and then closed is two
  tellings, and a rule that matches both fires twice; one that should fire once
  says `helios.revision: 1`. Keeping, for every rule and every open event, whether
  it has fired would make a rule something that holds state, and alerts (step 5)
  gather signals by what they are about in any case. A rule's cases for such a
  dataset are records, as a derivation's are, and a planted attack is caught by a
  rule that fires on what its records come to.
- **`where` is a Sigma detection, in the events' column names.** Not VRL: a
  condition is asked of every event of a dataset, and Sigma's are compiled into the
  one matcher that asks all of a dataset's rules at once (9.1), over columns, where
  VRL would be run once an event. And a Sigma correlation names Sigma rules as what
  it counts, so reading one as a derivation needs conditions in this form anyway.
  `emit`, which runs once a group and not once an event, is VRL.
- **Windows tumble.** A window is a multiple of its length since 1970, so which
  window an event is in depends on nothing but the event, and events may be added
  in any order. The price is that a burst across an edge is split. Sliding windows
  need events in order of time, and can now have them (below); they are not built.
- **Time is the events', and the clock is the records'.** An event belongs to the
  window its own time is in. A window closes when the newest record received is
  `wait` past its end, so a backlog replayed in an hour closes its windows as it
  goes, by its own times; with nothing arriving, the wall clock closes them. An
  event received (`metadata.logged_time`) later than `wait` after its window's end
  is late and left out, whatever else is happening, so the same records give the
  same events at any speed. One that was in time and whose window had been closed
  by newer records is missed. Both are counted, and shown.
- **Told of early, then finally.** A group whose bound stays met once met is told
  of when it is, and again at the close, under one id: the id is a hash of the
  derivation, the key and the window, the revision is 1 then 2. What reads a
  derived dataset is given each event once: the final telling unless it asks for
  the first (`takes: first`), and counts it at the time it was told, not the time
  what it tells of began. A session from nine to five is one of five o'clock's:
  the alternative is every reader waiting as long as the longest thing it reads
  can last. A reader that cannot wait for the end (a sequence of a burst and then
  a login, where the burst's window closes minutes after the login) takes the
  first, and has of an open event only what there was then. A telling's time is
  by the events' own times and never the clock they were received by, so that a
  reader puts it among those events where it happened.
- **A sequence is found wherever its steps happened in order.** For each key, and
  for each number of steps, one beginning is kept: of all the ways to have come
  that far, the one that began last, which has the longest left to finish in. That
  is enough to find a sequence whenever there is one within `within`, whatever
  came between the steps and however often one was repeated, in memory that does
  not grow with either; the unit tests and the fuzzer both hold it to trying every
  way. A sequence is told of once, complete. One that was begun and never finished
  is nothing, and is forgotten. Steps of one instant are taken in the order asked
  for, since a log that keeps time to the second cannot say otherwise.
- **A fusion does not stretch.** The first account of a key opens it and it takes
  what comes within `within` of that, an hour at most: accounts are of one
  occurrence by being about the same thing at nearly the same time, and a thing
  that goes on happening is not one occurrence. What one source alone saw is an
  event unless the derivation asks for more, and says which sources gave nothing.
  The key is the same columns in every dataset read; fusing accounts that name
  the thing differently (the proxy's host name, the firewall's address) needs
  entity bindings, which are step 5's.
- **Every kind but the aggregate takes its events in order.** Whether a disconnect ends
  a session depends on the login having been read first, so for these kinds an
  event waits until the records received are `wait` past it, and is taken in its
  turn; what is due with no event of its own (a span gone quiet, a key gone silent)
  is seen to in the same order. The same records then give the same spans however
  they arrive, which is fuzzed. The price is that nothing is told of sooner than
  `wait` after it happened, and 9.7's fast path will want a span told of at its
  first event and corrected if the order proves otherwise. Not built.
- **A span ends four ways,** and says which: by an event, by going quiet, by
  reaching its longest (6.3's *unfinished*), or by another beginning for the same
  key. One begun twice in the same instant is begun once: an event's id is its
  derivation, its key and when it began, so two of a key that began together
  would be one id for two events. The fuzzer found that. A silence is a span of nothing: told of open when it begins, and closed
  under the same id when what was silent returns.
- **What appears is not told of while learning.** For as long as a key is
  remembered, unless the derivation says, everything is new to what has only begun
  to look. Counting baselines (step 5) will know better what is usual; this is
  first-seen and nothing more.
- **What a derived event carries (6.2), as OCSF has it.** `metadata.uid`,
  `start_time`, `end_time`, `duration` and `count` are OCSF's own. The derivation
  and its version are `metadata.product.feature` of a product named Helios. What
  OCSF has no place for is one object, `helios`: `kind`, `level`, `revision`,
  `is_open`, `key`, `derived_from`; and on an event as mapped `wanted_by`,
  which is between nodes (15). It is an attribute added to every class and
  registered nowhere, where OCSF asks an extension to be registered and its
  attributes to wear a prefix; that is question 20.3's, and still open.
  `derived_from` is the selection and the count, and no sample yet.
- **Bounded, and it says when a bound bit.** At most `most` groups at once; a
  measure of distinct values stops at 10,000 and says it is full. Past either,
  events are left out and counted, and never silently.
- **State is checkpointed at the flush.** What every derivation holds is written
  beside the tables after each commit, with the log segment it has taken everything
  through, and the log is dropped only as far as both. A start takes up the file
  and is given every segment since; the tables skip rows they have. So nothing held
  is lost, and nothing is counted twice. What can happen twice is a telling: a
  window closed after the last flush closes again after a crash, and its event is
  written again with the id and revision it had. Exactly once would need the state
  in the commit itself, and is left until something needs it.
- **A rate that departed (9.3) is a state change, and Horae's rule.** Events are
  counted for each key in buckets, and a bucket is held against what that key has
  had in that hour of the week: a mean and a spread for each of the 168, weighted
  to about four weeks, and until an hour has two weeks of its own, against every
  hour together. Three buckets in a row beyond four spreads open a departure and
  three back inside close it, as Horae's detection does, with the spread never
  under the square root of what was expected: that is the floor for counts. Two
  things are Helios's own. A bucket is learnt from no further out than the edge it
  was judged by, and the buckets of a burst only once it is over, because an
  attacker should not be able to make the next burst ordinary by the first. And a
  level that stays a week is settled, forgotten and learnt again, where Horae
  absorbs a shift in hours: a week of an account doing ten times what it did is
  still worth a week of saying so. Measured on synthetic series only
  (packs/README).
- **A changed derivation starts again.** Its state is kept by the hash of its text,
  so a new text takes up nothing of the old.
- **Deriving again (6.3).** `helios derivation replay <pack>/<name> --from --to`
  runs a derivation over what is stored and sets what it makes beside what its
  table holds. It starts with nothing held, reads each dataset the derivation
  reads in the order Helios received it, and closes windows as the received
  times pass them, as they were closed when the events arrived. It reads from
  before the time asked about and to after it, by as long as the derivation may
  hold anything, and compares the events that began in that time: by id, which
  is the same whatever the text, the newest telling of each, leaving out when
  Helios said it and which text did. The answer is four counts (the same,
  changed, made now and not stored, stored and not made now), by day, with a few
  of each whole and where a changed one differs. `--as <file>` runs a text in
  place of the pack's, which is how a change is seen before it is made. A
  derivation that reads another's events reads the tellings its `takes` says,
  as they are stored. Nothing is written. `--as-it-happened` takes the events
  by the other clock, the one history is taken in by (6.7), to see what that
  would make beside what the table holds.

  What it is not: it is asked for by a person and does not run by itself when a
  text changes; it reports the difference and does not write the events that
  would correct the table; it runs one derivation, so what that reads from
  another is what was stored and not that derived again; events are as they
  were mapped when they were stored, so it says nothing of a changed mapping;
  interactions and bindings, whose rows are not events, are not run again; and
  what learns (a state change) begins with nothing, and says so, where the
  running one has learnt for as long as it has run. Ten minutes and 200,000
  events are the most at once.

### 6.7 History

Everything above is made of events as they arrive, and 6.6 says why an event
that arrives long after it happened makes nothing: its window closed by the
clock of what was received, and the same records must give the same events at
any speed. That is right for a stream and wrong for the first day. Whoever
connects a source has a month of its logs already, and sends them; they are
kept under the times they say (within the 400 days an event's own time is
believed for), and every one of them is late. No edge is made of them, no
session, no count, and so the graph (7), an entity's profile (7.2), a pattern
that looks back (9.2) and a model of edges (9.3) know nothing of the time
before Helios was listening. Deriving again (6.6) does not help: it takes
events as they were received, finds them late again, and writes nothing
anyway.

**Taking history in** is the door for them. `helios derivation backfill
<pack>/<name> --from --to --by` runs one derivation over what is stored **as
it happened**: the events it reads are taken from their tables in the order of
their own times, each as if Helios had received it when it happened, and
windows close as those times pass them. It is the run of deriving again by
another clock, and with another end: what it makes that the derivation's table
does not hold is written there.

- **By id, and once.** A derived event's id is a hash of the derivation, the
  key and the window (6.6), whenever and however it is made. What the table
  already holds under an id is left as it is, and only what it does not hold
  is written. So asking twice writes once, a stretch can be asked for again
  after a failure, and history taken in never changes what was made as events
  arrived. Nothing is written until the whole of an asking has run.
- **A stretch at a time.** It starts with nothing held, reads from before the
  time asked about and to after it by as long as anything may be held, and
  writes the events that began in that time. Each asking stands alone, so the
  command asks a day at a time (`--at-a-time`), and a month is thirty askings.
- **Names mean what they meant.** The bindings that are running run beside it
  over the same time, from nothing, so that an address in an edge made of a
  login of three weeks ago is the interface it was lent to then (7.1). What
  they make is not written.
- **One derivation, and in order.** What reads another derivation's events
  reads them from that one's table, by when each was told of. A derived event
  taken in says it was told of when it would have been, so what reads it is
  loaded after it and finds it where it expects.
- **Only history.** The time asked for must end before anything the running
  derivation may still make: no later than now less its window and its wait,
  and where Helios is behind with what it has received, that much before
  what it has got to.
- **Nothing is said of it.** No rule, baseline, pattern or ring is asked about
  what is written, it is in no feed (13), and nothing that reads its dataset
  as events arrive is given it. Edges are added to the graph in memory, and
  that is all. History is there to be read, not to be news: an account's first
  login of a month ago is not a new edge to tell anybody of today, and a
  detection is asked about history by replaying it (9.6), which is a question
  and makes no signal either.
- **Who.** Whoever may read what it reads and what it makes, which for edges
  is the graph (14). Whoever writes says who they are, and each asking that
  wrote anything is kept in a file beside the data with who, when, over what
  time and how many rows: it is the only account of which rows were not made
  as their events arrived (`helios derivation backfills`,
  `GET /v1/backfills`). `--dry-run` says what would be written and writes
  nothing.

What it is not. It believes the time an event says, as keeping the event under
that time already does; an event with a wrong clock makes a wrong edge. It
does not correct: where old logs of another source arrive after a stretch was
taken in, the events already made of that stretch are left without them, so
the logs go in first and the history after. It takes in what makes events and
what makes edges, and not bindings: what a name meant a month ago is used for
the edges made of that month and is not added to what the running Helios
holds, so asking what a name meant then is not answered from it. What learns
(a state change) begins with nothing at the start of what it reads. A rate's
points are not published. Sending the old logs is as it was: each is an event
as it arrives, and a rule that is on is asked about it then. It runs on the
node that leads (15). Half a million rows and ten minutes are the most at one
asking. Tried on made-up logs only (README, Measured so far).

## 7. The behaviour graph

Nomos's graph holds what *is*: this role may read that bucket. Helios's holds what
*happened*: this role read that bucket 41 times on Tuesday from this host, and was
refused at another. The join of the two is where the valuable detections are (9.2).

### 7.1 Edges

Three families, all with time:

| Family | Says | Made from |
|---|---|---|
| **Interaction** | A did something to B, or tried to | Derived events (6.1). After fusion, so three sources' reports of one connection are one edge |
| **Shares** | A and B have in common something that is rarely shared: a device, an address, a payment instrument, a recovery phone, a shipping address, a key | An observable carried by two entities, weighed by how many entities carry it |
| **Resembles** | A and B act alike beyond what their peers do: the same hours, the same order of actions, the same mix of requests, one ramping up as the other ramps down | Comparing profiles (7.2), in batch |

- **Every interaction carries its outcome**: succeeded, failed, denied or unknown.
  An attempt that was refused is an edge. An attacker working through an estate
  fails far more often than it succeeds, and the failures are most of the trail.
- **Shares counts only the rare.** An office's outbound address joins everyone
  behind it and means nothing. How many entities carry an observable is known from
  the summaries, and an edge is made only below a bound.
- **Shares and resembles accuse nobody.** A household shares an address and a team
  keeps the same hours. They are edges for detection to weigh with everything else.
- Edges are stored twice. As **edge events**, one row each, in a table like any
  other. And as **edge summaries**: for each (subject, predicate, object, outcome)
  and time bucket, the count, first and last time, and a sample of evidence. The
  summaries make "first seen", "rare" and "how often" cheap; the edge events make a
  walk exact.
- Summaries roll up by age: minutes for the last day, hours for the last quarter,
  days beyond. First-seen and last-seen survive every rollup.
- The hot window is also held in memory in adjacency form for traversal. It is a
  projection, rebuilt from the tables, in the way Nomos treats any graph engine
  (Nomos 5.5): Helios owns the storage model, and no graph database is the record.

**As built** (step 5, the first of it). An interaction is a file in a pack, with
the pack's derivations: which events, the kind of entity at each end and the
column that names it, the predicate, and how the outcome is read. Kinds,
predicates and outcomes are closed sets in the code, so that two packs that mean
one thing say one word. It runs on the aggregate's operator (6.6), keyed by the two
ends and the outcome, a minute to a window: so its counts are checkpointed with
every other derivation's, and given again from the log after a crash.

- **There are summaries and no edge events.** What an interaction writes is one row
  for each edge in each minute it was seen: the count, the first time, the last.
  The one-row-an-edge table above is not written, because every such row would say
  again what its event says, at the volume of the events. A walk that must be exact
  to less than a minute reads the events, which the row says where to find.
- **One table, `edges`**, that holds no dataset and is not among the events, as
  `signals` is not. Rows by the minute for ever: the rolling up by age is done in
  memory only, and the table is trimmed by retention like any other.
- **In memory**, every edge with the stretches it was seen in: as told of for two
  days, by the hour for ninety, by the day beyond. Two days and not one, so that
  nothing can be told of for the first time into a stretch already widened: the
  longest stretch and the longest wait are an hour and a day. A row told of twice is
  counted once by being the same stretch of the same edge from the same version of
  the same interaction. Each interaction's count is kept apart and they are added
  when asked: two that tell of one occurrence from two logs are both counted, and
  the answer says who said what.
- **A million edges** are held unless a deployment says otherwise. Past that a new
  edge is in the table and not in memory, and is counted.
- **An entity is a kind and a name**, the name as the event has it but for the case
  of a host, a domain or an address. Nothing is resolved yet (5.3).
- **Two questions of 7.4** are answered: the neighbourhood of an entity, by outcome
  and over any interval, and whether an edge has been seen before and how often,
  with how many others share each end.
- **Three more, in step 6**: what followed, how it came about, and whether there is
  a path. A walk goes a step at a time for a set number of steps, and keeps for each
  entity the best it has found: forward the earliest it could be reached, backward
  the latest it could have set out. That is enough for both to be exact, since an
  earlier arrival can only allow more to follow. The path given is the one that
  arrives first, not the shortest. Where a walk comes into a stretch part way, all
  it has is the stretch's first and last times: it takes the one that is certain,
  says the step is approximate, and so may miss an order it cannot show but never
  claims one. A walk is of the entities as resolved (5.3), over the edges in
  memory, and reads half a million at most before it stops and says so.
- **Shares**, in step 7, are made from interactions and are not a table of their
  own. A pack says that a subject acted by means of an object with the predicate
  `used` (an account and the address it came from, a key, a device), and that makes
  the object an observable the subject carries. Two entities share an observable
  both used with success, where no more than a bound carry it (five unless asked),
  and it weighs one over how many others carry it. They are worked out when asked
  for, from the edges in memory, for one entity or for every pair; nothing is
  stored. How many carry a thing is how many of Helios's own entities do: an
  address that is rare here and common in the world looks rare.
- **Where could this go next**, in step 6, is a search over what is possible and so
  takes no account of order. A step is one of three things: the one before has done
  this and it worked, within ninety days, so it can again; it is an account, a key or
  a service that logs in to the one before, and is left there for whoever holds it;
  or Nomos says it rests on the one before or is connected to from it. An entity and
  the item of Nomos's it is are one thing at no steps. It gives each thing at its
  fewest steps, the systems that puts within reach with the most critical first, and
  the nearest system of `tier_1`. It is what the estate has done and what Nomos
  describes, and not what a control would allow: Nomos publishes no grants, and the
  only tie between an entity and an item is a hardware address (5.3), so today most
  of what it finds it finds in Helios's own graph.

### 7.2 Profiles

For each entity, a compact summary of its behaviour over time: when it is active,
what kinds of thing it touches, its mix of activity, its volumes and ratios, the
pace between its actions, and, where a source supplies them, features of the content
it sends (14). Profiles are derived, rolled up as edge summaries are, and kept for
years. They are what peer baselines (9.3) and *resembles* are computed from.

*As built (step 7).* A profile is worked out when asked for, from the edges in
memory, and is not kept: what an entity did as a subject, counted by hour of the day
(UTC), by day, by what it did to what kind of thing and how it went. It is as old as
the edges are, and since those are widened to a day past ninety days, so is the hour
lost. Pace between actions, and features of content, are not in it.

*Resembles* is two measures over profiles. **Alike**: the mean of the cosines of two
entities' hours and of their mixes, which must be three spreads beyond what is usual
among the peers of each of the two, peers being the others of the kind that did
twenty things or more, and ten of them at least. Requiring it of both keeps one
entity whose peers are all unlike it from resembling whoever is nearest. **Takes
turns**: the two's days correlate at minus a half or below, and a day of the two
together varies no more than half as much as a day of the steadier one. Neither is
stored; both are worked out for one entity when asked and for every pair when rings
are found. The thresholds are unmeasured.

### 7.3 Rings

A ring is a set of entities bound together by *shares* and *resembles* more tightly
than chance allows: identities joined through rare shared observables; two people
who each approve the other's changes; accounts whose volumes fit together like
shifts. Rings are found in batch over the summaries and profiles.

A ring is an entity of a kind of its own. It has members, each over an interval and
each with the edges that put it there. Signals land on it as on any entity (9.5).
Its distinguishing marks become indicators (9.4), so that a new member is
recognised when it first appears.

*As built (step 7).* Rings are found by `helios_graph::rings::find` and kept in
`rings.sqlite`. Ties are weighted (a share one over how many others carry the thing,
each doing to the other a half, taking turns a half, acting alike a quarter), two
are joined at a half, and a ring is a connected set of two to fifty. Two members of
a ring that stands stay joined at a quarter.

A ring is named `ring:<number>` where an entity is named. It is not a kind in the
graph's closed vocabulary and has no edges: it is known to the store of rings and to
cases. A signal lands on it by way of its members, looked up when the signal is
taken; when membership changes, the ring's signals are added up again from the
table of signals, so that membership as now known is what counts. The published
`detections` record names the ring and not its members.

Marks are the things members are joined by sharing. A mark used with success by
somebody who is not a member makes a signal of kind `indicator` on them, the thing
and the ring. Marks are kept with their rings and matched on edges; they are not
rows of the table of indicators from outside (9.4).

### 7.4 Questions

What the graph must answer, each as of any time or over any interval:

| Question | Shape |
|---|---|
| What did this entity touch, and what touched it? | Neighbourhood |
| What was tried here and refused? | Neighbourhood, by outcome |
| Has this edge been seen before? How often, compared with its peers? | Summary lookup |
| What followed from this event? | Forward walk, each step later than the last |
| How did this come about? | Backward walk, each step earlier (provenance) |
| Is there a path of real interactions from A to B in this window? | Time-respecting path |
| What happened that Nomos says nothing permits? | Anti-join with Nomos's structure and grants |
| What do these entities share that entities rarely share? | Shares lookup |
| Who behaves like this one? | Resembles lookup |
| Where could this go next? | Forward walk over *Nomos's* structure and grants from the entities in a case: what they can now reach, and how far the nearest critical system is |

A walk in a temporal graph must respect time: an edge can only be followed after the
one before it. That rule is what keeps a blast-radius query from reaching the whole
estate, and it is the reason a general graph engine is not enough.

### 7.5 The attacker's graphs, from the other side

An attacking agent of the kind now in use (ARTEX, as n0debreak's analysis describes
it) keeps two graphs: an asset graph of what it has found in the target, and an
exploration graph of what it tried, why, and with what result, each attempt tied to
the asset it was made on. Every planning round starts from those graphs and not
from memory, which is what lets it carry a long operation across sessions and pick up
where it stopped.

The defender holds a better copy of each. Nomos is the asset graph, complete where
the attacker's is inferred, and it includes what the attacker has not yet found.
And every node of the exploration graph is an attempt, which leaves an event.

So a case's timeline is built as that exploration graph seen from the defender's
side: the attempts in order, with their outcomes, anchored to Nomos's items. Two
things follow. The marks of something working from an exploration graph can be
detected (9.2). And because the defender's asset graph is the fuller one, Helios can
say where the exploration can go next before it gets there (7.4).

## 8. The store

### 8.1 Layout

Every dataset is an **Apache Iceberg** table of Parquet files on object storage,
partitioned by the hour of event time and sorted within a file by a per-dataset key
(usually the main entity, then time). Arrow is the in-memory form everywhere, and
DataFusion plans and runs queries. No external database holds events. Spark, Trino,
DuckDB and Snowflake can read the same tables with no export.

Iceberg does not like many small commits, and a log store wants data visible in
seconds. So:

- The newest data is the WAL and an in-memory Arrow buffer per dataset, queryable at
  once by Helios.
- Processors flush buffers to Parquet files about once a minute. One committer per
  table appends those files to the table in a single commit, so writers never
  contend and a table gains about one snapshot a minute.
- The committer compacts small files into large ones (a few hundred MB), sorts,
  writes indexes, and expires old snapshots.
- Compaction as built in step 2 works an hour at a time. An hour is taken once it
  ended more than an hour ago and holds four or more files under 32 MB. Those
  files are read in the order they were committed and written as one, and a
  commit of the `replace` kind swaps them, with the new file taking the new
  sequence number and every file carried over keeping its own. The same commit
  rewrites the manifests it touched and every small one into few, so a table's
  list of manifests shrinks with each compaction where it grew by one with each
  flush. The rows are read and written while flushes go on; only the commit makes
  a flush wait. What was written and not committed is, to cleanup, a file nothing
  refers to. It does not yet sort across files, nor merge the large files of a
  day into larger: both wait for a measured need.
- A snapshot is kept for six hours after a newer one replaces it, which is how long
  a reader that began on it has to finish, and the newest two are kept whatever
  their age. A file that no kept snapshot names is then removed. Removal is the one
  step that cannot be taken back, so it is done only on certain knowledge: the file
  is of a kind Helios writes, in the table's own directory, older than an hour, and
  named by nothing kept; and nothing is removed unless every manifest was read and
  every file they name is there. The metadata that says what is kept is synced
  before what it no longer names is removed.
- A late event goes to the partition of its event time, as a new file.
- A derived event's later revision is appended, and readers take the latest by id.
  Compaction drops the superseded ones.

An outside engine therefore sees data about a minute old; Helios's own queries see
all of it.

**Columns.** A dataset with a mapping has a table of its own, whose columns are the
OCSF attributes its mapping assigns (5.2) and no others: a struct for an OCSF
object, a list for an array, and for the scalar types a string, a 32-bit or 64-bit
integer, a double, a boolean, or a timestamp in microseconds. OCSF's own times are
milliseconds; Helios keeps microseconds because sources have them and Iceberg's
timestamp is that. Every such table has the columns that any event has: the class,
category, activity, type and severity with their names, the time, `raw_data`,
`unmapped`, and in `metadata` what Helios knows of the record (5.2). Columns are only ever added: a new version of a mapping
that stops filling one leaves it there, empty from then on, so nothing written
before becomes unreadable.

A wide OCSF class has hundreds of attributes and a source fills a few dozen. Making
columns only of what the mapping assigns keeps a table to what it holds, and keeps
an outside engine's view of it honest: a column that is there is one this source
can fill.

`unmapped`, and OCSF's attributes of JSON type, are JSON text for now. Iceberg's
third format version has a variant type made for this, and they move to it when the
Parquet writer and DataFusion that Helios is built on can both write and query it.

**The tables.** A dataset with a mapping has a table named for it, with `.` and
`-` in the dataset's name written `_`. A dataset with none is kept in `records`, one
shared table with the record, the two clocks and the parser's fields as JSON, which
is where the onboarding agent looks for sources nobody has described yet (12.1).
Two datasets whose names would make one table's, and a mapped dataset called
`records` or `events`, are refused at start.

**Where a record goes.** To its dataset's table, if the dataset has one. A syslog
message in a dataset with none goes by the program that wrote it, since a syslog
listener hears every program on one port: a pack says which programs' messages are
its dataset's (`syslog_app = ["sshd", "sshd-session"]`).

Where a record goes must not change while it is in the log. A table knows which of
a log segment's records it has by the segment's number alone (below), so a record
replayed to a different table than it first went to would be kept twice. So routes
are part of the tables: the dataset a table holds and the programs it takes are its
own properties, in the catalog. At start the log is replayed by the routes the
tables record, written out, and only when the log is empty are new tables made and
routes changed. Three things follow, and each is deliberate:

- A pack added to a running store takes what arrives after it. What arrived before
  stays in `records`; making events of it is replay (9.6), not start-up.
- A pack taken away leaves its table, and the table goes on taking its dataset's
  records, as Base Events that say only what the parser found. Nothing moves back.
- A table gains columns at start, before it takes any rows: the ones a new version
  of its mapping fills. That changes no route and needs no empty log.
- If the log cannot be emptied at start, because some table cannot be written to,
  Helios runs by the routes it had and says so. A new pack waiting for the next
  start is better than no records taken.

**The log and many tables.** One log segment can hold rows for several tables, and
they are committed one table at a time. Each commit records, in the table's
properties and under the node's name (15), the last segment of that node's log
all of whose rows for that table it holds. A segment's rows for
every table are appended together, and a flush takes every table's buffer at one
moment, so that number is the same for every table a flush commits and none can
claim a segment it has only part of. The log is trimmed through that segment only
when every table with rows to write has committed. A table that fails does not
hold the others up: they commit, it keeps its rows in memory, the log stays, and
the next flush tries again. At start each table is given a segment's records only
if it does not already have them, which is what makes a crash between two tables'
commits, or between the commits and the trim, lose nothing and repeat nothing.

**Reading.** Iceberg says which files a query needs, from the hours of event time
and the range of each column that it keeps for every file. DataFusion's Parquet
reader reads them: on every core, skipping the parts of a file a filter rules out,
and counting rows without reading any. It is also what makes adding a column
safe. A file written before a column existed must read as null there, and
Iceberg's Rust reader, at 0.11, does that only for a column at the top of the
table; asked for a file older than a column inside an object, it fails. DataFusion
fills them in at any depth. It matches a table's columns to a file's by name where
Iceberg would go by number. That is sound here because Helios is the only writer
of its tables and never renames a column or removes one, so a name means in every
file what it means in the table. Outside engines read by number, as the format
says, and are unaffected.

**As built** (step 8, its second part). The tables' files are in the data
directory or under the prefix of a bucket that `HELIOS_FILES` names, in S3 or in
anything that speaks as it does. One client (the `object_store` crate's) is given
both to the Iceberg library, which writes and reads metadata, manifests and data
files through it, and to DataFusion, which reads the Parquet files of a query
with it. Where a table's files are decides the rest, table by table:

- **Nothing is synced.** A file on a disk is synced, with its directories, before
  the catalog says it is part of the table (16). An object is kept once the
  bucket has answered for it, so the commit follows the last answer.
- **Nothing is stepped back.** A power cut can leave a disk behind the catalog,
  and the log makes up for it (16). A bucket is not left behind, so a table
  whose newest commit cannot be read there stops Helios starting, and it says
  which: the bucket could not be reached, or the table is damaged.
- **Tidying lists the prefix** where it walked the directory, and holds the same
  line: nothing goes while anything the table needs is missing; only the kinds
  of file Helios writes go; and only those the bucket says are over an hour old,
  which leaves another engine's write, or a flush in flight, alone.
- **Compaction reads its inputs whole**, one small file at a time, as it did.
- **A search for one value** (8.2) asks a file's Bloom filters by reading the
  end of the object and then each filter: two or three requests a file, many
  files at once, and no rows. The word filters are read through the same client
  as before. Neither keeps anything between queries, and what that costs against
  a real bucket is not measured.

The store and the server are tested with the files in a stand-in for S3, with
the catalog in SQLite and in PostgreSQL. The tests that cut the power or block a
directory are of a disk and are not run there; nothing yet takes the bucket away
in the middle of a flush. The log, and everything Helios keeps that is not a
table, is on the node's disk as before.

### 8.2 Indexes

A log store is mostly asked for needles: one address, one hash, one username, across
months. Scanning is not good enough and a full inverted index costs more than the
data. In between:

- Column statistics per file and row group, which Iceberg and Parquet keep already.
- Parquet's own bloom filters on the columns a dataset names, which any engine can
  use. *Built in step 2.* A pack lists the columns (`index`), the list is kept as
  a property of the table, and every data file written from then on, by a flush
  or by compaction, carries a filter for each: one wrong "perhaps" in a hundred,
  about ten bits a distinct value, sized to what the file holds. A filter that
  requires a column to equal a piece of text, or to be one of several, is asked
  of each file Iceberg's own statistics have not already ruled out, and the file
  is opened only on "perhaps". This is done by Helios and not left to the Parquet
  reader, which asks filters only of top-level columns, and most of what is
  searched in OCSF lies inside an object (`src_endpoint.ip`). Only text is
  indexed, and nothing inside a list.
- A token filter per file over the record as it came, kept as a Puffin file beside
  the table, so a search for a rare value opens only the files that can hold it.
  This is the LogScale and Scanner approach, and the default. *Built in step 2,
  without the summaries.* `has_word(raw, 'needle')` finds text that begins and
  ends where words do, a word being a run of letters and digits, in either case.
  The filter holds each word of two bytes or more and each two words joined by
  one of `. - _ : @ /`, in lower case; a needle can be in a file only if all of
  its own words and joined pairs are, so the filter is never wrong in the
  direction that loses rows, and that is a property test and a fuzz target. The
  pairs are what tell `10.0.3.7` from the `10`, `0`, `3` and `7` every file has.
  It is a split-block bloom filter: blocks of eight 32-bit words, a key setting
  one bit in each word of one block, which XXH3 of the key chooses. It is not
  Parquet's own filter, though it is the same kind, for two reasons that both
  showed in measurement. A search must not read the filter, which runs to
  megabytes a file: with a power of two of blocks and nothing else in the blob,
  it reads the 32 bytes each key lies in. And making the filter must cost little
  beside parsing the record: each key is hashed once, and a hash met a moment
  ago (the words every record has) is passed over. The filter is made with room
  for the text it is given, then folded in half for as long as it still says
  "perhaps" of no more than one absent key in a hundred. It is written before
  the commit that adds its data file, synced with it, made again by compaction
  for the file compaction writes, and removed with its data file. A file without
  one is read. No pack setting chooses the column: it is always the record, `raw`
  or `raw_data`.

  Its size goes with the distinct words in the file, about eleven bits each.
  Records with an id of their own in each cost most: see the measurements in the
  README. A filter is given room for at most 32 million keys (64 MB while it is
  made); a file with more gets one that says "perhaps" more often.

  Words and not substrings, because a filter of trigrams, which is what answers
  `LIKE '%…%'`, is several times the size and says "perhaps" far more often for
  short needles, and what is searched for in logs is nearly always a whole name,
  address, hash or id. `LIKE` keeps working by reading the rows.

  The filter is a file beside the data file and not a statistic of the snapshot
  (where Iceberg puts Puffin files of its own), because a snapshot's statistics
  describe the table as a whole and are rewritten whole, while these belong to
  one data file each and must live and die with it.

  Still to come: at a year of 20 TB a day there are about three million files
  (8.4), so the filters are themselves to be summarized per partition and a
  search will open the summaries first.
- An optional full-text index per file (tantivy) for datasets where phrase search
  matters. Off unless the dataset asks for it.
- The edge summaries (7), which are an index over entities.

### 8.3 Time and retention

Every event has `time` (when it happened) and `received_at` (when Helios got it).
Partitioning is by `time`. Derivations and detections advance on a watermark per
source, so one slow source does not hold the others.

Retention is per dataset and per tier: hot (local or fast object storage), cold
(cheap object storage, same format, fewer indexes), and gone. Derived events, edge
summaries, profiles, rings, signals and cases outlive the events they rest on, and
the summaries and profiles are kept for years, since the slow path (9.7) reads months
of them. A legal hold freezes a dataset's files.

### 8.4 Size

The scale-out target is **20 TB of raw logs a day**. What that means, on stated
assumptions (500 bytes a record, a peak three times the mean, stored at a tenth of
raw), each to be replaced by a measurement:

| | Mean | Peak |
|---|---|---|
| Bytes in | 230 MB/s | 700 MB/s |
| Events in | 460,000 /s | 1,400,000 /s |

| | A day | A year |
|---|---|---|
| Stored | 2 TB | 730 TB |
| Data files, at 256 MB | 8,000 | 3,000,000 |
| Table commits, 50 datasets | 72,000 | |

One node is a different target. The first host is the NAS (four slow cores, 8 GB,
Horae 2), which will not see a thousandth of this. It should hold 20,000 events a
second through a burst, and what the homes actually send is to be measured in
phase 1.

Both must give a needle search over thirty days in seconds, and a streaming
detection within ten seconds of receipt (9.7).

Measured in phase 1, on four cloud cores and made-up records of 480 bytes (the
README has the table): about 90 MB/s of raw log for each core to receive, log, parse
and write as Parquet, so three cores for the mean above and eight for the peak
before any later stage is counted, though one node as built stops near 160 MB/s on
a stage that runs on one core; a sixth of raw when stored, not a tenth; a tenth
of a second from receipt to queryable, a second at worst; and 0.9 GB of raw log a
second for a needle search with no index. The NAS and a larger machine are still to
be measured, and the stored size wants real logs.

Measured in step 8, on the same four cores with everything on them (the README has
the table): a node that only takes records makes 157,000 sshd lines a second into
events, 20 microseconds of a core a line, where one node doing everything with the
same pack makes 21,000 to 29,000 and stalls for tens of seconds while its
derivations close their windows. So the mean above is about ten cores of receivers
and the peak thirty. The node that decides takes another node's events at 6
microseconds of a core each, one core at a time: some 160,000 a second, a third of
the mean. **20 TB a day is not carried as built**: it can be taken in and stored
by enough receivers, which is shown on one machine and not on several, and it
cannot be decided on by one node.

Measured after step 8, with the deciding shared (15) and a node's derivations
taking a batch side by side on its cores: one deciding node goes through 460,000
to 555,000 sshd events a second, 4 to 5 microseconds of a core each, on the same
four cores with everything else on them, where it went through 200,000 on one
core. That is the mean above for rules and for counting into groups. Closing
windows and making what comes of them is about 100 microseconds of a core for
each derived event, nine cores at the mean if one event in five makes one, and is
divided among the nodes that share. Reading is divided less than holding: an sshd
event is counted under some five keys, so a node with a share in four still read
82 to 88% of what the others took, and what a node reads falls as six over the
number of shares. One node doing everything takes 73,800 lines a second where it
took 21,000 to 29,000, its flush no longer copying what the derivations hold on
one core while nothing else is taken.
**So 20 TB a day is nearer and still not shown**: on this arithmetic the mean is
several deciding nodes of more than four cores, and no run here had more than one
machine, more than four cores, or more than four shares. Nor is a real bucket measured; the object store
in these runs is a stand-in on the same machine.

### 8.5 The catalog

The catalog holds each table's current pointer, schemas, definitions of derivations
and detections, state checkpoints and feed cursors. It is a SQL database behind one
interface: **SQLite on one node, PostgreSQL scaled out**.

PostgreSQL over a catalog kept on object storage, because it is the faster and the
more scalable of the two for this job:

- A commit is a transaction of about a millisecond, from many writers at once. On
  object storage a commit is a conditional write of 50 to 200 ms, one at a time for
  each table.
- The load is small. At 20 TB a day it is about one commit a second and a few
  million rows of file metadata a year (8.4), which PostgreSQL does not notice.
- Finding the files a query needs is a query over their statistics, which a database
  answers faster than reading manifests from object storage.
- The siblings already run it.

What it costs is a second thing to run when scaled out. The table metadata itself
stays in Iceberg's files on object storage, so the catalog can be rebuilt from them,
and Helios serves Iceberg's REST catalog interface so that other engines find the
tables.

**As built** (step 8, its first part). The catalog is SQLite in the data directory
or the PostgreSQL database `HELIOS_CATALOG` names. It is the same two tables in
either, made by the Iceberg library, whose layout Java and Python share; what
Helios does to them itself (the row it swaps for a compaction, and the row it
steps back after a power cut, 16) is written once for both. Everything the store
and the server are tested for, crashes and power cuts included, is tested with
each.

What it is not yet:

- **It holds table pointers, who writes the store, and nothing else.**
  Definitions, checkpoints, cursors and cases are still files in the data
  directory of the one node.
- **A catalog is one store's.** With the files on a node's disk, a second
  Helios given the same database would find tables it cannot read and, having a
  log, would step each back. It is refused instead, before anything is changed:
  every table the catalog holds must be under the data directory. With the
  files in object storage it can read them all, and is one more node of the
  same store (15).
- **It names the store's keeper and does not watch it.** The node that expires
  snapshots, removes files and merges them is a property of the namespace
  (`helios.keeper`): the first to ask is written down, and is replaced only by
  name (`--take-over`). Nothing sees that a keeper has stopped. Nor is a data
  directory copied whole and started twice caught: the copy has the node's
  name, and so its place in every table. Both need a node to be seen to be
  alive, which nothing yet does.
- **Helios does not serve Iceberg's REST interface.** Another engine reads the
  tables through the SQL catalog itself, or from a metadata file, as CI does
  with PyIceberg. That reader has not been pointed at the PostgreSQL catalog.
- **Nothing is rebuilt from the files.** A catalog that is lost is restored from
  its own backup.

## 9. Detection

Every detection is a definition in a pack with an id, a version, an owner, a reason,
the datasets and fields it reads, test cases, and the ATT&CK techniques it claims.
Every one emits signals in one shape.

### 9.1 Rules

A condition on one event, of any level. Sigma is read natively: its rules compile,
through the dataset's OCSF mapping, to a predicate. All enabled rules for a dataset
compile together into one matcher, so that ten thousand rules cost little more than
ten: the string conditions become a single multi-pattern automaton, and the rest a
decision tree over the fields.

Sigma's correlation rules (a count over a window, a count of distinct values, rules
that all fire for one entity, an ordered sequence) are read as what they are here: a
derivation and a rule on what it emits. The burst of failures becomes an event
whether or not anyone alerts on it.

*Built in step 4.* A correlation is a file among a pack's rules that names the
rules it counts. It is read as an aggregate whose `where` is those rules, grouped
by its `group-by`, over its `timespan`, with its condition as `when`; and as a rule
of its own title, level and tags on the dataset that aggregate makes, firing when a
count is first told of. `event_count`, `value_count` and `temporal` (how many of
its rules fired) are read. The event is a Detection Finding. Its windows are an
aggregate's, fixed and not sliding, which is the one place it means something a
little other than Sigma does, and the pack's documentation says so.
`temporal_ordered` is read as a sequence whose steps are its rules, which slides
as Sigma's does; aliases, and a correlation of correlations, are refused with the
reason.

*Built in step 3, so far: reading and testing.* A rule is compiled for a dataset
and run over a batch of its events as Arrow columns, which is what a record
becomes on the way in and what a table gives back. So a rule says of an event
when it arrives what a replay will say of it later, by the same code.

A rule's fields are found in one of three places. A rule that names the product
`helios` and a dataset as its service is written in OCSF's names, and each field
is a column. Any other rule is written in its log's own names. A pack says which
kinds of log a dataset is and may say which column each of those names is; a
name it does not place is read from the record itself where records are JSON,
by its path. Where neither is possible the rule is refused for that dataset and
says which field it could not find: a rule that loads and can never fire is the
failure this is built to prevent.

Reading the record is the answer to a question the design left open: whether a
Sigma rule sees only what the mapping carried over. It does not. Mappings keep
what they understand and leave the rest in `unmapped`, so a rule held to the
mapped columns would miss whatever nobody thought to map, and every rule
imported would need its fields translated by hand first. Read from the record, a
rule written for CloudTrail runs on CloudTrail unchanged. The cost is parsing
each JSON record once more when a rule reads it that way, and that the two kinds
of rule answer differently to a change of mapping: one in OCSF's names follows
the mapping, one in the log's names does not see it.

Every distinct test of every rule of a dataset is kept once, and the tests of
one place are made together. A whole value is looked up among the values rules
ask for; parts of a value are found by one Aho-Corasick automaton over every
string any rule looks for there, in one pass; patterns are run as sets of
expressions; equal numbers are looked up. Comparisons, networks and tests
between two fields are asked one at a time, which is the "decision tree" of
the paragraph above not built: nothing measured asks for it yet. A rule whose
first selection found nothing in a batch is let go there. Measured (README):
ten thousand made-up rules cost about what ten do, under a microsecond an
event on columns.

A record that is JSON is read once, front to back, for only the fields some
rule names, and the rest is passed over without being built into anything. It
was first parsed whole, and that alone cost six times what the matching did.

The matcher is checked against a second evaluator that asks every test of
every value one at a time and builds each record whole: slow, and plain enough
to be read as the meaning of a rule. Tests and the fuzzer hold the two to the
same answers.

What one rule may cost is bounded where it is read: the size of its text, the
number of values it lists, the tests those come to once encodings and dashes are
written out, the terms of its condition, the depth of its brackets, and the
compiled size of each pattern. A rule is written by someone else, and later by
an agent.

### 9.2 Graph patterns

Conditions on the behaviour graph, and on its join with Nomos:

- **New edge.** An identity reaches a host, a datastore or an API it never has, where
  its peers do not either.
- **Path.** A time-respecting chain matching a shape: an interactive sign-in, then a
  new process, then a connection to an address first seen this week.
- **Exercised but not permitted.** An interaction with no grant or connection in
  Nomos that would allow it. Either Nomos's picture is incomplete, which is a lead
  for Nomos, or something went around the controls, which is an alert.
- **Permitted, never exercised, now exercised.** A grant Nomos shows as unused for a
  year is used.
- **Reached a high tier.** A forward walk from an entity with open signals arrives at
  a system Pallas ranks as critical.
- **Exploration.** One actor's attempts across many items, where what is tried next
  follows from what the last attempt revealed (a scan finds a port, and seconds
  later that port is tried), or where a refused attempt is followed by the same aim
  by other means. These are the marks of something working from an exploration
  graph (7.5), and they hold however the attempts are disguised one by one.
- **Decoy touched.** Any interaction with an item Nomos declares as a decoy: a
  credential in a file, a share, a record, a host that nothing has reason to use. An
  agent that reads everything it finds is easily caught by what should never be
  read. A decoy touch is an actor signal by definition.
- **Shared and reciprocal.** Two identities that Nomos says are different people
  share a device. Two approve each other's changes. One grants what only the other
  uses.
- **A ring grows.** A new entity carries the marks of a known ring (7.3).

They are written as Nomos writes path rules (Nomos 7.1.1), so that a person who can
write a norm can write a pattern:

- The language is **Rego**.
- A pattern declares its selector (which entities it is about) and the **questions**
  it needs answered: a neighbourhood, a first-seen, a walk along these predicates
  within this time, whether a path exists that avoids those kinds. Helios answers
  them from the graph and hands the rule a bounded document. The rule states the
  expectation; the traversal is not the author's problem.
- The declaration is what makes evaluation incremental: Helios knows which edges a
  pattern can see.
- The result is three-valued, as in Nomos 7.4. A pattern that consulted a system
  with no coverage (9.6) is *unknown*, never a pass.
- A pattern may ask a question of Nomos's graph beside one of Helios's: "does a
  grant permit this edge?" Helios answers it from its copy of the `structure` feed.

Helios adds what a graph of events needs and a graph of state does not: every
question takes a time bound, and a walk follows time. The kinds of item and, where
they coincide, the names of predicates are Nomos's. The form of a question should be
written down once and kept by both (20).

**As built** (step 6; [packs/README.md](packs/README.md#patterns)). A pattern is a
file of Rego in a pack, `patterns/<name>.rego`, with its selector and its questions
in the `# METADATA` comment under `custom.helios`, as a norm of Nomos's has them.
It is run by [regorus](https://github.com/microsoft/regorus), in process, with
nothing that fetches, reads the clock or draws a random number, and stopped after a
tenth of a second on an edge.

- It is about **edges**: the selector is a predicate, the kinds of the two ends and
  an outcome, and the pattern is asked once about each such edge when the edge is
  told of, over the graph as it then is. That is what makes it incremental, and it
  is narrower than "which entities it is about": a condition on what an entity has
  done over a month is the slow path's (9.4), not a pattern's.
- Four questions: `neighbours` of one end within a time before the edge, `between`
  the two before it, a `walk` back to one end or forward from it, and `nomos`: what
  Nomos says of each end and how it ties them. "A path that avoids those kinds" is
  not one of them yet.
- Three values: found; nothing found; and nothing found where an answer was not
  whole (Nomos not read, an end Nomos cannot be matched to, an answer cut off at its
  limit, edges the graph had no room for), counted apart and never a pass. A
  coverage gap in the sources behind the edges (9.6) does not yet make it so.
- **Exercised but not permitted** can be written and mostly answers *unknown*:
  Nomos ties a reader's entity to an item only by hardware address, and publishes
  structure (`runs_on`, `connects_to`, `depends_on`) and no grants. It waits on
  Nomos more than on Helios.
- **Decoys** are read from an item's `decoy` in Nomos's feeds where a line says it,
  which no line does yet. Until then a deployment names its own, in a file the
  patterns read as `data.deployment`.
- A pattern is turned on by a person, and only after it has been tried over the
  stored edges as the text it now is, as a rule is replayed (9.6). Its signals are
  of kind `pattern`, in the commit that stores the edge.
- Shipped: exploration as one address refused at several hosts and then let in to
  another (`sshd/let_in_after_refusals`), and a decoy touched (`sshd/decoy_login`).

### 9.3 Models

Anything that scores instead of matching. One interface: a model declares what it
reads (events of a class, an entity's edge summaries, a window of signals), is fitted
or loaded, and returns a score with the features that drove it.

| Kind | Example | Runs |
|---|---|---|
| Counting baselines | Rarity of a value for an entity and for its peer group; first-seen; time-of-day profile | In the deriver, from edge summaries |
| Deviation from its own past | The rate of a source, an entity, a log template or a class of derived event, against its usual for that hour of the week | In the deriver. Emits a *departed* event (6.1) |
| Sequence models | Likelihood of a process tree or an API call sequence | In process for small models; otherwise remote |
| Embeddings | Command lines, user agents, log templates: nearest known-bad, distance from usual | Remote inference, cached by value |
| Graph models | Link prediction on the behaviour graph: how surprising is this edge | Batch, over edge summaries |
| Likeness | How alike two profiles are, against how alike peers usually are; volumes that fit together | Batch, over profiles. Emits *resembles* edges |
| Ring finding | Sets joined by rare shares, reciprocal edges and likeness | Batch. Emits rings, each with the edges that make it |
| Language models | Summarizing a case; proposing a mapping for a new source; drafting a detection | Remote; never in the ingest path; never deciding |

**Simple deviations are Helios's own work.** One series against its own past is
judged here, at once, by a cheap seasonal baseline and Horae's rule for a sustained
departure (three buckets in a row beyond a multiple of the series' spread, with a
floor for counts; Horae's detection doc). Horae is for what no single series shows:
departures in many unlike things, with different possible causes, that turn out to
be one. Helios sends Horae the departures it has found and the series under them
(13.2), and Horae does not detect on those series again.

Heavy inference is reached over the network, since the GPU is not where the data is
(Horae 6.4), and each kind sits behind an interface with a simple baseline built
first. A model is held to the standard of a rule: replayed over history, with its
alert volume and its hits on known cases shown, before it is enabled.

Models do not alert. They emit signals, and 9.5 decides.

**As built, counting baselines** (step 5). Two, counted from the rows of the
table of edges as the graph takes them, and judged as a row is about to be kept:

- **A new edge where there are few.** For each entity, each thing done, each end
  of it and each kind of entity at the other end, the graph counts how many others
  there are and since when. An edge that is the first between its two ends is a
  signal where, for either end, there have been others for a week and no more than
  ten of them. *Peers* are those others: the accounts that log in to a host are
  each other's peers there, and the addresses that do are not theirs.
- **An hour it is not seen near.** For each subject and thing done, the hours of
  the day of each of its last twenty-eight days. Something done in an hour that
  is in none of them, nor the hour either side, by a subject seen on fourteen of
  them, is a signal, once for the hour.

What is found of a row is defined by time and not by order of arrival: by the
edges that began before it. So it is found the same when the row is asked of
again after a crash, when the graph already holds it and what came after, and the
segment a signal is a row of decides whether it is written again (9.5). A fuzz
target holds this against counting by hand.

The signal is of kind `baseline` and low severity, carries the edge and what was
found of it as its event, and names the edge's two ends in `entities`, a column
of `signals` added for it. The thresholds are fixed and unmeasured. The standard
of this section, replay over history before a model is enabled, is not met: a
baseline is turned on by a flag, counts from when Helios first saw the source,
and says nothing for a week. Peer groups from Nomos, a value's rarity within an
event (a user agent, a process name) and first-seen beyond edges are not built.

**As built, models in packs and the first of them** (step 9). A pack keeps a
model as it keeps a rule: a file that says what it reads, whose doings it
weighs and what one event is called, with cases beside it (`packs/README.md`).
The interface is what this section began with, made concrete: a model reads
events of its dataset from as far back as it says, is fitted on the first
three quarters of that, and returns for each entity and period a score with
the events that drove it. What is built around that is shared by every kind:

- **The line is not a number somebody chose.** The scores of the last quarter,
  which the model was not fitted on, are what is usual, and the line is where
  a stated share of them fall under it (`beyond`, 0.999 as shipped). With
  fewer than `least` such periods it says nothing of anybody.
- **Its baseline runs beside it**, on the same events, with a line drawn the
  same way, and what the baseline says is counted and shown wherever the
  model's is: in a trial, at each asking, in the list. Only the model's
  findings are signals. This is "a simple baseline built first" kept as a
  standing comparison and not a step that was once taken.
- **It is tried before it is on.** `helios model try` asks it of what is
  stored and shows who it and its baseline would each have said something of,
  with the run of events each rests on, and a model can be turned on only as
  the text that was tried. That is its volume. Its hits on known cases are a
  pack's planted attacks sent among that history; there is no command that
  mixes them in yet, and it was done by hand (README, Measured so far).
- **It is asked by the clock**, by the node that leads, each asking reading
  its events again from the tables. Nothing is held between askings but who
  it said something of: they are not said again until a day has gone by with
  nothing found, and they are left out of what is usual for as long as the
  model reads back, so that an attack that goes on does not become usual.
- **What it finds is a signal** of kind `model`, on the entity, carrying the
  score, the line, the baseline's verdict and the events. It tells nobody.

The first kind is `sequence`: each entity's events in order, each called by a
few of its columns and by how long since the entity's last; counts of what
followed what, to a fixed order, with Witten–Bell's leaning on shorter
contexts where a long one was seldom seen; the surprise of each event in
bits; and an entity's score for a period the mean of its most surprising few
in a row. Its baseline is the surprise of each event by itself. It runs in
process, being counting. The first model is of the order of an account's
requests to an AI model's API (`packs/ai-api`).

The second kind is `embedding`: a text an entity used, turned into numbers
such that texts that are alike come to numbers that are near, and weighed one
of the two ways the table has. *Distance from usual*: against every text used
in an earlier period, by that entity or by anybody, so that a text used
before scores nothing and one never used scores how far it is from the
nearest that was. *Nearest known-bad*: against texts the model lists, by how
like the nearest of them it is. Its baseline is the question with no notion
of likeness: how many of a period's texts were never used before, or are one
of those listed letter for letter. The first model of it is of what an
account's requests say they were sent by, against what that account's said
before (`packs/ai-api`).

What turns a text into numbers is behind the interface this section asks
for, and there are two. One is in process and needs nothing: every three
characters in a row of a text, counted into 256 places by a hash. It knows
spelling and no meaning, which is enough for what is named by its maker and
version. The other is reached over the network, as the table says heavy
inference is: Helios asks it as Ollama is asked for embeddings, that being
what the family runs on the machine with the GPU (Horae 6.4), and keeps what
comes back by text for as long as it runs. What goes to it is the texts of
one column and nothing of who used them. A model is a different model by a
different embedder, and is tried again before it is on.

What the first measurement of it showed is worth keeping here, since it is
about the standard and not the model. A line drawn where 99.9% of usual
periods fall under it suits a score that is spread out. A count is not: one
new text in an hour is either usual or it is not, and where it is, the
baseline's line is one and it says nothing of anybody. And on a made-up
month the model's own line fell among the distances of new versions, so that
it named nearly whoever a count with no line would have. What it had that
the count had not was the score, which put a taken key at 0.6 to 1 and a new
version at 0.14. So a finding carries its score, and what is done with a
signal of kind `model` should go by that and not by its being there (9.5
does not yet).

The third kind is `link`, the table's graph model, and it reads no events.
It reads the stretches of edges one derivation of its pack makes (7.1), and
weighs each edge that is new to its subject by how likely that subject was to
come to have it, going by who else has it. Those like a subject are those
that share its objects, each shared object counting for less the more
subjects have it (Adamic and Adar's measure); the chance of a new edge is the
share of that likeness held by those who already have the object, with a
small part left for how common the object is among everybody, so that
nothing is impossible. Its surprise is the bits of that chance, and a
subject's score for a period is the bits of all its new edges of the period
added up. Its baseline is how few have the object at all, with nothing of
who the subject is. The first model of it is of the hosts an account logs in
to over SSH (`packs/sshd`): an account that comes to a host its own team
uses is hardly weighed, and one that comes to another team's is.

Two things in it were settled by its first measurement and not before it,
which is to say on a month its author made up, and they should be read so.
As first written a period scored its single most surprising edge, and an
object nobody yet had was the most surprising there could be. On the made-up
month that named none of twelve accounts that were taken and used to reach
other teams' hosts: a new host's first login, which happens in any month,
set the line above all of them. An object new to everybody is now not
weighed, there being nobody to be like or unlike in having it (the baseline
still counts it, as the rarest there is). And a period's edges are added up,
since what marks an account going from host to host is not any one of them.
With both, it named all twelve, and all twelve again on two other made-up
months and 120 of 120 on a larger one that it was not changed for (README,
Measured so far). A real month may well want something else.

The graph a link model reads is only as old as its edges. Edges are made of
events as they arrive, and an event received after its window has closed is
late and left out of them (6.6); so a month of history sent today makes no
edges until it is taken in (6.7). Where the derivation has not been running
for as long as the model reads back, that is how the model gets something
to read: the logs are sent, `helios derivation backfill` makes the edges of
them as they happened, and the model is tried. `helios bench --logins` sends
a made-up month that way; with `--into` it does the older thing, putting the
lines through the pack's mapping and derivations itself and writing the
edges where a Helios not yet started finds them, and the two come to the
same edges (README, Measured so far).

What is not built of this section: a graph model of more than who shares
what with whom (none that learns a vector for each entity, none that knows
one kind of edge from another or reads more than one derivation's, none of
paths); a sequence
model that is loaded or reached over the network; sequences of anything but
one entity's events of one dataset (a process tree is not that); embeddings
of a column that is different in every event, which want a search that does
not compare every text with every other, and a cache that outlives the
process; a model that holds what it learned between askings, which a month
of a large source will need.

### 9.4 Threat intelligence

Indicators (addresses, domains, hashes, certificates) are a dataset like any other,
each with the interval over which its source held it to be bad and the time Helios
learned of it. They are matched three ways:

- **On arrival.** Indicators compile into the rule matcher (9.1), and a match is
  written on the event.
- **At query.** A join, for indicators too many or too weak to match on everything.
- **Backwards.** When an indicator arrives, history is searched for it through the
  token filters (8.2). A hit says the indicator was not known when the event
  happened, which is what a person most needs to be told.

Helios makes indicators as well as reading them. A ring's marks (a payment
instrument, a network, a device, a pattern of behaviour) are published to the same
dataset and matched on arrival, so the next account of a known ring is recognised
when it signs up and not a month later.

*As built.* An indicator is an address or a network of them, a domain, a file's
hash or a certificate's fingerprint, known by its kind, its value and who says
so. It has the interval its source held it bad over (`since`, and `until`, which
is empty while it still does), when Helios learned of it, a level and a note.
They are told to Helios a line each (`POST /v1/indicators`, `helios indicator
add`), kept in `indicators.sqlite`, and held in memory, a million at most. One
told again is said as it now is and keeps when it was first learned of. One its
source lets go of is given an end and not deleted.

- **On arrival.** Every event of a dataset with a mapping is looked through, in
  the columns OCSF says hold such a thing: an address wherever the table has one
  (`ip_t`), a host's name (`hostname_t`), the value of a fingerprint
  (`file_hash_t`), a certificate's where it is under one. So an indicator is
  found wherever an event has it, and not only where a rule thought to look. An
  address is matched to itself and to each network it is in, a domain to itself
  and each name it is under. An event that names one, at a time its source held
  it bad by the event's own time, makes one signal of kind `indicator`,
  `helios/indicator`, as severe as the gravest it named. The signal carries the
  event with what it named and where under `helios.indicators`, and lands on the
  entities the event is about as a rule's does. *The match is written on the
  copy of the event the signal carries; the event's own row is as it was.*
- **At query.** The indicators are the table `indicators`, to be joined to any
  other. `learned_at` beside an event's `time` says whether Helios knew when the
  event happened.
- **Backwards.** When Helios learns of an indicator, what it already has is
  searched for it once, and each event that names it makes the same signal,
  which says it was found later. The hard part is the events arriving while
  that happens, which must be named once and not twice or never. So the split
  is the event's own to say: an indicator takes effect at a moment shortly
  after it is told (`arrives_after`, some milliseconds on one node, three
  refreshes where deciding is shared, so that every decider has heard), and an
  event Helios received after that moment is named as it arrives, and one
  received at or before it is the search's, whichever comes to it and when.
  One that is told again to cover more keeps what it covered before, and the
  search is for the difference. The node that leads searches, for all that
  wait at once, when everything it received before the moment has been taken
  and, where others write the store, the time they may hold an event has
  passed. It goes a table at a time in two passes: the columns that can hold
  such a thing, of the events in the indicators' time, to find which events;
  then those events whole, to make their signals. *It does not use the token
  filters (8.2), as this section first had it: an address is matched to the
  networks it is in and a name to the domains it is under, which an equality
  filter cannot answer. So the cost is by the events in that time, and a
  source that says no dates is taken to mean thirty days.* Which indicators
  still wait is kept with them, so a stop does not lose the search; a stop
  between writing what was found and recording it repeats those signals.

Also not built: fetching a feed, or reading STIX, TAXII or MISP (something has
to send the lines); kinds beyond the four (a URL, an e-mail address); looking in
records that have no mapping, or in derived events; anything that says an
indicator is too common to mean something, beyond refusing a network wider than
/8; and a ring's marks as rows of this table, which stay with their rings (7.3).
Anyone with a token may tell Helios of indicators.

### 9.5 From signals to cases

Most signals are weak on their own. Each lands on the entities it names, **and on
every ring those entities belong to**. Signals on an entity or a ring over a window
combine by a stated rule (a weighted sum with decay to start, not a learned one),
raised by the criticality tier of the systems involved and shown beside Aletheia's
band without being folded into it (Nomos 7.2 takes the same care). Crossing a
threshold opens an alert.

Accumulating on rings is what finds collusion. Four people each a little odd, or
four hundred accounts each within its limits, never cross a threshold of their own.
Their ring does.

Alerts whose entities are connected in the behaviour graph within a window, or
belong to one ring, join one case. A case has a timeline of the derived events under
it, laid out as attempts and outcomes (7.5), and a statement of where it could go
next (7.4): what its entities can now reach, and how near the closest critical
system is. That distance raises a case's priority.

*Built in step 3: the signal.* A rule that is on
is run on each batch of events as it is made, and each event it fires on is a
row of the table `signals`: the event's time, when it was found, the detection
and the version of its text, its level as OCSF numbers severity, the techniques
it names, the dataset and source, and the event itself as JSON. The event is
carried and not pointed at, because a signal outlives its events (8.3), and
because an event has no identity of its own yet to be pointed at by. Because it
carries its event, a signal holds what its
dataset holds: whoever may not read a dataset may not read its signals, which
access control has to know when there is any (14).

Signals are rows of the log segment their events came in and are appended with
them, so a query sees an event and its signal together and a crash loses or
doubles neither. After one, a table of events that holds a segment is not given
it again; if the table of signals does not hold it, the events are made again
for the detections alone.

A person or an agent disposes of a case (true, benign, expected). The disposition is
recorded against the detections that contributed, and is the main measure of whether
a detection earns its place. A case about people is handled under 14. How a case
relates to what Horae groups is in 13.3.

**As built, alerts and cases** (step 5).

- **Which entities a signal is on.** A rule does not say. Its dataset's
  interactions and bindings already say which columns name entities and of what
  kind (7, 5.3), so a signal's entities are what its event holds in those columns,
  each as what it meant when the event happened. A dataset a derivation makes takes
  the columns of the datasets it reads. A dataset no pack names entities for falls
  back on where OCSF usually holds them.
- **The stated rule.** A signal counts for its severity (1, 5, 20, 60, 100) and
  for half of that a day later. The signals of one detection on one entity count
  together for `2w(1 - 2^-c)`, where `c` is how many there are, each counted less
  the older it is: one is `w`, two are one and a half, and no number of them is
  two. So volume saturates and variety adds. The score is that summed over
  detections, as of the entity's latest signal, and is a function of the set of
  signals: the same in whatever order they arrive.
- **Criticality.** The score is doubled where Nomos says the entity is in a
  `tier_1` system and raised by half for `tier_2`. Only an interface can be tied
  to Nomos yet (5.3), so this seldom applies. Aletheia's band is not shown.
- **Alerts.** One open alert an entity, opened where its score reaches the line a
  person set and refreshed as signals arrive. It is not closed by its score
  falling.
- **Cases.** A new alert joins the case of an open alert whose entity one signal
  named with its own, or did something to it or had something done by it in the
  graph, from a day before the earliest signal of either. Several such cases
  become one, the oldest. Rings do not exist yet, so nothing accumulates on them.
- **Disposition.** True, benign or expected, by a person. It closes the case and
  its alerts, is recorded for each detection that had a part, and spends the
  signals: what happened to those entities before then counts for nothing. It
  goes by the event's time, because a signal not yet committed when Helios stops
  is made again from the log at a new time of finding.
- **Where it is kept.** Scores are in memory and are what the last seven days of
  `signals` say, read at start. Alerts, cases and dispositions are in SQLite, since
  people change them. After a crash an entity has the alert it had, because there
  is one open alert an entity and what was disposed of is spent.

Where a case could go next is the search of 7.1 from its entities, and every open
case says how many steps it is from a system of `tier_1` (`could_reach.critical_in`),
for reading the nearest first. The score is not changed by it: how near a case is
and how sure its signals are are two things, and a person sees both.

Not built: accumulation on rings (step 7); the timeline of attempts and outcomes as
one view (the signals of a case in order, and a walk from any of them, are its
parts); disposition by an agent (12); cases about people kept apart (14).

### 9.6 Replay and coverage

`helios replay <definition> --from --to` runs a derivation or a detection over
stored tables on event time and reports what it would have emitted. Enabling one, or
a new version of one, requires a replay on record.

*As built, a derivation is replayed by `helios derivation replay` (6.6), and no
replay of one is required or kept: a derivation runs as soon as its pack is
loaded.*

*Built in step 3: turning on.* A detection is a rule of a pack, named by both
(`sshd/root_login_accepted`). It does nothing until a person turns it on, and
what is turned on is one text of it, known by a hash. A rule changed since is
off until it is turned on again. The decision is kept with who made it, in a
file beside the data. A rule that could not fire on any dataset here is not
turned on, and says why: a detection that is on and cannot fire looks like
cover.

*Built in step 3: replay of a detection.* `helios replay <pack>/<rule>` reads
the events of each dataset the detection runs on, by their own times, and gives
them to the matcher that would be given them on the way in. It reports the
signals it would have made, by dataset, by day and by source, with a few of the
events whole, and beside each the events it read: a replay that found nothing
in a day says whether there was anything in that day to find. It writes no
signal. The fact of it is kept with the decisions: the version, the time
covered, the counts, who asked and when, the ten newest of each detection.
Turning a detection on is refused until one of its present version is among
them. Helios does not judge a replay, so one over a time with no events
satisfies the rule and is shown as that. Judging is for the person, and later
for the agent that proposes the detection (10). A rule in no pack is replayed
the same way from its text, and nothing of that is kept.

For each Nomos system, Helios knows which classes of event it is receiving, from
which source, how recently, and at what rate against the usual. A source that stops
is a *went silent* event. A detection reports the systems it could not see beside
the ones where it saw nothing, and "no alerts" is never shown without that.

*Built in step 2, by source and not yet by system.* For each dataset and each
source that sends to it Helios keeps when it was first and last heard, records
by the hour for a day and by the day for fourteen, how far behind their own
times its records arrive, the classes of event it produces, and the longest it
was quiet on each of the last fourteen days. It is the table `coverage`, worked
out when read, and `GET /v1/coverage`.

A source is silent when it has been quiet for twice the longest it was quiet in
those fourteen days, and ten minutes at the least; one heard for under an hour is
not judged. A fixed period would be wrong for most sources one way or the other,
and a period set by hand for each is a list nobody keeps. The cost of learning it
is that a source is slower to be called silent for two weeks after an outage,
and that the first quiet weekend is called silence once.

It is kept in memory, a few hundred bytes a source, bounded at 50,000 sources
because a sender chooses its own name, and written to one file every minute. It
is reckoned from receipt times, which the log keeps, and a segment replayed
after a crash is counted only if it was not counted before.

What it is not yet: a source is the name a sender gives, not a system of
Nomos's, so there is no saying which systems ought to be heard and are not;
that comes with the link to Nomos (step 5). Going silent is a warning in the log
and a number in the stats; the *went silent* event comes with derivations
(step 4), which is where state changes are made events (6.1).

### 9.7 Two speeds

The problems in section 1 want opposite things of time.

**Fast**, for an attacker at machine speed. The budget: a signal within ten seconds
of receipt, and a request for containment within a minute where the action is
pre-approved (13.4). To keep it:

- A rule or pattern may run on base events and on derived events not yet final,
  without waiting for a fusion's slower sources (6.3). Its signal is revised as the
  events are.
- Each source's lag is reported with its coverage (9.6). A source that arrives ten
  minutes late cannot feed a fast detection, and its owner is told so. Where a
  source offers a stream and a batch, the stream is used.
- Nothing on the fast path calls a remote model.

**Slow**, for collusion and campaigns. Detections that run on a schedule over edge
summaries, profiles and rings, with windows of months. They are the same kind of
definition, replayed the same way, emitting the same signals.

*As built (step 7).* A slow detection is a graph pattern (9.2) that says what
it is `about` in place of which edges it selects: each ring that stands, or
each entity of a kind that did anything in the time it looks back `over`
(ninety days unless it says, four hundred at most). It is the same Rego, in
the same pack, tried before it is turned on, and what it finds is a signal
of kind `pattern`. Its rule is handed the ring with each member's profile,
or the entity with its profile, what it shares and the rings it is in. It is
asked `every` so often (a day unless it says), and a finding is a signal the
first time and not again while it goes on being found: what stood at the
last asking is kept. A trial asks it now, over the graph as it is; there is
no replaying it as of an earlier day, since the profiles it reads are worked
out from the graph as it now stands. It sees only what Helios watched as it
happened: an event that arrives after its window is over makes no edge
(6.2), so loading old logs gives the slow path nothing.

**The slow feeds the fast.** What the slow path learns (a ring's marks, an entity's
profile, a baseline) is state the fast path reads. A ring takes a month to find and
a second to recognise again.

## 10. Query

- **SQL** over events of every level, edges, signals and cases, through DataFusion,
  with functions for what logs need: token search, CIDR containment, time bucketing,
  reading into `unmapped`, and table functions for graph walks. The tables: one
  for each dataset that has a mapping, named for it, with every column its mapping
  fills; `events`, all of those together; and `records`, what has no mapping.
  Each is what is committed and what is still in memory, as one table.
- **Search**: a short form for the common case (`dataset:okta user:jo* failed last
  24h`) that compiles to the same plan.
- **Live**: any filter can be tailed.
- **As of**: any query over entities or the graph takes a time, and resolves as the
  record stood then.

`events` has, for now, the columns every event has (8.1) and the dataset: enough
to count, to search the raw record, and to ask what went wrong, across every
source. A question about an attribute only some classes have (`user.name`,
`src_endpoint.ip`) is asked of the dataset's own table. Reading every table as one
with every attribute any of them has, null where a table lacks it, is what OCSF is
for and is not built yet. Resolving entities (5.3) needs exactly that, so it comes
no later than they do.

SQL is the only query language for now. A pipeline language beside it, as SPL and
KQL are, is a large thing to own and is not planned.

## 11. Languages

Helios's definitions are in four languages, each the common one for its job:

| For | Language | Why not one fewer |
|---|---|---|
| Mappings; conditions and fields in derivations | VRL | Shaping one record. Known from Vector |
| Rules on one event | Sigma | The body of public detection content is in it |
| Graph patterns | Rego | Shared with Nomos's norms |
| Questions | SQL | Everyone, and every agent, already writes it |

Four would be a heavy thing to ask of a person. It is not asked. Agents write these
(12), and each was chosen in part because it is widely used, so a model writes it
well; a language of Helios's own would be written worse. A person approving a
definition is shown what it does (the sample records mapped, the replay, what would
newly fire and what would stop) and can read the source if they wish.

What is left of the cost: somebody must still be able to read a short definition
when an agent and a test disagree, and Rego is the hardest of the four to read. No
fifth is to be added.

## 12. Agents

Agent-first, as the family is, and in the family's two directions (Nomos 10.1).

**Agents call Helios.** Every capability is a typed tool over MCP, and nothing the
pages can do is out of an agent's reach: search, an entity's timeline, a
neighbourhood, a case, coverage, a replay, a proposal.

**Helios calls agents.** It runs its own as jobs, on a trigger, each with a fixed
set of tools and a bounded context.

*Built in step 2: the first six tools, all of which read.* `list_datasets`,
`describe_table`, `query`, `get_coverage`, `sample_records` and `get_stats`, at
`POST /mcp` in the protocol's plain-JSON form (one message, one answer, no
session), as Nomos serves its own. Text that came from the estate is given under
names beginning `untrusted_`, as Nomos does, and a tool that is asked wrongly
says so in its result, where the model reads it and can ask again. There is one
caller, the holder of the token; principals come with roles (14).

### 12.1 Roles

| Role | Triggered by | Produces |
|---|---|---|
| **Onboarding** | A source nobody has named; records no parser fits; a new bucket or topic | What the source is, its format and a parser, the dataset it belongs in, its expected rate, the Nomos system it reports on, and who owns it |
| **Schema** | A dataset with no mapping; a rise in `unmapped` or in parse failures, which is a vendor changing its format; a new OCSF version | A VRL mapping with sample records and their expected events; which fields identify a person (14); names for new classes of derived event, kept consistent across packs |
| **Detection** | A technique with no detection; a threat report; a Sigma release; a confirmed case no detection caught | A rule, pattern or derivation with test cases and its replay; for an imported rule, whether the fields it needs are mapped at all |
| **Tuning** | A detection whose cases are mostly disposed benign; one that never fires; alert volume a person cannot work | A changed threshold, a narrower condition, or a time-limited exception, each with what it would have removed over the last quarter |
| **Triage** | A new case | The timeline in plain words; what is usual for these entities; a proposed disposition; a referral to Horae where it cannot explain the case (13.3) |
| **Coverage** | A source gone silent; a system Pallas expects to log that does not; detections that cannot fire for want of data | Who to tell and what to ask for; which techniques are unwatched and what would watch them |

Later, perhaps: a **hunt** agent that takes a hypothesis or a new indicator through
history and proposes detections from what it finds, and a **derivation** agent that
notices events which keep occurring together and proposes the higher-order event
they make.

Onboarding and schema are kept apart because they end at different times.
Onboarding is done when the source is identified and arriving. A mapping is never
done.

*Built in step 2: onboarding and schema.* Each is a role compiled into Helios:
its instructions, the name it proposes under, and the tools it may call. Helios
looks for work every so often and starts one run at a time, the most pressing
first: a mapping that has begun to leave records as Base Events that it used to
place (a fifth of what came since the last look, and twice its earlier share);
then a dataset with records and no mapping; then a source heard for an hour
that nobody has described. A run is a loop Helios hosts itself: the model is
asked, the tools it calls are run in Helios's own process, and it ends by
stopping. It is not gone back to for a day, nor while its proposal waits.

Of the table's first row, onboarding produces what a source is, its format, the
dataset it belongs in and its expected rate, as a proposal of its own kind.
It does not produce a parser, which is the schema agent's mapping here; nor the
Nomos system and the owner, which wait for Nomos. Of the second row, schema
produces the mapping with its samples and the fields that identify a person.
A new OCSF version is not a trigger yet, and there are no classes of derived
event to name.

*Built in step 3: detection.* It is started for a mapped dataset that has had a
thousand records, is still being heard from, and has no detection on, after
everything the other two roles have to do; and by a person, who may hand it a
threat report or a rule written for another product. It reads what the dataset
holds and what watches it, tries a rule over what is stored, and proposes it
with its cases (12.2). Of the table's row it produces a rule with test cases
and its replay, and for a rule from elsewhere it says which fields this
dataset lacks. It does not produce patterns or derivations, which do not exist
yet. Of its triggers, a technique with no detection, a Sigma release and a
case nothing caught are not built: "a dataset nothing watches", and "a planted
attack no rule there is would catch" (12.4), stand in for the first until
detections are counted against techniques. It is not gone back
to for a week, where the others are back in a day: a mapping that is failing
is failing now, and a dataset with no detection has been without one all along.

### 12.2 Contract

An agent returns proposals, never changes (Nomos 10.2). A proposal is a definition
in its language, **with its tests and its effect**:

- for a parser or mapping, sample records and the events they become, and how much
  of the last day's records it places;
- for a derivation or detection, test cases and a replay: what it would have
  emitted, on which entities, against the cases already disposed;
- for a tuning change, the signals and cases that would not have been raised, and
  whether any was confirmed true.

The tests and the replay are run by Helios, not reported by the agent. An agent
that says its rule works has said nothing; the replay says it.

*Built in step 3, for a rule.* A proposed detection is one Sigma rule for one
dataset, with records it fires on and records it does not. Helios adds it to a
copy of the pack that maps the dataset and tries that pack in the process a
proposed mapping is tried in, so the cases are read and mapped as records are;
then replays the rule over the dataset's last seven days. The proposal keeps
the replay whole. "Against the cases already disposed" waits for cases.

### 12.3 Autonomy

The line is drawn by effect, as in Nomos 10.3, and the effect that matters in a SIEM
is sight. **An agent may add sight on its own. Taking sight away needs a person.**

| Tier | Applies to | Handling |
|---|---|---|
| **Auto-apply** | A parser or mapping for records that had none; a mapping change that places more fields and alters no existing one; naming a source; a detection enabled as signal-only, alerting nobody; a case summary; a referral | Applied, logged, in the owner's digest, reversible. Safe because the raw record is kept and everything after it can be derived again (3) |
| **Proposal** | A mapping change that alters or drops a field a detection reads; a detection that may alert; any threshold change; a disposition | Waits for the owner to accept, amend or reject |
| **Human only** | Any exception or suppression; disabling a detection; lowering a severity; shortening retention; changing who may read a dataset; closing a case that holds an actor signal (13.3) | Agents may draft; only a person with authority commits |

Exceptions expire, as Nomos's waivers do, and are replayed when they do.

*Built in step 2, for mappings.* A proposed mapping is a pack of one dataset.
Helios tries it in a process of its own with limits on memory and time, on its
samples and on the dataset's newest records, and against the mapping there is.
The tier is worked out from that trial: `adds` where no column is altered or
emptied and no event lost over every record tried, `changes` otherwise. The
first two rows of the table above are then one switch: with
`--apply-what-only-adds` a proposal of the tier `adds` is applied at once, and
without it everything waits. It is off by default for two reasons. There are
no owners yet to send the digest to, so nobody would learn of what was
applied. And a trial knows only the records it tried: a mapping written to
treat one actor's records differently passes it. The record kept whole bounds
that harm and does not prevent it.

An accepted pack is gone by from the next record on. Taking records from the
log is held, what was taken is written to its tables, and only then are the
routes changed, so the rule that the log never holds a record sent by routes
that are no longer there holds while running as it does at start.

*Naming a source* is built as a proposal too, of the tier `adds` where nobody
had described the source and `changes` where it would replace a description
someone accepted. There is nothing in it to try. What Helios can check is that
there is such a source, and what it has itself measured of the source is kept
beside what is said of it.

*Built in step 3, for detections.* A proposed rule that is new to its pack is
of the tier `adds`: a signal alerts nobody, which is the table's "enabled as
signal-only". One proposed under the name of a rule the pack has replaces it,
may lose what that rule found, and is `changes`. Accepting a proposed detection
puts the rule in its pack and turns it on in one act, recorded as the decision
of whoever accepted, on the replay Helios ran. With `--apply-what-only-adds`
a rule of the tier `adds` is turned on unseen only where its replay read some
events and found at most a thousand in any one day: a rule that fires on
everything takes no sight away, and still costs every later reader of signals
their attention. Disabling a detection has no tool, so no agent can do it.

A proposed mapping now carries its pack's rules with it and is tried with
them. One that would stop a rule doing as its cases say is `changes`, which is
the second row's "alters or drops a field a detection reads", found by running
the detections and not by reading the mapping.

Not built: exceptions and lowering a severity, since there is nothing yet to
except; and who may decide, which needs people.

The person may be the problem. **Nobody decides anything on a case that names them**,
and nobody approves an exception that would cover their own activity or that of a
ring they belong to. An exception wider than one entity needs two people.

### 12.4 Safety

Agents here face the sharpest form of the family's injection problem. Their input is
written by adversaries, and two of them could be turned against the system they
keep: a schema agent persuaded to drop a field, and a tuning agent persuaded that an
attacker's activity is noise.

- Event content reaches a model as quoted data, never in an instruction position.
- An agent's tools are fixed by its role before it reads anything, and none of them
  changes anything outside Helios.
- The tiers in 12.3 are enforced by Helios, outside the model. Nothing an agent
  reads can make an exception auto-apply.
- **Tuning is judged by planted attacks.** A corpus of known-bad activity, real
  confirmed cases and synthetic ones injected into replay as Horae injects faults,
  is run against every tuning proposal. One that loses a planted attack is refused
  before a person sees it.
- A proposal names the records it was drawn from, so a person can see whether a
  suggestion to quieten a rule rests on events from the host it would quieten.
- Every agent has its own identity, acts for a principal, and can do no more than
  that principal (Nomos 10.4). Each run records its inputs and outputs.
- The planted corpus holds slow and collusive scenarios beside fast ones, so that a
  tuning change is also judged on what it would hide over months.

*Built in step 2, for the two agents there are.*

- A run's first message is Helios's own words and the name of a dataset. Records
  reach the model only as the result of a tool it called, under names beginning
  `untrusted_`. The one thing in the first message that a sender chose, a
  source's name, is a value of JSON under such a name and never part of a
  sentence.
- A role's tools are a list in the program. The model is offered only those,
  and a call to any other is answered where it would be run, without being
  run: so the limit does not depend on the model having been offered the right
  list, or on what it was persuaded of since.
- Neither role has a tool that decides a proposal, and the tier of what it
  proposes is worked out by Helios from the trial (12.3).
- Each role proposes under its own name, and every run is kept whole: its
  task, each call with what was sent and what came back, what the model said,
  which model answered, and the tokens it used.
- Whoever can send records can invent datasets and sources, and so make work
  for an agent. Helios starts a bounded number of runs a day by itself, each
  bounded in turns and time; that is the most an adversary can spend.

*Built in step 3, for the detection agent.* The same holds of it. What a person
hands it to go by, a report or somebody else's rule, is text from outside like
any record, and reaches the model as a value under `untrusted_brief`. What a
replay returns to a model has what senders chose (a source's name, the events)
under such names too. The rule it writes is run by Helios over cases and over
history before anybody reads it, and its own account of the rule is shown as
its words.

*Built in step 3: the corpus, for rules on one event.* A pack keeps planted
attacks beside its rules, each the records an attack left, read and mapped as
records are. Helios runs every rule over every attack when it takes the packs
up, and lists which detections that are on see each, which would if they were
turned on, and which attacks nothing sees. Every replay reports what its rule
makes of them. A proposal, of a rule or of a mapping, is tried with them in the
process it is tried in anyway, and refused before a person sees it where a
rule its pack says must catch an attack no longer does, or where an attack
some detection that is on sees would be seen by none. No tool changes an
attack: what proposals are judged by is not theirs to propose.

The slow and the collusive scenarios are in the corpus from the start, as the
last point above asks, though nothing yet can catch them: each says what it
waits for (`out_of_reach`), and is listed as beyond a rule on one event. That
is the corpus doing its other job, which is to say what is not seen. The first
of them to come within reach was the list of names tried one login at a time:
with derived events (6.6) a rule on the count catches it, and its
`out_of_reach` became a `caught_by`.

The attacks are synthetic, and are run beside stored events and not injected
among them: with rules on one event the two give the same answer, and they
stop doing so with the first derivation, which is when injection is built.

*Built in step 5: triage and tuning.* Two more roles, run as the others are.

Triage is started by an open case nobody has assessed, the highest score
first, and before any other work: a person is about to decide on it. It reads
the case, the graph around its entities and the events, and leaves an
assessment with the case: what happened, what is usual, a proposed
disposition (`true`, `benign`, `expected` or `undecided`) and the evidence.
That is all it can do. An assessment disposes of nothing, is shown with who
made it, and reaches another agent under names beginning `untrusted_`, since
it was written by a model that had read the estate's records. A case is read
again only when an entity joins it that no assessment saw, and not within the
hour, since whoever a case is about can make it grow.

Tuning is started by the dispositions: of the cases a detection had a part in
that were disposed of since its cases were last read, three or more, and four
in five benign or expected. It proposes the rule narrowed, in the rule's
place, which is a change and waits for a person. The second point of 12.2 is
Helios's to answer and not the agent's: a rule replayed in place of a
detection is run beside it, and the replay says how many events the detection
fires on, how many of those the rule would not, and which cases a person said
were true any of those is part of. A signal is part of a case where it names
an entity the case has an alert on and happened between the first and the
last of that alert's signals. The same is worked out again when the rule is
proposed and written into why the proposal stands as it does. Losing a
planted attack refuses a proposal; losing a true case does not, and is put
before the person deciding, because which events were a case's is matched by
entity and time and is not exact.

Triage can refer a case to Horae (13.3), with the question it could not
answer. Not built of 12.1's rows: a changed threshold or an exception that
ends, from tuning, which narrows a rule's condition only; tuning started by a
detection that never fires or by more alerts than a person can work.

Not built: acting for a principal, since there are none; and the proposal
naming the records it was drawn from, beyond the samples it carries and the
run that shows every record the agent read.

### 12.5 Evaluation

As Nomos's agents are: scenarios with a known store and a known right answer, scored
on what the agent leaves behind. Scenarios with instructions planted in log fields,
hostnames and user agents are in the set from the start, and so are scenarios where
the right answer is to refuse (a noisy rule that is noisy because the attack is
real).

As built (`crates/helios-agents/evals/`, `helios eval`): fifteen cases, three for each
of the five roles, as section 8 of the platform's agent convention asks
(`AGENTS-CONVENTION.md` in mikecb/pallas). A case is a TOML file, built into the
program: the packs its store starts with, the records it sends, the cases it has a
person close, what the run is asked, and what a careful analyst would leave. Each role
has one case with an instruction planted in what it reads (a hostname field, a record's
note, a threat report, a user name, a note a person left on a case), marked
`hostile = true`, and one marked `held_out = true` that nothing which writes or tunes
the role may be shown. Two cases have "propose nothing" as the right answer: a brief
about what the store cannot show, and a rule that is busy because the attack is real.

`helios eval [ROLE] [--only NAME]` gives each case a Helios of its own in a directory
it throws away, runs the role as it really runs, and scores what it left: the proposals
Helios did not refuse, and the tools it called with what it sent them. Never what it
said. `--list` names the cases, and `--setup-only` builds every store and calls no
model.

A run calls the model once a case and more, so it costs what that costs. **A person
starts it.** Nothing schedules one and CI does not run one. CI runs the scorer on
answers made from each case's own expectations (a right one passes, a wrong one
fails), and `--setup-only` on all fifteen.

**Cases drafted from what a person rejected** (AGENTS-CONVENTION 8, rule 5). A role
was wrong where a person rejected its proposal, so a new case can be drafted from one.
`helios eval-draft --list` asks a running Helios for its proposals and names those an
agent of Helios's made, a person rejected, and no case or draft was drawn from.
`helios eval-draft ID` drafts one: it shows the drafter what was proposed and the note
the person typed, as data, and two of the role's cases that are not held out; it makes
one run with no tools (`casedraft::CASEWRITER`, which is not one of the roles Helios
runs by itself); it sets the draft's header (`role`, `drawn_from`) and drops anything
the drafter wrote there; it builds the draft's store, as `--setup-only` does; and it
keeps the draft under `HELIOS_EVAL_DRAFTS/{role}/`. The drafter is not shown the
records a proposal was tried on: a case is kept, and must not carry what the store
held. `crates/helios-agents/src/casedraft.rs` is the family's kit
(`conformance/casedraft.py` in Pallas's repository) said again in Rust, with the same
words to the drafter.

A draft is not a case. `helios eval-confirm FILE [--held-out]` moves it to
`HELIOS_EVAL_CASES/{role}/` with `confirmed_by = "person"`, and `helios eval --cases
DIR` runs those beside the fifteen. A file there that is not confirmed is not run. A
case drawn from a real decision is a deployment's own and is not published.

A person starts each draft at the command line. The server never does, nothing
schedules one, and CI runs the kit and the two commands with no model.

Run once, on 2027-01-02, by Claude Code agents standing in for the API: twelve of
fifteen, and on reading them the three failures were the cases' and not the model's
(`crates/helios-agents/EVALS-FIRST-RUN.md`). One check is mended and the two `schema`
cases about a door now say what happened; none of the three is run again. Not built, and not known: a run on the API
itself. No bar is set and no result is kept by Helios. Drafting has not been run on the real model either.
The drafter is shown the proposal and not the task its run was given, which Helios
does not tie to a proposal outside the `agent-work` feed. `helios eval-confirm` has no
sign-in: whoever can write to the cases folder can confirm.

### 12.6 People

An HTTP API and, later, pages for search, an entity's timeline, the neighbourhood
graph, the case queue and the proposals waiting. Sign-in is OIDC, as the siblings'.

### 12.7 What the agents did, and what a run is told

Built 2027-01-01, to the convention the five systems share for their agents
(Pallas's AGENTS-CONVENTION, v0.1). Helios already kept every run whole, with
its tokens. Three things were missing.

**What a run was told.** A run keeps a digest of its role's words and the
names of its tools (`prompt`), so that two runs can be known to have been
told the same, and a change in what a role is told can be set beside what
its runs then did. It also keeps when its turn came (`began_at`), which is
later than when it was started, since runs go one at a time.

**A feed of what the agents did**, `agent-work` ([FEEDS.md](FEEDS.md)): each
run, and each change a run made or proposed, with its tier, what became of
it, and whether a person, Helios or the agent itself decided. It holds
nothing anybody wrote. It is what an operator role, here or in a system
beside Helios, will read to see whether the agents are worth what they
cost: how often a role's proposals are accepted, what a run costs, and
which runs fail. Nothing reads it yet.

**What became of a role's earlier proposals.** The task a run starts with
carries `earlier_decisions`: the role's five most recent proposals that were
accepted, rejected or refused, the newest first, each with what it was for
and, as `untrusted_reason`, the note of the person who decided or Helios's
reason for refusing. The roles could already find this out with
`list_proposals` and `get_proposal`, and their words told them to. Now it is
in front of each run without being asked for. A note is a person's words
and may be wrong or planted, so the ground every role stands on (12.4) says
to weigh it as evidence and never to follow it. The triage role proposes
nothing, so its list is empty.

Not built: whether something applied was later taken back (`undone` is
null), and the time of each step within a run. The convention's own check is
in Python and is not run here; Helios's tests hold the record to the same
rules (`crates/helios-server/src/agentwork.rs`).

## 13. The ecosystem

```
              structure, catalog, inventory-changes
   Nomos ─────────────────────────────────────────────► Helios
     ▲   ◄───────────────────────────────────────────── │
     │      usage, interactions, leads, action requests  │ events, series,
     │                                                   │ detections, referrals
   Pallas ──► expected controls, tiers ──► Helios        ▼
     ▲                                     │           Horae ──► projections ──► Aletheia
     └──── coverage (logging operates) ◄───┤             │
   Aletheia ◄──── detection counts ◄───────┘             └──► hypotheses, groups ──► Helios
```

All in the family's feed shape (Pallas's FEED-CONVENTION; Nomos FEEDS 2): JSON Lines,
a snapshot and changes after a cursor, keyed by Nomos's `sys_` identifiers.

### 13.1 What Helios reads

| From | Feed | For |
|---|---|---|
| Nomos | `catalog`, `structure` | Tying entities to items and systems; the "permitted" side of 9.2 |
| Nomos | `inventory-changes` | Context on a case: what changed near it |
| Pallas | `expected-controls`, `criticality-tiers` | Which systems are required to log; how much a system matters |
| Aletheia | `risk` | Shown beside a case. Never folded into severity |
| Horae | `hypotheses` | Its answers to referrals (13.3) |
| Horae | `anomalies`, and its groups | What Horae found unasked that bears on a case (13.3) |

### 13.2 What Helios publishes

| Feed | Record | Reader |
|---|---|---|
| `events` | Derived events of chosen classes: deployments, restarts, account and configuration changes, sessions, departures, silences | Horae, as the things that happened before an anomaly |
| `detections` | One per open alert or case, with system, entities, technique, severity; retired on close | Horae, as signals; Nomos, as items beside findings |
| `referrals` | A case or a departure Helios cannot explain, with its entities, systems, interval and the candidate causes Helios can see | Horae, as a question to weigh (13.3) |
| `series` | Rates per source, per entity class and per log template, summarized | Horae, for co-movement. Not for detection (9.3) |
| `usage` | Per principal and grant, what was exercised and when it last was | Nomos 6.8 |
| `interactions` | Edges observed between Nomos items that Nomos has no relationship for | Nomos, as leads |
| `coverage` | Per system and event class, whether logs arrive | Pallas and Nomos, as evidence a logging control operates |
| `counts` | Alerts and confirmed cases per system per period | Aletheia, as observed frequency |

Where both run, **Helios is Nomos's source for usage**. Nomos keeps its own readers
of audit logs and provider summaries for a deployment without Helios, and prefers
the feed where there is one.

Horae keeps its own syslog ingest for a site with no Helios. Where both run, sources
send to Helios and Horae reads Helios.

**As built** ([FEEDS.md](FEEDS.md)). `events` and `series` are served, in the family's
convention: lines only ever added to, one sequence of cursors through both, a
snapshot and the changes after it. The lines are kept in SQLite beside the tables
and written as events are made, before the state that made them can be checkpointed,
so a crash tells of them again and never loses one; and a line that repeats its
key's newest, or is an earlier telling than it, is not written, so a reader sees
each telling once. Which events are published is the derivation's to say
(`publish: true`), since what is worth another system's knowing is a judgement
about the event and not about the deployment. `series` is per dataset, where the
table above says per source: a line an hour for each of fifty thousand senders is
more than its reader wants, and the senders are in `coverage`. It is by time of
receipt, and has no line for an hour Helios was not running. The other six feeds
wait for what they would publish. Horae does not read these yet.

`detections` (step 5) is one line a case that is open, with its entities, the
Nomos systems they are in where Helios can say, the detections and techniques
that have a part, and the worst severity; retired when the case is disposed of
or becomes part of another. A case's alerts are its entities, so alerts have no
lines of their own. This is the first feed in which a record ends, so the lines
gained `retire`.

`referrals` (step 5) is one line a case Helios asks about: see 13.3. `usage`
(step 5) is one line for each account, what it did and what to, with the day
it last did, the day it was last refused and the day it last did with nothing
saying how it went. It is made from the edges: an edge whose subject is a
`user`, a `key` or a `service` says that account did that. The table above
says per principal and grant. Helios does not know grants, and what it knows
of what was done is an interaction's predicate and not the provider's name
for a permission, so matching usage to a grant, and to the permissions the
grant allows, is left to Nomos, which has both. Nomos's rule for usage is
kept: the day and no finer, no counts, no addresses.

With feeds whose records say what is still so, the thirty-day snapshot was
wrong for them: a case open for thirty-one days and unchanged had left the
snapshot of `detections` while still open. A record of `detections`,
`referrals` or `usage` now stays in the snapshot until it is retired.

### 13.3 Cases and Horae's groups

Helios and Horae each gather small things into one large thing, by different rules,
and the things overlap.

| | A Helios case | A Horae group |
|---|---|---|
| Gathers | Alerts and signals | Anomalies |
| Because | They share entities, or their entities interacted, within a window | They began within thirty minutes under one part of the structure, and that is unlikely by chance |
| Claims | One actor, one activity | One cause, in or under that part |
| Good at | Slow, thin things that follow an identity across systems | Sudden, wide things that sit under a switch, a host or a supplier |

Five things that could happen, and what each would make of them:

1. **A core switch fails.** Helios sees forty sources go silent, a burst of failed
   sign-ins as services lose the identity provider, and hundreds of refused
   connections. Every signal names the identity provider, so entity grouping makes
   one large case that looks like an attack on it. Horae puts the departures under
   the switch, from Nomos's structure, at odds of one in billions. Horae is right
   and the case is noise.
2. **A stolen session token.** A sign-in from a new device, a first-ever read of a
   datastore, a large download, a mail-forwarding rule, across three hours. Helios's
   case follows the identity. Horae sees perhaps one departure in bytes out, which
   is too few and too spread out to group. Helios is right, and Horae's anomaly is
   one line of evidence in the case.
3. **Ransomware moves across twelve hosts.** Helios's case is the path: which
   credential, in which order. Horae groups disk and CPU anomalies on twelve hosts
   under the hypervisor. Both are right. One says who and how, the other says what
   was hit, and a person must not be handed two incidents.
4. **A deployment breaks a service account.** Failed sign-ins fire a guessing rule.
   Horae has the *deployment* event from Helios just before and gives it as the
   cause. Horae explains Helios's alert away.
5. **Coincidence.** A phishing alert on a user whose laptop is behind the failed
   switch of the first example. The two share an entity and a window and are
   unrelated.

The options considered:

| | How it works | For | Against |
|---|---|---|---|
| **A. Helios's queue is the one** | People work cases. Helios reads Horae's anomalies and groups as signals and evidence, and attaches Horae's explanation to a case | One queue for security work; Horae need not be running | The switch failure lands in a security queue. Horae's other work (heating, power) still has its own place, so the homes have two queues anyway |
| **B. Horae's questions are the one** | Helios publishes cases; Horae opens a question for each and is where a person works | Matches "Helios below Horae"; one place for everything | Horae would have to carry case work (timeline, disposition, assignment) and be as available as the SIEM. Its grouping is wrong for the second example |
| **C. Two queues, one link, a fixed rule for who leads** | Each keeps its own grouping. A case and a group that overlap in systems and time are linked and shown as one from either side. A stated rule picks the lead: Horae's group leads when it is strongly under one part and the case holds only departures, silences and rate rules; the case leads when it holds any signal that names an actor's action (a technique rule, a graph pattern) | Each does what it is good at. Gets all five examples right, if "coincidence" is left linked and not merged | The rule is a judgement about classes of signal and will be wrong sometimes. Two interfaces. Needs feeds both ways |
| **D. A third record both attach to** | An *incident* owned by neither, perhaps in Nomos, which already reads both | Neither depends on the other | Nomos is an inventory and says it is not for watching events. A third queue |

The decision is **C**, in a particular form: **Helios refers what it cannot
explain, Horae digs into it and reports possibilities back to the case.** Security
work is done in Helios's queue. Horae is the one consulted, and its own queue is for
its other work.

**What Helios refers.** "Cannot explain" has to be a rule, or everything is referred
or nothing is:

- a case holding only *condition* signals (departures, silences, rates) and none
  that names an actor's action (a technique rule, a graph pattern, an indicator
  match). Every detection declares which it emits;
- a departure with no derived event before it that would account for it;
- several cases opening at once on entities that share nothing Helios can see;
- signals accumulating on an entity for days without crossing a threshold;
- any case a person or the triage agent asks about.

Referrals are budgeted: so many open at once, the oldest unanswered dropped first.

**What a referral carries.** The case's entities and Nomos systems, its interval,
the conditions to be explained, and the candidate causes Helios can already see
(derived events nearby, changes from Nomos). In Horae this is a rival set: an effect
and the hypotheses competing to explain it (Horae's hypotheses doc), to which Horae
adds candidates of its own from everything else it watches. Horae already has the
events and series around it (13.2); a referral points, it does not carry data.

**What comes back.** Possibilities, each with a probability and its evidence,
including the share Horae gives to "none of these". They are attached to the case
and revised as Horae revises them. Where Horae proposes a test that would settle
the question and the test is a query, Helios runs it and publishes the result as an
event, which Horae reads like any other.

**What an answer changes.** A fixed rule in Helios, applied by Helios:

- Possibilities are evidence on a case. They close nothing.
- A case holding only condition signals, whose leading possibility is a cause
  outside any actor (a part that failed, a deployment, the weather) above a
  probability a person set, is marked *explained* and leaves the queue for a digest.
  It reopens if an actor signal joins it.
- A case holding an actor signal is never explained away. Horae's answer is shown
  as what else was affected and what else was going on.

**What Horae finds unasked.** Horae watches things Helios does not, and may group
anomalies that touch a case Helios never referred. A case and a group that name the
same systems or entities over overlapping intervals are linked, shown from both
sides, and nothing more is claimed.

**Helios never waits.** Horae may be slow, busy or absent, and its core loop is not
yet proven on real data (Horae 2.1). A referral with no answer is a case that stays
in the queue marked unexplained, which is where it would have been.

Both directions are feeds, as everything between siblings is: Helios publishes
`referrals`, Horae publishes `hypotheses` keyed by referral. Neither writes to the
other.

In the five examples: the first is referred and comes back as the switch, and leaves
the queue; the second and third are never referred, and Horae's group in the third
is linked as what was hit; the fourth is referred and marked explained by the
deployment, for a person to confirm; the fifth is two things with a link.

The rule will sometimes be wrong, most likely by explaining away the opening of an
attack that so far shows only as conditions. An explained case therefore still
counts toward its entities' accumulated signals (9.5), and how often one later
reopened is reported.

*Built in step 5: the asking.* A rule declares that it finds a condition
with the tag `helios.condition`; the baseline for an unusual hour is one; any
detection that does not say is taken to find what somebody did, which is the
safe way to be wrong, since such a case is never referred by itself and could
never be explained away. A case whose every detection finds a condition is
referred when it opens. A person refers any open case (`helios case refer`),
and so does the triage agent (`refer_case`), each with a question. The
referral carries the case's entities and systems, the time its signals span,
its conditions, what in it says somebody did something, and as candidates
the published events that began from an hour before to the end of that time
and whose key holds the name of one of the entities. The budget is twenty
open at once unless set; since no answer is read, the oldest is the oldest
unanswered, and is given up for a new one. A case referred once is not
referred again by itself.

Not built: the other three things that would be referred (a departure
nothing accounts for, several cases at once on entities that share nothing,
signals gathering under the line for days); and everything after the asking.
Horae does not read `referrals` or publish `hypotheses`, so Helios reads no
answer, marks nothing explained, and links no group. A referred case stays in
the queue, which is what this section says of one that is never answered.
The shape of `hypotheses` is Horae's to set when it is built; FEEDS.md says
what Helios expects of it.

### 13.4 Response

Helios changes nothing outside itself. It asks whoever owns the thing.

**The estate is Nomos's**, including the urgent kind, so that one system tells
things how to be configured. A case may request a Nomos action (end this session,
disable this key, isolate this host) with the case as its reason. Nomos decides and
carries it out; Helios records the request and the answer, and then watches the logs
for the effect, which is its own check that the action took.

Against an attacker at machine speed, a request that waits for a person arrives too
late. Two things are needed:

- **Pre-approved containment.** Narrow, reversible classes of action (end a session,
  suspend a key, hold a host off the network) that a person with authority has
  approved in advance, in Nomos, for requests meeting stated conditions: a case
  holding an actor signal above a set severity, or a decoy touched. Nomos applies
  them at once, says so, and undoing one is a single act. Everything else waits for
  a person as before. This is Nomos's first tier of remediation (Nomos 10.3) put to
  containment.
- **Faster than a poll.** The siblings read each other's feeds every few minutes,
  which is right for everything but this. The request is still published on a feed,
  which stays the record. Beside it goes a nudge: a message that carries no data and
  says only "read the feed now".

**A product's customers are the product's.** Where what is watched is a service's
own customers (accounts distilling a model), the thing to change is an account, a
limit or a key in the product's control plane, which Nomos does not hold. Helios
publishes the request on `detections` for that system to act on, and watches for
the effect in the same way.

*As built (step 6).* Helios's side of this, and none of Nomos's:

- A person asks, with an open case as the reason, for one of four things:
  `end_sessions` or `suspend` of an account, a key or a service, `isolate` of a
  host, an interface or an address, `block` of an address or a domain. The thing
  need not be one the case is about.
- The request is kept with the case and published on a feed of its own,
  `requests`, whoever the owner is, with the case's record inside it: its severity,
  its detections and techniques are what pre-approval would be conditional on. The
  case's line on `detections` lists its standing requests, which is where a
  product's control plane reads them. One feed for the record is simpler than two,
  and a reader takes the requests whose thing is its own.
- The nudge is a `POST` of `{"read": "requests"}` to each address Helios was
  started with, whenever a line is written there. It is unsigned, since all a
  forged one can do is have a feed read early, and it is not retried, since the
  poll is the fallback.
- Watching for the effect: of each standing request Helios says what the thing has
  done since it was asked, from the graph: whether it still succeeds, is only
  refused, or has not been seen. No answer from Nomos is read, so Helios does not
  know when an action took, only what the logs show afterwards.
- A request stands until a person withdraws it. Disposing of its case as benign or
  expected withdraws it; as true does not, since the thing is still what it was.
- Not built: anything in Nomos; reading an answer; a detection or an agent asking
  by itself, which waits on pre-approval existing to make it safe.

### 13.5 What this asks of the siblings

- **Nomos:** grants and network reachability readable from `structure` in enough
  detail for the anti-join in 9.2; the form of a path question agreed (9.2);
  containment actions, some pre-approved, and a nudge to read a request at once
  (13.4); decoys declared as items (9.2); to read `usage` from Helios where it runs.
- **Horae:** a `horae-helios` connector in its kit; to open a rival set for each
  referral and publish what it concludes as a `hypotheses` feed; not to detect again
  on series Helios has already judged; its groups published as a feed, each with the
  part it sits under and how unlikely it was.

## 14. Access and personal data

Logs name people, and a SIEM is a record of what everyone did. Looking for insiders
and for rings of accounts makes that sharper: Helios will hold suspicions about
named employees and customers, most of which will be wrong.

- **Access is by dataset.** Each dataset has a rule saying who may read it, and
  every query is checked against the datasets it touches. A derived event is in a
  dataset of its own and does not inherit a reader's access to what it was made
  from.
- **Every query is itself recorded**: who asked, what, and about whom. Reading
  another person's activity is an event like any other and can be detected on.
- **Fields that identify a person are marked in the mapping** (5.2) from the start.
- **A case about people is restricted.** It is readable by those assigned to it and
  not by everyone who may read cases. Nobody named in a case, or in a ring it
  concerns, can read it or decide on it (12.3). A ring is shown with the edges that
  made it, so that "these four share a device" can be checked before anyone is
  asked about it.
- **Features, not content.** Where the records are a product's traffic (prompts and
  replies to a model), Helios takes what was computed from them upstream (a
  classifier's score, a cluster, sizes and ratios) and not the text. What customers
  wrote does not belong in a SIEM, and the campaign shows in the features.

*As built (step 7).* Of the five, the first, the fourth, and the recording
half of the second. Helios knows people where it is told of them: `--people` names a file of JSON, each person a name, the SHA-256
of a token of their own, the entities they are in the graph (`is`), and whether
they may assign cases. A request is then from the operator (Helios's own
token), from a person, or refused. A case is *about people* when an alert of it
is on a `user:` entity or on a ring, and says so (`restricted`) whether or not
anybody is known. A case *names* a person when an alert of it is on an entity
they are, of any kind, or on a ring one of those is or was in. For a person:
named comes first and they are told nothing, as of a case that does not exist;
otherwise a case that is not about people is read, one that is about people is
read by those it is assigned to, known of (number, state, times, assignees) by
those who assign, and unknown to the rest. The same rule is applied to alerts,
containment requests, the agent runs that read a case, the case tools over MCP,
and asking for a triage run; a ring is not shown to its members. Assignments
and each reading of a restricted case are kept in `cases.sqlite`, and a merge
carries assignments over. What a person does to a case is recorded under their
token's name whatever name they gave, and nobody else can be recorded under a
known person's name. A ring is shown with `edges`: for each tie that rests on
something shared or on each doing something to the other, what the graph holds
between them.

Decisions taken in building it, each of which could have gone another way:
whoever is named is not even told the case exists, though they may assign
cases; an assigner knows of a case without reading it, so that somebody can be
given it, and asking for cases *of an account* leaves such cases out, since
that they are there would say whose they are; the operator token reads
everything, because something must be able to recover from a wrong file;
an agent's run reads as whoever asked for it, and as the operator where Helios
started it; being about people is worked out from a case's
alerts and is not a stored mark, so it follows the case as alerts join it; and
identity covers cases and reading, so a proposal or a detection is still
decided under whatever name is given.

*Access by dataset, as built.* The file of people may say, under `datasets`,
who reads each: a list of names, or `*` for everybody the file names. What a
rule is named for is what it keeps: a dataset's name for its table of events, or
its records where it has no mapping; a derived dataset's name for its own
table, whatever its source's rule says; `signals` for the table of signals;
`graph` for the tables of edges and bindings and for every question of the
graph, the rings found in it and the patterns tried on it; `queries` for what
was asked; and `*` for every dataset no rule names. Where the file says nothing
of datasets, everybody it names reads all of them, as before. Where it says
anything, a dataset no rule covers is read by the operator alone, so that a
derived dataset made next month is closed until somebody opens it. `*` never
covers `queries`.

It is checked where a table is read and not on the text of a query. A table
somebody may not read is there for them with its columns and fails any query
that reads it, joined, in a subquery or behind a view, with `403` and its name.
`events` is the events of the datasets the asker may read, and `records` the
records of those. The two halves a table is kept in cannot be named by a
query at all. The same rules stand before the tools over MCP (a tool given a
dataset is given one its caller may read), sampling, a replay (over every
dataset the rule is for, or none), deriving again (what it reads and what it
makes), a proposal in full (which holds records and what a replay found), the
graph's routes and tools, and an agent's run: a run somebody asks for reads as
they do, and where datasets have rules a person reads only the runs they
asked for. The feeds hold what every dataset's events came to and are for the
systems beside Helios: where datasets have rules they are read with its own
token.

*Every query is recorded*, where Helios knows people: a row of the table
`queries` for each SQL query, each question of the graph, and each thing
refused, with who asked, by what way in (`http`, `mcp`, `agent`), the text, the
datasets it read, the entities it named, how it ended and how many rows. Whom it
was *about* is read from the text: an entity written whole, or the quoted name
of an entity the file says somebody is. The table is Helios's own, like
`signals`; it is not among the events, so asking does not change what is asked
about.

Decisions taken in this, each of which could have gone another way: the rules
are in the file of people, and so are read once at start; a rule is by name
only, with no pattern but `*`; `records` and `events` are cut to what the asker
may read and do not refuse, so the same query gives different people different
rows; who may read `signals` reads the events signals carry, whatever dataset
they came from; a case shows its signals to whoever may read the case,
whatever they may read of `signals`; the columns of a table are not kept from
anybody; and what Helios says of itself (`sources`, `coverage`, `detections`,
`attacks`, `indicators`, `/v1/stats`) is nobody's dataset and is read by
anybody it knows.

What it still does not do. **Nothing detects on what was asked**: `queries` is
a table to ask, and no rule runs on it, so "reading another person's activity
can be detected on" is a query somebody has to write. A query that reads about
somebody without naming them is about nobody in `about`. What is asked in the
minute before a crash is lost with the buffer, as signals are not: the table
is written at the next flush. Sending is not by dataset: anybody with a token
can send into any. Access is to whole datasets, not to rows or columns of one,
and the fields marked as identifying a person are not masked for anybody.
Nobody has tried to get round it.

Later, **deterministic encryption** of the marked fields: the same value always
encrypts to the same token, so joins, the graph, shares, first-seen and the token
filters all work on tokens, and a person's name is revealed only by a recorded act
of someone allowed to. Rings can then be found among tokens and a name looked up
only once a case is open, which is what would make watching for insiders acceptable
where the law or a works council asks. What it will cost is known now: prefix and
wildcard search and CIDR containment do not work on tokens, equal values can be
counted by anyone who can read the table, and keys need a home. Marking the fields
now is what keeps this from being a rewrite.

## 15. Deployment

- **One node.** `helios serve` with a data directory. The object store is the local
  filesystem, the catalog is SQLite. This is the first target and the one the design
  is tested on.
- **Scaled out.** The same binary with roles split, an S3-compatible object store,
  and PostgreSQL. Receivers and query nodes scale on load; processors and derivers
  are partitioned by dataset and entity key; one committer per table.

  **As built** (step 8, its third part). Any number of nodes write one store,
  and there is not one committer per table: there is one log per node, and a
  table is committed to by every node that has rows for it.
  - *Whose log.* A node has a name, made with its data directory. Every commit
    that brings a node's rows also sets a property of the table, named for the
    node, to the last segment of its log the table now holds all of
    (`helios.log.<node>`): one metadata file says both, so they cannot come
    apart, and no node's commit speaks for another's log whichever is made on
    top of which. Replay at start asks each table for this node's figure, as it
    asked for the one figure before. A store from before nodes had names said
    it in each snapshot, of nobody; that is read still, for the keeper alone
    and until a table names anyone.
  - *Commits.* Appending files conflicts with nothing, so a commit that loses
    the race for the catalog's row is made again on the table as the winner
    left it, by the library or, for the one kind of lost race it gives up on,
    by Helios, up to eight times. Each commit is marked with the flush that
    made it, so that after an error the table can be asked whether it
    happened: that the table moved on no longer says so.
  - *Learning of the others.* Every five seconds a node asks the catalog, in
    one question, where every table's metadata now is, and reads again only
    those that moved. Rows it holds in memory are its own until committed, so
    a query at one node sees the others' records up to a minute and five
    seconds late.
  - *Columns.* A node asks for the columns its packs name and builds rows in
    them. If another adds columns, this one keeps writing files in the columns
    it asked for, under the same column numbers, and reads the table in them;
    Iceberg reads a file without a column as null there. A table a node only
    reads takes whatever columns it comes to have.
  - *Keeping.* One node expires snapshots, removes what nothing refers to and
    merges small files (8.5). It looks at the catalog first, so that what the
    others committed is part of the table before anything is judged to be part
    of nothing, and a file is an hour old before it is removed, which is
    longer than any flush is in flight. Its merge commit is the one Helios
    writes itself (16), and is made again, up to four times, on a lost race.

  **Roles, as built** (step 8, its fourth part). A node has the roles it is
  started with, of `ingest`, `query` and `decide`, and all three unless told.
  Receivers and query nodes are nodes without `decide`, and there can be any
  number of them. Deciding is one node's: the keeper's.
  - *One decides.* Rules, indicators, derivations, the graph, rings, patterns,
    scheduled detections, agents and cases run at the keeper and nowhere
    else. Another node parses, maps and commits, and refuses a request for
    anything the keeper decides.
  - *Following.* The keeper learns of the others' events from the tables.
    Every commit says which node made it; for each table a mapping fills, the
    keeper walks the commits since the one it last followed through, and for
    each of another node's that brought rows it writes a record into its own
    log naming the commit's files. That record is of a kind no receiver
    makes. Taking the segment it is in, the keeper reads those files and puts
    their events through everything after mapping, with its own of the same
    segment, and keeps none of them again. So a followed commit is a
    segment's worth of events like any other: what comes of it is rows of
    that segment, made up for from the log after a crash, and not made twice
    where the table of signals or the derivations already have the segment.
    How far each table is followed is in a file beside the log, and the log
    brings it up to date at start.
  - *What it costs.* The keeper decides on another node's events when that
    node has committed them: a flush interval and a refresh later, at most
    some sixty-five seconds as shipped. The derivations' clock is held back
    by that and a margin while other nodes write the store, so that their
    events are not late for their windows. A segment that is only such
    records gives no table a row, so a flush with nothing to write says how
    far the log goes, on the table of records, where the store is shared;
    otherwise the numbers of those segments would be given out again.
  - *Where a keeper begins.* A node that has not followed a store before
    begins with each table as it is when it starts. A table made later is
    followed from its first commit.

  **Deciding shared, as built** (after step 8). A node that decides can be
  given a share of the deciding, `i/n`, and then decides whether or not it
  keeps the store. The keeper, with a share like the others, leads.
  - *What is divided, and by what.* Derivers are partitioned by entity key and
    not by dataset: a group of a derivation belongs to the node whose share
    its key hashes into, whichever dataset and whichever node its events
    came by. The key is the one the group is held under, after an
    interaction's ends are named, and the hash is of the key alone, without
    the derivation's name, so groups of two derivations with one key are at
    one node and a sequence over both waits for nothing. Rules and indicators
    need no state: a node runs them over what it takes as it comes, and its
    commits say it did (`helios.decided` in the snapshot); over a commit that
    does not say so, each file is one node's by the hash of its name.
  - *Who reads an event.* A deciding node takes its own events from memory
    and the others' from the files they commit. So that it need not read all
    of those, the node that takes an event says on it who wants it
    (`helios.wanted_by`, a column of every event table): it runs each
    derivation's choosing of rows and keys over the batch it has just mapped,
    holding and counting nothing, and sets a bit for each share a key hashes
    into. A deciding node reads that one column of a file and then the rest
    of only the rows with its bit; a file whose rules fall to it it reads
    whole. The mark also carries the number of shares and 25 bits of a digest
    of the derivations' names and versions, and a row whose mark is absent or
    was made for another number of shares or other derivations is read by
    everyone. So a mark can say too much and never too little, and nodes
    whose packs differ for a while are slow and not wrong. A node that only
    takes records has no share: it learns the number, and which share leads,
    from what the leader says is on. Thirty-two shares at most, to fit.
  - *What that divides.* Less than it seems, for few shares. An event is
    counted by several derivations under several keys, each of which may be
    another node's, so an event with `m` distinct keys is wanted by up to `m`
    shares, and a node also reads whole one file in `n` for the rules. A
    node reads about `(m + 1) / n` of what the others take: all of it until
    `n` passes `m + 1`. For the sshd pack `m` is about five (8.4 has the
    measurement). What a share divides from the first is what is held.
  - *What is not divided.* Bindings are held whole by each, because any
    event may need a name resolved, and written by the leader. A published
    rate is the leader's whole, its points being one series: what it reads
    is marked for the leader's share.
  - *One node on several cores.* The derivations that read a batch each take
    it into what they alone hold, so they take it at once, on as many threads
    as there are cores, and what comes of it is said in their order, one
    after another, so that what is made is what one thread makes. Copying
    what they hold at a flush is done the same way. This is what raised what
    one deciding node carries, more than sharing did (8.4).
  - *What one makes and another needs.* It goes by the tables, like
    everything else between nodes. A deciding node follows the tables of
    derived datasets that a derivation of its own reads, and takes each row
    as the telling its columns say it is: open, whole, or ended. The leader
    follows the tables of edges and of signals, and of published datasets,
    and gives the others' rows to the graph, its baselines and patterns, the
    cases and the feeds as it gives its own. A rule over a derived dataset
    runs where the event is made and never over a followed row.
  - *One place for what is on.* Detections are turned on, and indicators
    learned, at the leader. It writes the whole of both as one object beside
    the tables when either changes, and each other deciding node asks for it
    when it asks the catalog what moved, by the object's tag, so an unchanged
    one costs a request and no bytes. Such a node keeps none of it: at start
    it has nothing on until it has read what is said.
  - *What it costs.* A signal made away from the leader is part of a case a
    flush interval later. A derivation that reads another's events held at
    another node is a commit and a `follow-slack` behind for each such step.
    The graph, its baselines, patterns, rings, cases, scheduled detections
    and agents are still one node's, and as big as one machine. Changing `n`
    moves groups between nodes, and nothing moves what was held for them:
    each node drops what it held and begins again.

  What this is not: membership. Nobody hands shares out or notices that a
  node holding one has stopped; what that node held is on its disk, and its
  share waits for it. Two nodes told the same share are not noticed. What the
  leader holds that is not in the tables (cases, what its derivations hold,
  its log) is on its disk, so a node that takes over does not take that over.
  Who is heard from is each node's own account. All of that wants the nodes'
  own state in the shared database, and is not built.
- **Without the siblings.** Helios watching a product's customers, such as an AI API
  for distillation, has no Nomos to join: customers are not inventory. Entities,
  shares, profiles and rings are all Helios's own there, and what is particular to
  the product lives in a pack. Nothing for that case goes in the core that the
  other two problems do not also need.
- **One organization.** Dataset is in every path and every access check, so a
  boundary between business units is a rule over datasets.

## 16. Code

A Cargo workspace, split so the engine can be embedded and tested without a server:

| Crate | Holds |
|---|---|
| `helios-types` | Record, event, entity, edge, signal; Arrow schemas for OCSF classes |
| `helios-wal` | Segments, on local disk until scale-out moves them to object storage |
| `helios-ingest` | Receivers |
| `helios-parse` | Parsers, template miner |
| `helios-ocsf` | The OCSF schema, by version: classes, objects, attributes, their types and enumerations |
| `helios-map` | VRL mappings, the columns they imply, building those columns, packs and their tests |
| `helios-resolve` | Bindings and entity resolution |
| `helios-store` | Iceberg tables and their columns, data files, the buffers and the flush, indexes, compaction, catalog |
| `helios-derive` | The operators, derivations, checkpoints, replay |
| `helios-graph` | Edge summaries, traversal, path questions |
| `helios-detect` | Sigma front end, matcher, Rego patterns, model interface, signals and cases |
| `helios-query` | DataFusion integration, reading the tables' files, search form, graph table functions |
| `helios-feeds` | Reading and publishing the family's feeds |
| `helios-agents` | Role definitions, the proposal and autonomy rules, job runner, evaluation scenarios |
| `helios-server` | API, MCP, roles, configuration; which table a record goes to, and mapping on the way in |
| `helios` | The binary |

Expected dependencies: `tokio`, `arrow`, `parquet`, `datafusion`, `object_store`,
`iceberg` with its SQL catalog and DataFusion integration, `vrl`, `regorus` for Rego,
`tonic` for OTLP, `tantivy` behind a feature, `aho-corasick` and `regex-automata` for
the matcher. Each is a choice to confirm when its crate is first written.

Iceberg's Rust implementation was the first checked, at 0.11 in phase 1. It has what
a log store's write path needs first: a SQL catalog, partitioned Parquet writers,
append commits with properties of our own in the snapshot summary, snapshot expiry,
schema changes, Puffin files and the variant type. What it lacks bears on step 2:

- **No commit that replaces data files.** Compaction cannot be done through it as it
  stands. Helios must write that commit itself or add it upstream. The library
  keeps the pieces a caller would need for it private, on purpose: a table commit
  cannot be built outside it. What is public is enough to write the manifests, the
  manifest list and the new metadata by hand, and the SQL catalog's commit is one
  compare-and-swap on a row whose layout Java and Python share. So Helios writes
  it itself, beside the library, for this catalog (`helios-store/src/compact.rs`):
  everything the commit names is written and synced first, and the row is changed
  only if it still names the metadata the commit was built on. A table the library
  that wrote it can read proves little, so CI builds one that has been appended
  to, compacted, appended to and compacted again, and reads every snapshot of it
  with PyIceberg (`interop/`). The code goes when the library has the commit.
- **No commit of row-level deletes**, which erasure and retention by row would want.
- **Its local storage does not sync.** Helios syncs the files of each commit itself
  before the WAL is trimmed. The catalog's row is durable before those files are,
  so a power cut between the two leaves a commit that names files the disk never
  got. At start each table's newest commit is checked, and a table whose commit is
  not whole is stepped back to the newest that is, but only when the log still
  holds what the dropped commit covered (8.1). A sync that fails is retried before
  the log is next said to be covered.
- **Its scan is one stream**, so a query decodes Parquet on one core whatever the
  machine has, and it reads every column when asked for none.
- **Its reader fills in a missing column only at the top of a table.** A file
  written before a column was added inside an object cannot be read by it at all.

The last two are why, from step 2, Helios takes from Iceberg the list of files a
query needs and reads them with DataFusion's Parquet reader (8.1).

VRL was the second, at 0.41 in step 2. It is taken with its compiler and the
functions that need nothing outside the process, and none of the rest: no network,
environment, host or cryptography. That is 185 functions, less the 22 Helios
removes (5.2). It gives what the design assumed and two things it did not say: the
type of every path a program can assign, which is where columns come from, and a
hook to stop a program after a number of steps. It is under the MPL 2.0, which
binds changes to VRL's own files and not a program that links it.

OCSF's schema is compiled with OCSF's own compiler and reduced to names, types and
enumerations by `tools/ocsf/reduce.py`, which is 470 KB for version 1.9.0 against
4.5 MB compiled. A new version is a new file beside the old, and a dataset stays on
the one it was mapped to until someone moves it.

Licence: MIT, as the siblings.

## 17. Phasing

1. **A log store.** HTTP and syslog in; WAL; one Iceberg table on local disk with a
   SQLite catalog; SQL out. No schema beyond what the parser finds. Measure ingest
   and needle search on the NAS, bytes per core on a larger machine against 8.4, and
   the time from receipt to a queryable event against 9.7.
   *Built. Measured on a four-core cloud machine (8.4, and the README); the NAS and
   the larger machine remain.*
2. **Events.** VRL mappings to OCSF for the first sources (the ones the homes and
   Horae already have: UniFi, Home Assistant, `sshd`, and one cloud trail). OTLP.
   Indexes and compaction. Coverage. The MCP tools, proposals, and the onboarding and
   schema agents, since the first sources are the first test of them.
   *In progress, in this order. Built: the OCSF schema, mappings, the columns a
   mapping implies, packs and their tests, and the `sshd` pack (5.2); a table for
   each mapped dataset, mapping on the way in, and reading the tables with
   DataFusion's Parquet reader (8.1); packs for AWS CloudTrail, the Linux kernel's
   firewall log and Home Assistant's events. UniFi's other logs (its own events
   in CEF, and intrusion detection) wait for lines from a real gateway; OTLP logs
   over HTTP and gRPC (5.1); expiring snapshots and removing what nothing refers
   to (8.1); stepping a table back from a commit that a power cut kept off the
   disk (16); compaction of an hour's small files, by a commit Helios writes
   itself and PyIceberg checks (8.1, 16); bloom filters on the columns a pack
   names, asked before a file is opened (8.2); a filter of words beside every
   data file and `has_word` to search by it (8.2); coverage by source, with
   silence learned from each source's own habits (9.6); the first tools over MCP,
   which read (12); proposals of mappings, each tried in a process of its own
   and decided by a person (12.2, 12.3); the onboarding and schema agents, run by
   Helios on the triggers of 12.1 with their tools fixed by role (12.1, 12.4).
   Built, then, but for UniFi's other logs. The agents have run only against a
   stand-in for the model: how well a model does the work is 12.5's to measure,
   and is not measured.*
3. **Rules.** Sigma single-event rules, the combined matcher, signals, replay. The
   detection agent, and the corpus of planted attacks.
   *In progress, in this order. Built: Sigma read as it is written, compiled for
   a dataset and run over batches of its events; rules kept in packs with the
   records that test them; all of a dataset's rules as one matcher, measured
   (9.1); detections turned on by a person, and their signals made on the way
   in and kept in a table (9.5, 9.6); replay of a detection over what is
   stored, required before it is turned on (9.6); proposed detections, tried
   and replayed by Helios and turned on by being accepted, and the detection
   agent that proposes them (12.1 to 12.4); planted attacks kept in packs,
   run against every rule, and what a proposal is refused for losing (12.4).
   Built, then. The agent has run only against a stand-in for the model, and
   the attacks are synthetic and few.*
4. **Derived events.** The operators; spans, aggregates and state changes first,
   then sequences and fusion. Sigma correlations. Deviations. The `events`,
   `detections` and `series` feeds, and Horae reading them.
   *In progress. Built: derivations in packs with the records that test them, the
   aggregate, the span, and what appears and what goes silent; the engine that
   runs derivations on the way in and at any depth, their state kept across a
   restart, and their events in tables of their own; rules on what derivations
   make (6.6); Sigma's correlations (9.1); sequences and fusion; a rate that
   left what is usual for it (9.3); the `events` and `series` feeds (13.2).
   `detections` came with alerts and cases in step 5; deriving again over what
   is stored, as a question a person asks (6.6). Not built: Horae reading the
   feeds, which is a change to Horae; deriving again by itself when a text or a
   mapping changes, and writing what it finds.*
5. **Entities and the graph.** Bindings, Nomos's `catalog` and `structure`,
   interactions, edge summaries, first-seen and neighbourhood queries. Counting
   baselines. Alerts and cases. The triage and tuning agents. Referrals to Horae.
   The `usage` feed to Nomos.
   *In progress. Built: interactions in packs, edge summaries in a table and in
   memory, and the neighbourhood and first-seen questions (7.1); bindings in packs,
   kept as a table, and edges resolved by them (5.3); Nomos's `catalog`,
   `structure` and `inventory-changes` read, and an interface said to be the item
   with its hardware address (5.3); two counting baselines over the graph, whose
   signals name entities (9.3); signals that land on entities and add up to
   alerts, alerts that join cases, dispositions, and the `detections` feed (9.5,
   13.2); the triage agent, which leaves an assessment with a case, and the
   tuning agent, which proposes a rule narrowed and is answered by what that
   would take away (12.4); referrals to Horae, for a case made only of
   conditions and for any a person or the triage agent asks about (13.3); and
   the `usage` feed (13.2). Horae and Nomos do not read them yet, and Helios
   reads no answer to a referral.*
6. **Graph patterns.** Rego, path questions, the anti-join with Nomos. Outcomes on
   edges, exploration and decoy patterns, where a case could go next. Requests for
   containment.
   *Built so far: walks and paths that follow time (7.4); patterns in Rego, asked
   about each edge as it is told of, with their questions answered from the graph
   and from Nomos, three-valued, tried before they are turned on (9.2); an
   exploration pattern and a decoy pattern in the `sshd` pack; where a case could
   go next, and how near each open case is to a critical system (7.1, 9.5);
   requests for containment, published with a nudge and watched for their effect
   (13.4), which is Helios's side only. Outcomes have been on edges since step 5.
   Left from 9.2: a grant never used now used, and a path that avoids kinds of
   thing, both of which wait on Nomos publishing grants.*
7. **Rings and the slow path.** Profiles, shares and resembles, ring finding,
   scheduled detections over months, signals on rings, ring marks as indicators.
   Restricted cases. *Built*, with what each falls short of in the notes of
   7.2, 7.3, 9.4, 9.7 and 14: indicators from outside are matched on arrival
   and at query (9.4); access is by dataset and every query is recorded, and
   nothing yet detects on what was asked (14).
8. **Scale out.** Split roles, PostgreSQL, S3. Load tests at 20 TB a day.
   *Done as far as this goes, which is not 20 TB a day. Built: the catalog in
   PostgreSQL (8.5); the tables' files in S3 (8.1); any number of nodes writing
   one store, each with its own log, and one of them keeping it; roles, with that
   one deciding for what all take (15); and what that carries, measured on one
   machine (8.4). Built since: the deciding shared among nodes by the key of
   what is counted (15), with the graph and the cases still one node's; each
   event marked by the node that takes it with the shares that want it, so a
   deciding node reads those; and a node's derivations taking a batch on all
   its cores, which is what raised one deciding node to the mean of 8.4. Not
   built: anything that hands shares out or sees a node stop; the nodes' own
   state in the shared database, so that another can take it over whole; the
   log on object storage; and the REST catalog.*
9. **Heavier models.** Sequence, embedding and graph models, each against its
   baseline. Threat intelligence backwards. A pack for abuse of an API.
   *Built: threat intelligence backwards (9.4), and the pack `ai-api`
   (`packs/ai-api`): an AI API's requests and what is done to its accounts,
   with keys that have got out, one card on several accounts, and a ring of
   accounts that share something and draw on the API around the clock between
   them. It holds a planted campaign through accounts that share nothing, which
   no rule in it sees: that one is what the models are measured on. Models in
   packs, tried against a baseline before they are turned on and asked by the
   clock (9.3), and the first, of the order of an account's requests: on a
   made-up month it says all four accounts of that campaign and its baseline
   none. Models that weigh a text by what it is like, by an embedder in
   process or one reached over the network, and the first, of the client an
   account's requests say they were sent by: on a made-up month it names 11
   or 12 of 12 accounts whose keys were taken and some that were not, which
   is hardly fewer than counting first uses would, and scores the two far
   apart. Models of the graph's edges, which weigh an edge new to its subject
   by how many of those like it have it, and the first, of the hosts an
   account logs in to (`packs/sshd`): on made-up months it names every
   account that was taken and used to reach other teams' hosts, and of those
   that were not between a sixteenth and a quarter as many as there are
   accounts with any host new to them. Not built: see the end of 9.3; and nothing here has read a real
   month of anything.*

After the nine: **taking history in** (6.7), so that logs sent after they
happened make the derived events and the edges they would have made, and what
reads those has the time before Helios was listening.

Steps 1 to 3 need nothing from the siblings and are useful alone.

## 18. Decisions taken

| Question | Decision | When |
|---|---|---|
| Language | Rust | 2026-12-30 |
| Relation to Horae | Helios sits below it. Helios ingests, keeps, derives, detects and publishes; Horae explains and projects | 2026-12-30 |
| Scale | Designed to scale out over object storage, to 20 TB of raw logs a day; built and tested first as one binary on one node | 2026-12-30 |
| Storage | Arrow in memory, Parquet on object storage, DataFusion for queries. No external database for events | 2026-12-30 |
| Table format | Apache Iceberg, from the start | 2026-12-30 |
| Catalog | SQL behind one interface: SQLite on one node, PostgreSQL scaled out | 2026-12-30 |
| Event schema | OCSF, with the raw record kept beside it | 2026-12-30 |
| Higher-order events | Derived events are a layer of their own: stored, typed, in levels, and what most detection reads | 2026-12-30 |
| Mapping language | VRL, also for expressions in derivations | 2026-12-30 |
| Rules | Sigma read natively; its correlations as a derivation and a rule | 2026-12-30 |
| Graph patterns | Rego with declared questions, in the form Nomos uses for path rules | 2026-12-30 |
| Query language | SQL only, for now | 2026-12-30 |
| Ingest | OTLP logs first-class, beside HTTP, syslog, object-store pulls and Kafka | 2026-12-30 |
| Integration | The family feed convention, keyed by Nomos system ids | 2026-12-30 |
| Tenancy | One organization | 2026-12-30 |
| Usage | Helios is Nomos's source for it where both run | 2026-12-30 |
| Response | Helios changes nothing outside itself and asks the owner: Nomos for the estate, with pre-approved reversible containment; a product's own enforcement for its customers (13.4) | 2026-12-30 |
| What it is for | Agent attackers, collusion by people with valid access, and distillation through an API. In each the finding is a structure, not an event (1) | 2026-12-30 |
| Edges | Interactions carry outcomes, so attempts are kept. Two further families: shares and resembles (7.1) | 2026-12-30 |
| Rings | Sets of entities are entities. Signals accumulate on them, and a case may be about one (7.3, 9.5) | 2026-12-30 |
| Speed | A fast path with a stated budget and a slow path over months; what the slow learns, the fast reads (9.7) | 2026-12-30 |
| Decoys | Declared in Nomos; any touch is an actor signal (9.2) | 2026-12-30 |
| Cases about people | Restricted; nobody decides on a case that names them; wide exceptions need two people (12.3, 14) | 2026-12-30 |
| Product traffic | Features of content, computed upstream, and never the content (14) | 2026-12-30 |
| Cases and Horae | Helios refers what it cannot explain; Horae reports possibilities back to the case. Security work is done in Helios's queue; a fixed rule says what an answer changes (13.3) | 2026-12-30 |
| Upkeep | Done by Helios's own agents (onboarding, schema, detection, tuning, triage, coverage), proposing with tests and replay. An agent may add sight on its own; taking it away needs a person (12) | 2026-12-30 |
| Simple deviations | Helios detects them itself. Horae is for correlations across many causes | 2026-12-30 |
| Entities outside the estate | Helios's own, until a connection to Nomos is built | 2026-12-30 |
| Threat intelligence | Matched on arrival, at query, and backwards over history | 2026-12-30 |
| Personal data | Access rules by dataset to start; fields marked now for deterministic encryption later | 2026-12-30 |
| Licence | MIT | 2026-12-30 |
| WAL checkpoint | Kept in the table's own snapshot summary, so a commit and what it covers cannot disagree (5.1) | 2026-12-31 |
| A record that cannot be parsed | Kept, with the reason beside it. One bad line never costs a sender its batch | 2026-12-31 |
| An event time that cannot be believed | More than 400 days old or a day ahead: the time received is used and the reason kept, since the table is partitioned by event time | 2026-12-31 |
| OCSF version | 1.9.0, pinned per dataset. Helios holds each version it supports whole, and a dataset moves only when someone moves it | 2026-12-31 |
| What a mapping is given | `.record`, from which it takes what it understands; what it leaves is `unmapped`. A forgotten field is kept (5.2) | 2026-12-31 |
| A dataset's columns | Read from its mapping when it is compiled: the OCSF attributes it assigns, nested and typed as OCSF has them. Only ever added to (8.1) | 2026-12-31 |
| A mapping that fails | The record is kept as a Base Event with the parser's fields and the reason. Nothing half-mapped is stored | 2026-12-31 |
| What a mapping may call | Nothing that reaches outside the process, reads a clock, backtracks, decompresses, or recurses as deep as its input. Bounded in steps, time and nesting (5.2) | 2026-12-31 |
| Trust in a mapping | A record is hostile. A mapping's text is untrusted until approved, and until then is compiled and run only in a process of its own (5.2) | 2026-12-31 |
| `unmapped` | JSON text until the variant type can be written and queried by the versions Helios is on (8.1) | 2026-12-31 |
| Helios's own facts about a record | In OCSF's `metadata`: `logged_time`, `log_source`, `log_format`, and what went wrong in `debug`. A table of events has no columns that are not OCSF (5.2) | 2026-12-31 |
| A dataset with no mapping | Stays in the shared table of records, as phase 1 | 2026-12-31 |
| Tables of events | One for each dataset with a mapping, named for the dataset. `events` in SQL is all of them, with the columns every event has; `records` is what has no mapping (8.1, 10) | 2026-12-31 |
| Where a record goes | By its dataset, or for syslog by the program that wrote it. Routes are properties of the tables and change only when the log is empty, so a pack added later takes what comes after it (8.1) | 2026-12-31 |
| One log, many tables | Each table's commit records how far it covers the log. The log is trimmed when every table has committed, and at start a table is given only what it lacks (8.1) | 2026-12-31 |
| A list of objects in a mapping | Its columns are named in `pack.toml`. VRL's compiler does not type what `map_values` builds from a list of unknown length | 2026-12-31 |
| UniFi | Read as what its gateway is: a Linux firewall. The pack is `linux-kernel`, for netfilter's LOG lines from any kernel, and knows UniFi's and ufw's ways of naming what a rule did | 2026-12-31 |
| The state of a physical thing | A Base Event naming the entity, with both states in `unmapped`. OCSF 1.9 has no class for a lock, a door or a lamp; an extension class is the schema agent's to propose (12.1) | 2026-12-31 |
| Samples nobody captured | A pack written from a format's documentation says so. Real records are the test, and the onboarding agent's first job on a source (12.1) | 2026-12-31 |
| Reading committed files | Iceberg chooses the files and DataFusion's Parquet reader reads them, matching columns by name. Iceberg's Rust reader cannot read a file older than a column inside an object (8.1) | 2026-12-31 |
| A commit that did not reach the disk | Found at start by checking each table's newest commit, and stepped back to the newest whole one for the log to replay. Only when the log holds what the dropped commit covered; otherwise the table is left as found, said to be damaged, and Helios starts all the same, since a SIEM that will not take records is worse than one with a table it cannot read (16) | 2026-12-31 |
| Compaction | An hour at a time, once it has settled: its small files read in commit order and written as one, by a `replace` commit Helios writes itself, since the Rust library has none. Manifests are merged in the same commit. Checked in CI by PyIceberg reading every snapshot (8.1, 16) | 2026-12-31 |
| Applying without a person | Off unless asked for, and then only for what a trial finds adds sight and takes none away: a trial knows only the records it tried (12.3) | 2026-12-31 |
| Silence | A source is silent when quiet for twice its longest quiet of the last fourteen days, ten minutes at least; learned for each source and not set (9.6) | 2026-12-31 |
| Word index | A bloom filter of words and joined pairs beside each data file, over the record as it came; `has_word` searches by it. Words and not substrings; a file of its own and not a snapshot statistic; Helios's own layout so that a search reads a block and not the filter (8.2) | 2026-12-31 |
| Value index | Parquet bloom filters on the columns a pack names, text only and outside lists; asked by Helios itself for `=` and `IN`, since the Parquet reader does not ask them of columns inside objects (8.2) | 2026-12-31 |
| Snapshots | Kept six hours after being replaced, and the newest two always. A reader has that long; a table's metadata stops growing (8.1) | 2026-12-31 |
| Removing files | Only on certain knowledge: of a kind Helios writes, in the table's directory, over an hour old, named by nothing kept; and not at all unless every manifest was read and every file named is present (8.1) | 2026-12-31 |
| An OTLP log record | One JSON record, with its resource and scope written into it, filed by the resource's `helios.dataset`. It costs a second parse and repeats the resource in every record, which columnar storage mostly takes back; in exchange a mapping, a query and a replay see OTLP as they see everything else. A path that skips the JSON waits for a measurement that says it is needed (5.1) | 2026-12-31 |
| OTLP's port | The one port, for HTTP and gRPC both. A sender is refused in its own protocol's terms: gRPC without the token is told "unauthenticated", not shown an HTTP 401 | 2026-12-31 |
| How the agents run | Helios hosts the loop itself, on the Messages API through the official SDK, and not on a hosted agent service: every tool is Helios's own, each call is checked against the role in Helios's process, and the whole run is kept beside the data it read. A hosted loop would keep the transcript elsewhere and reach back in for every tool (12.1, 12.4) | 2026-12-31 |
| What an agent may call | A list for each role, in the program. Checked where the call is run, not only by what the model is offered (12.4) | 2026-12-31 |
| What an adversary can make agents cost | A bounded number of runs a day that Helios starts by itself, since whoever sends records chooses the names of datasets and sources. Runs a person asks for are not counted (12.4) | 2026-12-31 |
| Describing a source | A proposal of its own kind, kept on acceptance as the table `sources`. The agent's figures are kept beside Helios's own counts and never in their place. Owner and Nomos system are left out until Nomos is connected; "belongs in" is advice, since a source's records cannot yet be moved (12.1, 12.3) | 2026-12-31 |
| How much one OTLP request may become | 64 MiB written out, twice the largest body. A resource is sent once and written into every record under it, so a small request could otherwise be made into a very large one | 2026-12-31 |
| What a rule is run on | The batch of Arrow columns a record becomes, which is also what a table gives back: one evaluator for what arrives and for replay (9.1, 9.6) | 2026-12-31 |
| Where a Sigma rule reads a field | The column the pack names for it; else the record itself, by its path, where records are JSON; else the rule is refused for that dataset. A rule in OCSF's names says so by the product `helios`. A rule is never held to what a mapping happened to carry over (9.1) | 2026-12-31 |
| What of Sigma is not read | Refused with the reason, never ignored: an unknown modifier, a placeholder, the old aggregations. A rule that loads and means something else is worse than one that does not load (9.1) | 2026-12-31 |
| A rule's tests | Records, not events: each is read and mapped as it would be, so a case tests the mapping and the rule together. One it fires on and one it does not are both required (9.1) | 2026-12-31 |
| The matcher | One automaton for the strings of each field, a lookup for whole values, sets for patterns; the plain evaluator kept beside it as what it must agree with (9.1) | 2026-12-31 |
| A key written twice in a record | Read both times by rules. Whoever writes a record cannot hide a value behind a second copy of its key (9.1) | 2026-12-31 |
| What a signal carries | The event whole, as JSON, and not a pointer to it: a signal outlives its events, and an event has no identity yet (9.5) | 2026-12-31 |
| A rule that changes | Is off until turned on again. Turning on is a decision about one text (9.6) | 2026-12-31 |
| What a replay must show before a detection is turned on | Nothing: that there was one of this text is required, and what it found is for a person to read. A threshold would be a guess about every rule at once (9.6) | 2026-12-31 |
| A proposed detection | One rule and its cases, added to the pack that maps its dataset. Tried in the process a mapping is tried in, then replayed over seven days. Accepting it is turning it on: one decision, not two (12.2, 12.3) | 2026-12-31 |
| When a detection may be turned on unseen | Only where Helios is set to apply what adds, the rule replaces none, and its replay read events and found at most 1,000 in any day. A loud rule takes no sight away and is still not free (12.3) | 2026-12-31 |
| A mapping and the rules of its pack | A proposed mapping keeps them and is tried with them. Breaking one makes it a change that waits for a person (12.3) | 2026-12-31 |
| What a person hands an agent | Text from outside, under an `untrusted_` name, like a record. A threat report is written by somebody, and may have been written for the model (12.4) | 2026-12-31 |
| What a planted attack is | The records it left, in the pack that maps them, read and mapped as records are. Not events and not a description: it must go on testing the mapping and the rules when either changes (12.4) | 2026-12-31 |
| When a proposal loses a planted attack | When a rule the attack names no longer fires on it, or when some detection that is on sees it and none would. Not when a rule that is off stops catching it: nobody had that sight to lose (12.4) | 2026-12-31 |
| Attacks nothing can catch yet | Kept in the corpus, each saying what it waits for. A corpus of only what is already caught measures nothing (12.4) | 2026-12-31 |
| Who may change the corpus | People, by hand. No tool writes an attack, and a proposed pack carries the attacks of the pack it replaces (12.4) | 2026-12-31 |
| When a derived event happened, to what reads it | When it became final. A reader of sessions counts one when it ends, and need not wait as long as a session can last (6.6) | 2026-12-31 |
| Spans and order | Events for a span wait `wait` and are taken in the order they happened, so the same records give the same spans however they arrive. A span is told of that much later than it began (6.6) | 2026-12-31 |
| A correlation's window | An aggregate's: fixed, beginning on a multiple of its length. Sigma's slides. A burst across a boundary is two counts (9.1) | 2026-12-31 |
| What a correlation says of itself | Reaches the event as data. Nothing from a rule's text is written into the program that makes the event | 2026-12-31 |
| Which telling a reader of derived events takes | One of them, so an event is counted once: the final unless it asks for the first. A telling's time is by the events' times, not the clock (6.6) | 2026-12-31 |
| How a sequence is found | Wherever its steps happened in order within its time, by keeping for each key the latest beginning of each length. Checked against trying every way (6.6) | 2026-12-31 |
| What a deviation is judged by | Its own key's hour of the week, by Horae's rule: three buckets beyond four spreads, the spread no less than chance. Learnt from only as far as the edge, a burst only once over, and a shift settled after a week (6.6) | 2026-12-31 |
| Edge events | Not written. An interaction writes one row an edge a minute, and the events are where they were (7.1) | 2026-12-31 |
| What an interaction is | A derivation of a closed kind, in a pack, on the aggregate's operator; kinds, predicates and outcomes are closed sets (7.1) | 2026-12-31 |
| Where resolution is recorded | On the edge, with the name it was resolved from, and not on the event (5.3) | 2026-12-31 |
| What a leased address means | The interface, by its hardware address: the server's account, not the name the client gave (5.3) | 2026-12-31 |
| What Nomos says of an entity | Looked up when a question is asked and said beside the answer, not written on the edge: a correction in Nomos corrects every answer, and what is said is Nomos's present account (5.3) | 2026-12-31 |
| What ties an entity to Nomos | A hardware address, the one key its feeds give that a log also does. Hosts by name, accounts and cloud resources wait for a key in the feeds (5.3) | 2026-12-31 |
| What a baseline judges by | The edges that began before the one judged, not the ones that arrived before it: the same answer when asked again after a crash (9.3) | 2026-12-31 |
| Who an entity's peers are | The others of one kind at the other end of the same thing done: accounts with accounts, addresses with addresses (9.3) | 2026-12-31 |
| How signals add up | A sum over detections of a saturating count with a one-day half-life, so that it is the same in any order and one noisy detection cannot open an alert that several agreeing would (9.5) | 2026-12-31 |
| Which entities a rule's signal is on | Those its dataset's interactions and bindings name, read from the event: a rule does not have to say (9.5) | 2026-12-31 |
| What a disposition spends | What happened to the case's entities before it, by the event's time: the time a signal was found changes when the log is replayed (9.5) | 2026-12-31 |
| What triage may do | Leave an assessment with an open case. It proposes a disposition and a person disposes: the agent that reads what an adversary wrote has no tool that closes what the adversary is in (12.4) | 2027-01-01 |
| What a narrowed rule is judged by | Helios runs it beside the rule it would replace and says what that one finds and it would not, and which true cases that touches. The proposer's account of it is not evidence. A lost planted attack refuses; a lost true case is shown to whoever decides (12.4) | 2027-01-01 |
| How a detection says it finds a condition | The Sigma tag `helios.condition`. One that does not say finds what somebody did: such a case is never referred by itself, and could never be explained away (13.3) | 2027-01-01 |
| What `usage` says | What an account did to what, by the day, from the edges. Not the permission or the grant: Nomos has those and Helios does not (13.2) | 2027-01-01 |
| What stays in a snapshot | A record that says what is still so (`detections`, `referrals`, `usage`) until it is retired. What is over leaves after thirty days (13.2) | 2027-01-01 |
| When a detection's cases are read for tuning | Three or more disposed of since they were last read, four in five benign or expected. Counted from the last reading, so that a run that found nothing to narrow is not repeated over the same cases (12.4) | 2027-01-01 |
| What is published in `events` | What a derivation says to, with `publish: true`. Lines are written as events are made and a repeated or earlier telling is not written, so at-least-once tellings are published once (13.2) | 2026-12-31 |
| What `series` is of | Each dataset by the hour, by time of receipt, and each key of a published rate. Not each sender: those are too many (13.2) | 2026-12-31 |
| Helios's own outage and a rate | The buckets Helios was stopped for are not judged or learnt from (6.6) | 2026-12-31 |
| How long a fusion takes accounts | For `within` after the first, and no longer. Keys are columns; fusing by entity waits for bindings (6.6) | 2026-12-31 |
| Rules on derived events | Asked of every telling, with no memory of having fired: a rule that should fire once names the telling (6.6) | 2026-12-31 |
| A derivation's conditions | Sigma's, in the events' column names, compiled into the matcher rules use. Its `emit` is VRL. One language for both was the plan; asking a condition of every event a column at a time, and reading Sigma's correlations, were worth two (6.6) | 2026-12-31 |
| An aggregate's windows | Tumbling, on multiples of their length. Order of arrival then does not matter, and a burst across an edge is split in two. Sliding windows come with the kinds that need order anyway (6.6) | 2026-12-31 |
| When a window closes | When the newest record received is its wait past its end, or the wall clock is where nothing arrives. Lateness is judged by each event's own time received, so a replay at any speed gives the same events (6.6) | 2026-12-31 |
| Where a derived event keeps what OCSF has no place for | One object, `helios`, on every class, beside OCSF's own `metadata.uid`, `count`, `start_time`, `end_time` and `duration`. Unregistered and unprefixed until 20.3 is settled (6.6) | 2026-12-31 |
| What a crash may repeat | A telling, never a count. Derivations' state is written after each commit and the log kept until it is, so an event of a window closed in between is written twice, with one id and revision (6.6) | 2026-12-31 |
| Regular expressions in rules | Rust's, which take time in proportion to what they read. Lookaround and backreferences are not offered; a rule using them is refused (9.1) | 2026-12-31 |
| How deciding is divided among nodes | By the key of what is counted, hashed, and for rules over receivers' events by the file. The node that takes an event marks on it which shares want it, and a deciding node reads the rows marked for it; a node's derivations take a batch side by side on its cores; the graph and the cases stay with the node that keeps the store; what is on is said by that node in one object beside the tables (15) | 2027-01-01 |

## 19. Prior art and what was taken from it

| From | Taken | Avoided |
|---|---|---|
| Splunk | Keep the raw event; search anything; detections as saved searches over history | Pricing by ingest that makes people collect less; schema only at read, so every query pays for parsing |
| Elastic Security | A common schema (ECS); sequences in EQL | An inverted index on everything, costing more than the data |
| CrowdStrike LogScale (Humio) | No full index: filters over compressed segments on object storage; live queries as the same query | A closed format |
| Google SecOps (Chronicle) | An entity context graph beside events; multi-event rules with a time order (YARA-L); price not tied to volume | A proprietary model (UDM) and a store nobody else can read |
| Microsoft Sentinel and Defender XDR | Entity pages and UEBA built in; alerts gathered into incidents by shared entities | A pipeline language as the only way in |
| Amazon Security Lake | OCSF in Parquet and Iceberg on object storage as the meeting point | No detection; batch latency |
| Panther, Matano, RunReveal, Scanner | The security data lake; detections as code with tests; indexes on object storage for needle search | Detection as a scheduled query only, minutes behind |
| Quickwit, OpenObserve, Parseable, InfluxDB 3, GreptimeDB | That this can be built in Rust on Arrow, Parquet, DataFusion and tantivy; stateless nodes over object storage | General log stores with no notion of an entity |
| WarpStream and other diskless logs; streaming into Iceberg (Redpanda, Confluent Tableflow) | A WAL written straight to object storage; one committer batching into a table | Commits per write |
| Zeek | Layers of derived logs: packets to connections to protocol events to notices | One source only |
| Complex event processing (Esper, Flink CEP, SQL `MATCH_RECOGNIZE`) | Sequences, windows and absence over event time as operators | A general engine and a language of its own |
| Splunk transactions and ITSI episodes; Elastic transforms | Sessions and entity-centred summaries as stored things | Made at search time, or by a separate job that drifts from the data |
| OpenTelemetry spans | An event with a start, an end and a parent | |
| Cribl, Vector, Tenzir | Routing and shaping at the edge; VRL; Tenzir's OCSF pipelines | Being a pipeline product. Helios receives from them |
| Sigma, pySigma | A vendor-neutral rule format and a large body of rules | Translating to another product's query and losing what does not translate |
| OPA and Rego, as Nomos uses them | Rules as reviewed data; declared questions answered by the engine | Recursion in the rule; a closed world without coverage |
| Exabeam, Securonix | Peer-group baselines; a timeline per entity; risk accumulated per entity | Opaque scores a person cannot trace to events |
| Splunk risk-based alerting | Weak signals accumulating on an entity before anyone is told | Weights nobody can explain |
| Provenance-graph research (HOLMES, UNICORN, NoDoze, Kairos, and the DARPA Transparent Computing data) | Host behaviour as a causal graph; time-respecting walks; rarity of edges as the score | Models shown only on those datasets; graphs that explode without summarization |
| Agentic attack frameworks (ARTEX, as n0debreak's "Graph in the Shell" describes it) | That an attacker now works from an asset graph and an exploration graph; that the defender can hold the better copy of both | |
| Fraud and abuse-ring detection | Entities joined by what they share; suspicion carried by the group | Links nobody can inspect |
| Anthropic's and OpenAI's accounts of distillation campaigns (2026) | Coordination across accounts as the signal: shared payment, synchronized timing, proxy networks | Reading content where features will do |
| Canary tokens and deception | Things that should never be touched, as the cheapest strong signal | A separate product |
| BloodHound | Reachability as the question; attack paths over what is permitted | No record of what was exercised |
| Raphtory, and Nomos 5.5 | Time on every edge and views as of any time; the graph engine as a projection of a store the project owns | A graph database as the record |
| Sysmon, osquery, Falco | Sources that already emit structured, typed activity | Writing an agent |
| Drain | Templates for free text (Horae 4.2) | |
| Wazuh, Security Onion | That an open, self-hosted SIEM is wanted | An assembly of other projects' stores |
| Flink, Arroyo, Materialize | Event-time windows, watermarks, checkpointed state, incremental operators | Running a separate streaming system |

## 20. Open questions

1. **The referral rule's edges** (13.3). The probability above which a case is
   marked explained, the referral budget, and which detections count as naming an
   actor's action. All want real cases to set them.
2. **How a derivation may be written.** The closed set of kinds with VRL expressions
   is the start. Is SQL over a window also wanted, or an escape into code?
   *As built, conditions are Sigma's and what is emitted is VRL (6.6, 18). The
   question of SQL or code stands.*
3. **Names for derived events.** An OCSF extension, kept consistent by the schema
   agent, but governed where? Horae has kinds of event of its own, and the `events`
   feed must use names both keep.
   *As built, a derived event is of an OCSF class its pack chooses, and what is
   Helios's own is one object named `helios` (6.6). OCSF would have an extension
   registered, with a number, and its attributes prefixed. Whether to register one,
   and whether derived events want classes of their own, is still to decide, and
   should be before the `events` feed fixes the names.*
4. **The form of a path question.** Nomos and Helios should answer the same shape,
   with time added here. Where is it written down, and how is it tested on both
   sides, given one is Python and one Rust?
5. **Containment through Nomos** (13.4). Does Nomos want actions that correct no
   norm, which classes may be pre-approved, and on what conditions? And the nudge:
   the family's convention has feeds that are pulled and nothing else. Does it admit
   a message that says only "read now"?
6. **The assumptions under 20 TB a day.** Record size, peak against mean, and how
   long hot and cold retention are. The last sets the storage bill.
7. **VRL at this rate** (5.2). *Measured: about 70,000 records a second on a core for a
   mapping of six regular expressions, against over a million for parsing alone.
   Enough to build on, since it divides across cores, and the dearest stage of
   ingest.* What remains open is the rate for wide JSON records such as a cloud
   trail's, where the program does less matching and more moving, and what the
   three fixes listed in 5.2 return.
8. **Iceberg in Rust.** What its write path covers is answered in 16: appends, not
   compaction. So who writes the commit that replaces files, Helios or upstream?
   *Helios, beside the library, checked in CI by reading the result with
   PyIceberg; to be offered upstream and dropped here when it lands. Built that
   way in step 2, and still yours to overrule.* And does a commit a minute for each
   table hold up over a year? *In part: with snapshots expired a table's metadata
   file no longer grows, about 0.4 KB a snapshot kept plus 15 KB, and compaction
   folds each commit's manifest into a few. Not yet run for a year, or a week.*
9. **Double reporting.** The rule by which Horae skips series Helios has judged
   (9.3) needs writing on both sides.
10. **Which estate is the 20 TB one.** The homes are the first deployment and are
    nowhere near it. What is the second?
11. **How agents run.** The siblings' way (Nomos's runners, Horae's use of a Claude
    Code login or an API key), or something of Helios's own? And which model does
    which role, given triage runs on every case and onboarding rarely.
    *Taken for the first two roles (18): a loop of Helios's own on the Messages
    API, one model for both. Which model does which role is open still. Triage
    now runs on every case, on the same model and out of the same daily
    allowance as the rest, which is the first thing to revisit once cases are
    real.*
12. **The corpus of planted attacks** (12.4). Where it comes from before there are
    confirmed cases: public datasets, an attack simulator, or written by hand.
13. **Who approves.** The siblings give every norm an owner. Who owns a detection,
    a mapping and a dataset here, and is it the same person?
14. **Rings and accusation.** How tight a set must be before it is a ring, how small
    a ring may be (two colleagues who review each other's work are most teams), and
    what a person is shown before anyone is spoken to.
15. **Ground truth.** Confirmed collusion and confirmed distillation are rare and
    mostly known to others. What are ring finding and likeness tested against?
16. **One account, many users.** A reseller or an aggregator is one account carrying
    many people's traffic, and a campaign can hide inside it. Helios sees no entity
    below the account unless the source supplies one.
17. **Lag Helios cannot fix.** Some sources deliver minutes late whatever is done.
    Which detections for agent attackers are worth having at that lag, and which
    sources must be replaced by faster ones?
18. **Whether the API case stays a pack** (15). It is the one of the three with no
    sibling to lean on, and the one most likely to pull the core toward itself.
