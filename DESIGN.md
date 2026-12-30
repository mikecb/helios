# Helios — Security Event Platform Design

Status: first draft, 2026-12-30. Nothing here is built. Figures are targets to be
tested, not measurements.

## 1. Summary

Helios takes in every log an estate produces, keeps it, turns it into events in one
schema, and says which of those events, alone or together, deserve a person's
attention. It is named after the Greek sun god, who sees everything that happens by
day and is called as a witness for that reason.

It differs from the SIEMs it follows in three ways.

- **Behaviour is a temporal graph.** Events are kept as rows, and also folded into a
  graph of who did what to what, with time on every edge. "This identity has never
  reached that datastore before" is a lookup, and "everything this host touched after
  it was compromised" is a walk.
- **Models are a tier of detection, not a product beside it.** Rules, baselines,
  sequence models and graph models all sit behind one interface, all emit the same
  kind of output, and all can be replayed over history before they are switched on.
- **It is one of a family.** [Nomos](https://github.com/mikecb/nomos) says what
  exists and what is permitted. Helios says what happened.
  [Horae](https://github.com/mikecb/horae) says why, and what may happen next.
  [Pallas](https://github.com/mikecb/pallas) says what is expected, and
  [Aletheia](https://github.com/mikecb/aletheia) what it costs. Helios works on its
  own and is better with them.

It is written in Rust, as one binary that runs whole on one machine and splits into
roles over object storage when one machine is not enough.

## 2. Goals and non-goals

Goals

1. **Take in everything.** Any log source, at any rate the estate produces, without
   the cost of keeping it deciding what is collected.
2. **Keep the record.** The raw record as it arrived, for as long as its retention
   says, in an open format a person can read without Helios.
3. **Make events.** One schema across sources, so that a sign-in from Okta, from
   Entra and from `sshd` are the same class of event with the same fields.
4. **Know the actors.** Tie each event to the entities in it (identities, hosts,
   processes, addresses, resources), and those to Nomos's items, as of the time of
   the event.
5. **Build the behaviour graph.** Interactions between entities, with time, derived
   from events and traceable back to them.
6. **Detect.** Rules, correlations, graph patterns and models, each tested against
   history, each emitting signals with their evidence.
7. **Answer questions fast.** Search and SQL over hot and cold data alike, for people
   and for agents.
8. **Say what it cannot see.** A source that has gone quiet, or a system that sends
   nothing, is reported. Silence is never read as "nothing happened".
9. **Feed its siblings.** Detections and series to Horae, usage and interactions to
   Nomos, counts to Aletheia, evidence that logging works to Pallas.

Non-goals (for now)

- **Root cause.** Why a thing happened, and what follows from it, is Horae's. Helios
  groups signals that share entities; it does not weigh hypotheses.
- **Inventory and posture.** What exists and whether it is configured as required is
  Nomos's. Helios never evaluates state against a norm.
- **Response.** Changing the estate (disabling an account, isolating a host) is
  remediation, which Nomos owns (Horae 2.1 took the same line). Helios can ask.
- **An agent on every host.** Helios receives from the collectors that exist (the
  OpenTelemetry Collector, Vector, Fluent Bit, osquery, Sysmon, auditd). It ships
  none of its own.
- **Metrics and traces.** It accepts OTLP logs. It is not an observability stack.
- **Pricing risk, or deciding obligations.** Aletheia's and Pallas's.

## 3. Principles

Most are the family's, and hold here for the same reasons.

- **The raw record is kept.** Normalization is a derived view and can be derived
  again, differently, when a mapping is fixed. Nothing downstream is the only copy.
- **Two clocks on everything.** When it happened, by the source's account, and when
  Helios received it. Logs arrive late, out of order and with wrong clocks; a
  detection must be able to say which clock it reasoned on.
- **Absence needs coverage.** "No failed sign-ins" is a fact only where the source
  that would have reported them was heard from over that window (Nomos 3).
- **Logged text is data.** Log lines are written, in part, by whoever is attacking
  the estate. No field of an event is ever an instruction to an agent, and an agent
  that reads events holds no means to change the estate (Nomos 10.4).
- **Models suggest; explicit rules and arithmetic decide.** A model produces a score
  with its inputs named. What becomes an alert is decided by a threshold a person
  set and can read (Horae's "learned models forecast and suggest").
- **Every detection is replayable.** The same detection runs on the live stream and
  over history and gives the same answer. One that cannot be backtested is not
  enabled.
- **Signals are derived.** Nobody enters one. Each names the detection, its version,
  and the events and edges it rests on.
- **Open at rest.** Parquet on object storage, readable by any engine. Helios adds
  indexes and a catalog; it does not hold the data hostage.
- **One binary, many roles.** The single-node deployment is the real system with
  every role in one process, not a separate mode.
- **Independent of its consumers.** Its own store and identity model; integration
  through published feeds.

## 4. Core concepts

| Concept | Meaning |
|---|---|
| **Source** | Something that sends records: a collector, a cloud audit trail, a SaaS API, a syslog sender. Has an owner, an expected rate, and a Nomos system where known. |
| **Record** | One thing as received: bytes, the source, and the time received. Never changed. |
| **Event** | A record normalized into an OCSF class, with typed fields, the two times, and a pointer to its record. |
| **Dataset** | A named stream of events with one retention and one access rule (`cloudtrail`, `okta`, `dns`). The unit of partitioning. |
| **Observable** | A value in an event that names something: an address, a username, a hostname, a process GUID, a resource ARN. |
| **Entity** | The thing an observable names, resolved as of the event's time. Where Nomos knows it, it is a Nomos item. |
| **Interaction** | A typed, timed edge between two entities, derived from events: *authenticated to*, *spawned*, *connected to*, *assumed*, *read*, *wrote*, *resolved*. |
| **Behaviour graph** | All interactions, with time. Held beside Nomos's structure, never merged into it. |
| **Detection** | A versioned definition that reads events or the graph and emits signals: a rule, a correlation, a graph pattern or a model. |
| **Signal** | One output of one detection: the entities concerned, a severity or score, and the evidence. Most signals are weak and are not shown to anyone. |
| **Alert** | A signal, or an accumulation of signals on an entity, that crosses a threshold a person set. |
| **Case** | Alerts and signals grouped because they share entities within a window, with a timeline. The unit a person works. |
| **Coverage** | For a system and a class of event, whether a source that would report it is being heard from. |
| **Pack** | Parsers, mappings, detections and baselines for one source or one domain, versioned together. |

"Event" is used as Horae and OCSF use it: a normalized thing that happened. The
family's other sense, a change line in a feed, is always called a *change* here.

## 5. Architecture

```
 sources ─► receive ─► WAL ─► parse ─► normalize ─► resolve ─┬─► parts (Parquet) ─► compact ─► tier
                        │                                    │
                        │                                    ├─► behaviour graph
                        │                                    │
                        │                                    └─► detect ─► signals ─► alerts ─► cases
                        ▼                                                     │
                  object storage ◄── catalog ◄── query (SQL, search, graph) ◄─┴─► feeds, MCP, API
```

Roles, all in one binary (`helios serve --roles=...`, default all):

| Role | Does | State |
|---|---|---|
| **receiver** | Speaks the ingest protocols, batches, writes the WAL, acknowledges | None beyond the open batch |
| **processor** | Parses, normalizes, resolves entities, writes parts and graph deltas | Entity cache; rebuilt from the catalog |
| **detector** | Runs streaming detections against the processed stream | Window state, checkpointed to object storage |
| **compactor** | Merges parts, builds indexes, applies retention and tiering | None |
| **query** | Plans and runs SQL, search and graph queries; serves the API, feeds and MCP | Caches only |
| **catalog** | Which parts exist, their statistics, schemas, detections, cursors | The one consistent store (6.5) |

Everything durable is in object storage or the catalog. Any node but the catalog can
be lost and replaced without losing an acknowledged record.

### 5.1 Receive

Protocols, first to last in order of building:

- HTTP: JSON Lines and the Splunk HEC shape, since most shippers can already speak it.
- OTLP logs, gRPC and HTTP.
- Syslog, RFC 3164 and 5424, over UDP, TCP and TLS.
- Pulls from object storage: CloudTrail, VPC flow logs, GCP and Azure audit exports,
  and any bucket of JSON, CSV or Parquet, driven by notifications where offered.
- Kafka, as a consumer.
- Polled APIs for SaaS audit logs (Okta, Entra, Google Workspace, GitHub). Nomos has
  collectors against the same services for state; these read the *event* endpoints,
  and the two must share credentials handling, not code.

A record is acknowledged only once its batch is durable in the WAL. The WAL is
segments written straight to object storage (a local directory on one node), closed
on size or after a short interval. This trades a few hundred milliseconds of latency
for receivers that hold nothing, the same trade the diskless Kafka replacements make.
Backpressure reaches the sender as a slow acknowledgement or a 429, never a silent
drop; what was refused is counted per source.

### 5.2 Parse and normalize

- A **parser** turns bytes into fields: JSON, key-value, CEF, LEEF, CSV, Windows
  event XML, and patterns for free text. Free text that matches no pattern goes
  through a template miner (Drain, as Horae 4.2), so each line becomes a template id
  and parameters, and an unknown format is still searchable and countable.
- A **mapping** turns fields into an OCSF event: class, activity, and the typed
  attributes. Mappings are data in a pack, not Rust, and are tested against sample
  records kept beside them.
- What a mapping does not place is kept in an `unmapped` column of semi-structured
  type, so no field is lost and a query can still reach it.
- A record that fails to parse is stored as a record with the error, in its dataset,
  and counted. It is never dropped.

OCSF is the schema because Amazon Security Lake, Splunk, CrowdStrike and most
vendors now publish mappings to it, and because its classes (Authentication, Process
Activity, Network Activity, API Activity) are close to the interactions the graph
needs. Helios pins one OCSF version per dataset and records it on every part.

### 5.3 Resolve

An observable is tied to an entity **as of the event's time**. `10.0.4.17` is one
laptop at 09:00 and another at 14:00; the answer comes from DHCP and VPN events
Helios has seen and from Nomos's history, which can be read as of any date.

- Helios keeps a small temporal table of bindings (address to host, session to
  identity, process GUID to process, access key to principal), each with the interval
  it held and the event that established it.
- Where an entity matches a Nomos item by a key Nomos publishes (MAC, resource id,
  verified email, hostname), the entity carries that item's id and its `sys_` system.
  Helios proposes no identity links of its own: an entity it cannot place is offered
  to Nomos as a lead, as Horae's are.
- Resolution is recorded on the event as entity ids with the binding used, so it can
  be explained and, when a binding is corrected, redone.

### 5.4 The behaviour graph

Nomos's graph holds what *is*: this role may read that bucket. Helios's holds what
*happened*: this role read that bucket 41 times on Tuesday from this host. The join
of the two is where the valuable detections are (7.3).

- An **interaction** is derived from an event by a rule in the pack for its class: an
  Authentication event yields *identity authenticated to host from address*; a
  Process Activity event yields *process spawned process*.
- Edges are stored twice. As **edge events**, one row per interaction, in Parquet
  like any dataset. And as **edge summaries**: for each (subject, predicate, object)
  and time bucket, the count, first and last time, and a sample of evidence. The
  summaries are what make "first seen", "rare" and "how often" cheap; the edge events
  are what make a walk exact.
- Summaries roll up by age: minutes for the last day, hours for the last quarter,
  days beyond. First-seen and last-seen survive every rollup.
- The hot window is also held in memory in adjacency form for traversal. It is a
  projection, rebuilt from parts, in the way Nomos treats any graph engine (Nomos
  5.5): Helios owns the storage model, and no graph database is the record.

Queries the graph must answer, each as of any time or over any interval:

| Question | Shape |
|---|---|
| What did this entity touch, and what touched it? | Neighbourhood |
| Has this edge been seen before? How often, compared with its peers? | Summary lookup |
| What followed from this event? | Forward walk, each step later than the last |
| How did this come about? | Backward walk, each step earlier (provenance) |
| Is there a path of real interactions from A to B in this window? | Time-respecting path |
| What happened that Nomos says nothing permits? | Anti-join with Nomos structure and grants |

A walk in a temporal graph must respect time: an edge can only be followed after the
one before it. That rule is what keeps a blast-radius query from reaching the whole
estate, and it is the reason a general graph engine is not enough.

## 6. The store

### 6.1 Layout

Events live as Parquet files ("parts") on object storage, partitioned by dataset and
event-time hour, sorted within a part by a per-dataset key (usually the main entity,
then time). Arrow is the in-memory form everywhere; DataFusion plans and runs
queries. No external database holds events.

- The newest data is the WAL plus an in-memory Arrow buffer per dataset, queryable at
  once. Buffers are flushed to small parts within about a minute.
- The compactor merges small parts into large ones (target a few hundred MB), sorts,
  and writes indexes.
- Late events go to the partition of their event time, as a new part. Nothing is
  rewritten in place; a part is replaced only by compaction, atomically in the
  catalog.

### 6.2 Indexes

A log store is mostly asked for needles: one address, one hash, one username, across
months. Scanning is not good enough and a full inverted index costs more than the
data. In between:

- Min/max and null statistics per column, per part and per row group (Parquet's own).
- A bloom or xor filter per part over the tokens of chosen columns, so a search for a
  rare value opens only the parts that can hold it. This is the LogScale and Scanner
  approach, and the default.
- An optional full-text index per part (tantivy) for datasets where phrase search
  matters. Off unless the dataset asks for it.
- The edge summaries (5.4), which are an index over entities.

### 6.3 Time and retention

Every event has `time` (when it happened) and `received_at` (when Helios got it).
Partitioning is by `time`; streaming detections advance on a watermark per source so
one slow source does not hold the others, and a detection says how late an event it
will still count.

Retention is per dataset and per tier: hot (local or fast object storage), cold
(cheap object storage, same format, fewer indexes), and gone. Edge summaries, signals
and cases outlive the events they rest on, as Horae keeps hypotheses past its raw
events. A legal hold freezes a dataset's parts by catalog entry.

### 6.4 Size

Targets, to be replaced by measurements (Nomos 5.6 is the model for doing this
honestly):

| | One node (the NAS: 4 slow cores, 8 GB) | Scale-out |
|---|---|---|
| Sustained ingest | 20,000 events/s | 1,000,000 events/s and beyond, linear in receivers and processors |
| Stored size against raw | a tenth or less | the same |
| Needle search over 30 days | seconds | seconds |
| Streaming detection latency | under 10 s from receipt | the same |

### 6.5 The catalog

The catalog is the one place that needs transactions: which parts make up a dataset
now, schemas, detection versions and state checkpoints, feed cursors. On one node it
is an embedded store. Scaled out it is either PostgreSQL, which the siblings already
run, or a log-structured store on object storage itself. Open (16).

Whether the table format is Helios's own or Apache Iceberg is also open. Iceberg
would let Spark, Trino, DuckDB and Snowflake read the tables with no export, which
is "open at rest" taken seriously; the cost is its metadata churn under streaming
writes and less freedom over indexes.

## 7. Detection

Every detection, of any tier, is a definition in a pack with an id, a version, an
owner, a reason, the datasets and fields it reads, test cases, and the ATT&CK
techniques it claims. Every one emits signals in one shape. The tiers differ only in
what they can express and what they cost.

### 7.1 Rules

A condition on one event. Sigma is read natively: its rules compile, through the
dataset's OCSF mapping, to a predicate. All enabled rules for a dataset compile
together into one matcher, so that ten thousand rules cost little more than ten: the
string conditions become a single multi-pattern automaton, and the rest a decision
tree over the fields.

### 7.2 Correlations

Conditions across events: a count over a window, a count of distinct values, a set
of rules all firing for one entity, an ordered sequence. Sigma's correlation rules
cover these and are read as written. They run as incremental operators keyed by
entity, on event time, with state checkpointed so a restart loses nothing.

### 7.3 Graph patterns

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

There is no settled language for these. A small pattern form (node kinds, edge
predicates, time order and bounds, anti-joins) that compiles to joins over the edge
tables is the working idea. Open (16).

### 7.4 Models

Anything that scores instead of matching. One interface: a model declares what it
reads (events of a class, an entity's edge summaries, a window of signals), is fitted
or loaded, and returns a score with the features that drove it. Kinds, cheapest
first:

| Kind | Example | Runs |
|---|---|---|
| Counting baselines | Rarity of a value for an entity and for its peer group; first-seen; time-of-day profile | In the detector, from edge summaries |
| Rate forecasts | A source's or an entity's event rate against its forecast | Handed to Horae as a series (10); not duplicated here |
| Sequence models | Likelihood of a process tree or an API call sequence | In process for small models; otherwise remote |
| Embeddings | Command lines, user agents, log templates: nearest known-bad, distance from usual | Remote inference, cached by value |
| Graph models | Link prediction on the behaviour graph: how surprising is this edge | Batch, over edge summaries |
| Language models | Summarizing a case; proposing a mapping for a new source; drafting a detection | Remote; never in the ingest path; never deciding |

As in Horae (2, 6.4), heavy inference is reached over the network, since the GPU is
not where the data is, and each kind sits behind an interface with a simple baseline
built first. A model is held to the standard of a rule: replayed over history, with
its alert volume and its hits on known cases shown, before it is enabled.

Models do not alert. They emit signals, and 7.5 decides.

### 7.5 From signals to cases

Most signals are weak on their own. Each lands on the entities it names; an entity's
signals over a window combine by a stated rule (a weighted sum with decay to start,
not a learned one), raised by the criticality tier of the systems involved and
shown beside Aletheia's band without being folded into it (Nomos 7.2 takes the same
care). Crossing a threshold opens an alert. Alerts whose entities are connected in
the behaviour graph within a window join one case, with a timeline of the events and
edges under them.

A case is where Helios stops. It is published to Horae, which may explain it, and to
a person or an agent, who may dispose of it. The disposition (true, benign, expected)
is recorded against the detections that contributed, and is the main measure of
whether a detection earns its place.

### 7.6 Replay

A detection is developed against history. `helios replay <detection> --from --to`
runs the streaming plan over stored parts on event time and reports what it would
have emitted. Enabling a detection, or a new version of one, requires a replay on
record. When a mapping is corrected, the affected detections are replayed over the
re-normalized span and the difference reported.

### 7.7 Coverage

For each Nomos system, which classes of event Helios is receiving, from which source,
how recently, and at what rate against what is usual. A source that stops is a
signal in its own right. A detection reports the systems it could not see beside the
ones where it saw nothing, and "no alerts" is never shown without that.

## 8. Query

- **SQL** over events, edges, signals and cases, through DataFusion, with functions
  for the things logs need: token search, CIDR containment, time bucketing, reading
  into `unmapped`, and table functions for graph walks.
- **Search**: a short form for the common case (`dataset:okta user:jo* failed last
  24h`) that compiles to the same plan.
- **Live**: any filter can be tailed.
- **As of**: any query over entities or the graph takes a time, and resolves as the
  record stood then.

Whether Helios needs a pipeline language of its own beside SQL (as SPL, KQL and TQL
are) is open. SQL first; agents write it well, and a new language is a large surface.

## 9. Agents and interface

Agent-first, as the family is. An MCP server offers the reads (search, entity
timeline, neighbourhood, case, coverage, replay) and proposals (a mapping, a
detection, a disposition). An agent proposes; a person with authority enables.

Agents here face a sharper form of the family's injection problem: their input is
written by adversaries. Event content is passed to a model only as quoted data,
agents that read events have no tool that changes anything outside Helios, and
scenarios with instructions planted in log fields are part of the evaluation set
from the start, as they are in Nomos's.

The human interface is an HTTP API and, later, pages for search, an entity's
timeline, the neighbourhood graph and the case queue. Sign-in is OIDC, as the
siblings'.

## 10. The ecosystem

```
              structure, catalog, inventory-changes
   Nomos ─────────────────────────────────────────────► Helios
     ▲   ◄───────────────────────────────────────────── │
     │      usage, interactions, leads                   │ detections, cases,
     │                                                   │ series, coverage
   Pallas ──► expected controls, tiers ──► Helios        ▼
     ▲                                     │           Horae ──► projections ──► Aletheia
     └──── coverage (logging operates) ◄───┤
   Aletheia ◄──── detection counts ◄───────┘
```

All in the family's feed shape (Pallas's FEED-CONVENTION; Nomos FEEDS 2): JSON Lines,
a snapshot and changes after a cursor, keyed by Nomos's `sys_` identifiers.

Helios reads:

| From | Feed | For |
|---|---|---|
| Nomos | `catalog`, `structure` | Tying entities to items and systems; the "permitted" side of 7.3 |
| Nomos | `inventory-changes` | Context on a case: what changed near it |
| Pallas | `expected-controls`, `criticality-tiers` | Which systems are required to log; how much a system matters |
| Aletheia | `risk` | Shown beside a case. Never folded into severity |

Helios publishes:

| Feed | Record | Reader |
|---|---|---|
| `detections` | One per open alert or case, with system, entities, technique, severity; retired on close | Horae, as signals to explain; Nomos, as items beside findings |
| `series` | Rates per source, per entity class and per log template, summarized | Horae, which forecasts them. This is the "summaries" Horae 2.1 says it takes from a SIEM |
| `usage` | Per principal and grant, what was exercised and when it last was | Nomos 6.8, which today reads audit logs itself for this one purpose |
| `interactions` | Edges observed between Nomos items that Nomos has no relationship for | Nomos, as leads |
| `coverage` | Per system and event class, whether logs arrive | Pallas and Nomos, as evidence a logging control operates |
| `counts` | Alerts and confirmed cases per system per period | Aletheia, as observed frequency |

What this asks of the siblings: of Nomos, that grants and network reachability be
readable from `structure` in enough detail for the anti-join in 7.3; of Horae, a
`horae-helios` connector in its kit. Horae keeps its own syslog ingest for a site
with no Helios. Where both run, sources send to Helios and Horae reads Helios.

## 11. Deployment

- **One node.** `helios serve` with a data directory. The object store is the local
  filesystem, the catalog is embedded. This is the first target and the one the
  design is tested on.
- **Scaled out.** The same binary with roles split, an S3-compatible object store,
  and the shared catalog. Receivers and query nodes scale on load; processors and
  detectors are partitioned by dataset and entity key.
- **Tenancy.** One organization, as the siblings assume, but dataset is in every
  path and every access check, so that a boundary between business units, or later
  between tenants, is a rule over datasets and not a redesign.

## 12. Code

A Cargo workspace, split so the engine can be embedded and tested without a server:

| Crate | Holds |
|---|---|
| `helios-types` | Record, event, entity, edge, signal; Arrow schemas for OCSF classes |
| `helios-wal` | Segments on object storage |
| `helios-ingest` | Receivers |
| `helios-parse` | Parsers, template miner, mappings |
| `helios-resolve` | Bindings and entity resolution |
| `helios-store` | Parts, indexes, compaction, catalog |
| `helios-graph` | Edge derivation, summaries, traversal |
| `helios-detect` | Sigma front end, matcher, correlation operators, pattern compiler, model interface, replay |
| `helios-query` | DataFusion integration, search form, graph table functions |
| `helios-feeds` | Reading and publishing the family's feeds |
| `helios-server` | API, MCP, roles, configuration |
| `helios` | The binary |

Expected dependencies: `tokio`, `arrow`, `parquet`, `datafusion`, `object_store`,
`tonic` for OTLP, `tantivy` behind a feature, `aho-corasick` and `regex-automata` for
the matcher. Each is a choice to confirm when its crate is first written.

## 13. Phasing

1. **A log store.** HTTP and syslog in; WAL; Parquet parts on local disk; SQL out.
   One dataset, no schema beyond what the parser finds. Measure ingest and needle
   search on the NAS.
2. **Events.** OCSF mappings for the first sources (the ones the homes and Horae
   already have: UniFi, Home Assistant, `sshd`, and one cloud trail). OTLP. Indexes
   and compaction. Coverage.
3. **Rules.** Sigma single-event rules, the combined matcher, signals, replay.
   The `detections` and `series` feeds, and Horae reading them.
4. **Entities and the graph.** Bindings, Nomos's `catalog` and `structure`, edge
   events and summaries, first-seen and neighbourhood queries.
5. **Correlation and baselines.** Sigma correlations, counting baselines, signals
   accumulated into alerts and cases. The `usage` feed to Nomos.
6. **Graph patterns.** Paths and the anti-join with Nomos.
7. **Scale out.** Split roles, shared catalog, S3. Load tests at the scale-out target.
8. **Heavier models.** Sequence, embedding and graph models, each against its
   baseline.

Steps 1 to 3 need nothing from the siblings and are useful alone.

## 14. Decisions taken

| Question | Decision | When |
|---|---|---|
| Language | Rust | 2026-12-30 |
| Relation to Horae | Helios sits below it. Helios ingests, keeps, detects and publishes; Horae explains and projects. No root cause in Helios | 2026-12-30 |
| Scale | Designed to scale out over object storage; built and tested first as one binary on one node | 2026-12-30 |
| Storage | Arrow in memory, Parquet on object storage, DataFusion for queries. Helios owns the write path, indexes and catalog. No external database for events | 2026-12-30 |
| Event schema | OCSF, with the raw record kept beside it | 2026-12-30 |
| Detection content | Sigma rules and Sigma correlations read natively | 2026-12-30 |
| Ingest | OTLP logs first-class, beside HTTP, syslog, object-store pulls and Kafka | 2026-12-30 |
| Integration | The family feed convention, keyed by Nomos system ids | 2026-12-30 |

## 15. Prior art and what was taken from it

| From | Taken | Avoided |
|---|---|---|
| Splunk | Keep the raw event; search anything; detections as saved searches over history | Pricing by ingest that makes people collect less; schema only at read, so every query pays for parsing |
| Elastic Security | A common schema (ECS); sequences in EQL | An inverted index on everything, costing more than the data |
| CrowdStrike LogScale (Humio) | No full index: filters over compressed segments on object storage; live queries as the same query | A closed format |
| Google SecOps (Chronicle) | An entity context graph beside events; multi-event rules with a time order (YARA-L); price not tied to volume | A proprietary model (UDM) and a store nobody else can read |
| Microsoft Sentinel | One query language for hunting and detection; entity pages and UEBA built in | A pipeline language as the only way in |
| Amazon Security Lake | OCSF in Parquet on object storage as the meeting point | No detection; batch latency |
| Panther, Matano, RunReveal, Scanner | The security data lake; detections as code with tests; indexes on object storage for needle search | Detection as a scheduled query only, minutes behind |
| Quickwit, OpenObserve, Parseable, InfluxDB 3, GreptimeDB | That this can be built in Rust on Arrow, Parquet, DataFusion and tantivy; stateless nodes over object storage | General log stores with no notion of an entity |
| WarpStream and other diskless logs | A WAL written straight to object storage, so receivers hold nothing | |
| Cribl, Vector, Tenzir | Routing and shaping at the edge; mappings as data; Tenzir's OCSF pipelines | Being a pipeline product. Helios receives from them |
| Sigma, pySigma | A vendor-neutral rule format and a large body of rules | Translating to another product's query and losing what does not translate |
| Exabeam, Securonix | Peer-group baselines; a timeline per entity; risk accumulated per entity | Opaque scores a person cannot trace to events |
| Splunk risk-based alerting | Weak signals accumulating on an entity before anyone is told | Weights nobody can explain |
| Provenance-graph research (HOLMES, UNICORN, NoDoze, Kairos, and the DARPA Transparent Computing data) | Host behaviour as a causal graph; time-respecting walks; rarity of edges as the score | Models shown only on those datasets; graphs that explode without summarization |
| BloodHound | Reachability as the question; attack paths over what is permitted | No record of what was exercised |
| Raphtory, and Nomos 5.5 | Time on every edge and views as of any time; the graph engine as a projection of a store the project owns | A graph database as the record |
| Zeek, Sysmon, osquery, Falco | Sources that already emit structured, typed activity | Writing an agent |
| Drain | Templates for free text (Horae 4.2) | |
| Wazuh, Security Onion | That an open, self-hosted SIEM is wanted | An assembly of other projects' stores |
| Flink, Arroyo, Materialize | Event-time windows, watermarks, checkpointed state, incremental operators | Running a separate streaming system |

## 16. Open questions

1. **Catalog.** Embedded on one node is settled. Scaled out: PostgreSQL, or a store
   on object storage with no other dependency?
2. **Table format.** Helios's own manifests, or Iceberg from the start?
3. **Mapping language.** Mappings are data, but in what? VRL (Vector's, in Rust,
   widely known) is the candidate. A declarative table is simpler to verify and less
   able.
4. **Graph pattern language.** A form of our own, a subset of GQL or Cypher with time
   added, or SQL table functions only?
5. **A query language beside SQL.** Wanted by analysts used to SPL and KQL; a large
   surface to own.
6. **Tenancy.** Is one organization enough, as for the siblings, or will Helios be
   run for several?
7. **Who owns `usage`.** Nomos reads audit logs itself today (Nomos 6.8). Does Helios
   become its source where both run, and does Nomos keep its own readers otherwise?
8. **Response.** If Nomos owns remediation, containment (disable this session now)
   becomes a request from a Helios case to a Nomos action. Is that fast enough, and
   is it the right owner for something that is not a deviation from a norm?
9. **Cases and Horae.** Helios groups by shared entities; Horae groups anomalies by
   common ancestor (Horae 4.10). Two groupings of overlapping things need one rule
   for which a person sees.
10. **Where Horae's detection stops.** Horae detects departures from a forecast on
    any series. Rate anomalies on log sources are sent to it (7.4). Is there any
    forecasting Helios must do itself, for latency?
11. **Entities Nomos does not know.** External addresses, domains, file hashes. They
    are most of the nodes in the graph and are not inventory. Helios's own, with no
    lead to Nomos?
12. **Threat intelligence.** Indicator feeds as a dataset joined at ingest, at query,
    or both; and retro-matching new indicators against history.
13. **Personal data.** Logs name people. Retention and access per dataset is the
    start; what else do the homes and a company each need?
14. **Licence.** The siblings are MIT.
15. **What "massive" is.** The targets in 6.4 are guesses. Which real estate sets the
    first number that has to be met?
