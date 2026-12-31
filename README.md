# Helios

[![CI](https://github.com/mikecb/helios/actions/workflows/ci.yml/badge.svg)](https://github.com/mikecb/helios/actions/workflows/ci.yml)

A security event platform in Rust: it takes in every log an estate produces, keeps
it in an open format, turns it into events in one schema, derives from those the larger things that
happened, folds them into a graph of who did what to what over time, and runs rules
and models over all of it.

It sits below [Horae](https://github.com/mikecb/horae), which explains and projects,
and beside [Nomos](https://github.com/mikecb/nomos), which says what exists and what
is permitted.

The design is in [DESIGN.md](DESIGN.md). Of its nine steps the first is built, a
single-node log store, and the second is under way: mappings from a source's
records to OCSF events exist and are tested, and are not yet run on what arrives.

## What runs today

Records come in over HTTP and syslog, are written to a write-ahead log before they
are acknowledged, and can be queried with SQL within a fraction of a second. About
once a minute they are committed to an Apache Iceberg table of Parquet files on
local disk, with a SQLite catalog beside it. There is no schema yet beyond what the
parser finds, no index, no compaction, no rules and no graph.

```bash
cargo build --release
```

```bash
./target/release/helios serve --data-dir ./data --syslog-udp 127.0.0.1:5514 --syslog-tcp 127.0.0.1:5514
```

Send it something, one JSON object to a line, into a dataset you name:

```bash
curl -sS --data-binary @events.jsonl 'http://127.0.0.1:8760/v1/ingest/okta'
```

```bash
logger --server 127.0.0.1 --port 5514 --udp 'Failed password for root from 203.0.113.9'
```

And ask:

```bash
./target/release/helios query "SELECT time, dataset, json_get(raw, 'actor.name') AS who FROM events WHERE raw LIKE '%FAILURE%' ORDER BY time DESC LIMIT 20"
```

### In

| Route | Takes |
|---|---|
| `POST /v1/ingest/{dataset}` | JSON Lines. `?format=text` for free text, `?source=` to name the sender |
| `POST /services/collector/event` | Splunk HTTP Event Collector events, which most shippers can send. The dataset is the event's `index`, else its `sourcetype`, else `hec` |
| syslog, UDP and TCP | RFC 5424 and RFC 3164; over TCP, newline-ended or octet-counted |

A `200` means the records are on disk. When Helios cannot keep up it answers `429`
and the sender should try again; over TCP syslog it stops reading; over UDP, which
has no way to push back, it drops and counts the drop against the source. A record
that cannot be read as its format is kept anyway, with the reason beside it.

### Out

`POST /v1/query` takes one SQL statement (DataFusion's dialect) and returns JSON
Lines. Queries can only read. One table, `events`:

| Column | |
|---|---|
| `time` | When it happened, by the record's own account; when it was received, if the record does not say or says something more than 400 days old or a day ahead |
| `received_at` | When Helios received it |
| `dataset`, `source`, `format` | Where it was put, who sent it, and `json`, `syslog` or `text` |
| `raw` | The record as received |
| `fields` | What the syslog parser found (host, app, severity, message and so on), as JSON. Null for a JSON record, whose `raw` already is one |
| `error` | Why the record could not be read, or why its own time was not used |
| `raw_bytes` | The exact bytes, only where they were not UTF-8 |

`json_get(text, 'a.b.0.c')` reaches into `raw` or `fields`. `GET /v1/stats` reports
what was received, refused, buffered and flushed.

### Guarding it

Helios listens on `127.0.0.1` unless told otherwise. Set `HELIOS_TOKEN` and every
HTTP request must carry it (`Authorization: Bearer`, or `Splunk` as collector
clients send). It refuses to listen beyond the machine without a token unless
`--allow-unauthenticated` is given. Syslog has no authentication and no TLS yet.

### Mappings

A source is described by a **pack**: for each of its datasets a mapping, written in
[VRL](https://vrl.dev), from the source's records to
[OCSF](https://schema.ocsf.io) events, and sample records with the event each must
become. The first is [packs/sshd](packs/sshd). To check one, and to see what a
mapping makes of each sample:

```bash
./target/release/helios pack test packs/sshd --show
```

A mapping takes what it understands from the record and Helios keeps the rest, so a
field nobody mapped is never lost; a mapping that fails on a record costs that
record its class and nothing else. [packs/README.md](packs/README.md) is how to
write one.

`helios serve` does not use packs yet: records still land as phase 1 stored them.
That is the next piece.

### What it does not do yet

- Files are never compacted and snapshots never expired, so a store that runs for
  months collects small files and metadata. That is step 2.
- A search for a string reads every row in the time range. Indexes are step 2.
- RFC 3164 syslog times carry no zone or year: UTC and the nearest year are assumed.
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

The compiler is pinned in `rust-toolchain.toml`, so a checkout and CI build with the
same one; `rustup` fetches it on first use.

Everything that reads bytes from outside (the parsers, the syslog and HTTP framing,
the write-ahead log's reader, `json_get`, and the records a mapping is run on) is
also fuzzed, briefly on each pull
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
- **Needle search.** Finding one string in 5 million events (2.4 GB raw) took 2.7 s,
  and in 10 million 5.4 s: about 0.9 GB of raw log a second, in a straight line,
  because there is no index and the table is read as a single stream. Naming the
  dataset cut it to a third. That is seconds for days of a home's logs and not for
  thirty, so the indexes of step 2 are needed at home scale too, not only at 20 TB.
- **Reaching into JSON.** A filter on two `json_get` calls took 8 s over 5 million
  events, three times the cost of the string search, since each call parses the
  record. This is what a schema is for.
- **Restart.** 70 ms after a clean stop. After `kill -9` with 800,000 acknowledged
  records not yet in the table (208 MB of log), 0.7 s, with every record present
  once.

- **Mapping.** `helios pack measure packs/sshd` maps about 70,000 records a second on one
  core: syslog lines of about a hundred bytes, each tried against up to six regular
  expressions, parsed, mapped to OCSF and built into columns. Parsing the same
  lines alone is over a million a second, so mapping is by far the dearest thing
  done to a record. It divides across cores. DESIGN 5.2 has where the time goes.

Not measured: real logs, syslog at a rate, a run of hours (so nothing is known
about many small files or a long history of snapshots), and reads from a cold disk.

MIT licensed.
