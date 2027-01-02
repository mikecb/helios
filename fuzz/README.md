# Fuzzing

Helios reads bytes from anyone who can reach its ports and, after a crash, from its
own disk. These targets throw made-up input at each place that happens, looking
for a panic, a hang, or a broken promise.

| Target | What is fed in | What must hold |
|---|---|---|
| `parse_syslog` | A syslog message and a time received | No panic. The fields are one JSON object. A record that could not be read claims no time |
| `parse_json` | A JSON record | No panic. It is in error exactly when it is not a JSON object |
| `parse_time` | A time as text, and as a number | No panic. A time that parses, written out and read again, is the same instant |
| `json_path` | A document and a path, as `json_get` takes them | No panic. Nothing is found in what is not JSON. A key with no dot is looked up as it stands |
| `wal_decode` | A log segment as a crash might leave it | It is refused, or it is exactly the encoding of the records read from it |
| `wal_roundtrip` | Records | They are read back the same. One flipped bit is noticed |
| `syslog_frames` | A TCP stream, and how the network cut it up | No panic, no message over the limit, always progress, and the same messages however it was cut |
| `http_lines` | A JSON Lines request body | The records are the body's lines, in order, with only blank ones left out |
| `http_collector` | A Splunk collector request body | Each event is an object, and is exactly the bytes sent for it. A body that is not all events yields none |
| `otlp_logs` | An OTLP logs request, as protobuf or as JSON | Each log record in it becomes one record: a JSON object, filed under a dataset's name, whose time reads back as the time the sender gave |
| `events` | Records of any format, received at any time | Each becomes one row. The row holds the bytes that arrived. Its time is near the time received |
| `map_records` | Records, run through the `sshd` mapping or through one that hands whatever a record holds to columns of every type | Each becomes one row that fits its table, in a class OCSF has, with a time near the time received and the record kept beside it, exactly. The rows can be arranged for a table that keeps its columns in another order and has one more. The same records are the same rows |
| `sigma_rules` | A Sigma rule's text, and events to run it on | No panic in reading, compiling or running it. A rule that is refused leaves nothing behind. The same rule twice asks its questions once. What a rule says of an event does not depend on the events beside it. The matcher says what the plain evaluator says |
| `derive_aggregate` | Events, an aggregate's window, wait and bound, and how the events are shuffled and cut into batches | The groups told of are the same in any order, however the events are cut, and with a stop and a start between two batches. Fed by a clock that only goes forward, a window is told of as closed once, one told of while open closes, and every event read is in a group told of or counted as left out |
| `derive_ordered` | Events, a span, a state change, a sequence or a fusion over them, and how the events are shuffled and cut into batches | The same events give the same events made in any order of arrival, however they are cut, and with a stop and a start between two batches. A span told of as open is closed once, and no longer than it may be. Every event taken is in a span or counted as fitting none. A sequence is found exactly where trying every way finds one. Every account a fusion takes is in one event |
| `derive_rate` | How many events each of a few keys had and when, how the clock went forward, and where Helios stopped and started | A rate that left what is usual is told of once as open and ended once, under one id, and a key has one open at a time. What is told is the same with a stop and a start anywhere. At the end of time nothing is open and no key is held |
| `graph_baselines` | Edges between a few accounts, addresses and hosts, told of a minute at a time as the clock goes forward by minutes and by days | What the baselines find of each row, an edge that is new where few are and an hour a subject is not seen near, is what going through every row told before it finds. It is found the same when asked again: once the graph has the row, once it has everything that came after, and once its stretches are widened |
| `graph_bindings` | What is said of a few names, some of them each other's meanings: that one means something for so long, or stopped, at times that go forward and sometimes back | What a name meant at any moment is what the last thing said and taken before then says, and it never means two things at once. What is said again changes nothing, what is older than what is known is left out, an ending by something that does not have the name ends nothing, names that mean each other in a circle are followed and stop, and what is kept reads back the same |
| `graph_edges` | Rows of edges between a few entities, in any order and some given twice, with the clock going forward and the stretches widened along the way | What the graph says of every pair, and of everything each entity did, is what the rows say, each counted once: no widening loses a count or a first or last time, a row given again adds nothing, and past the most edges a new one is not held and an old one still grows |
| `graph_estate` | Lines of Nomos's `catalog`, `inventory-changes` and `structure` feeds, of any shape and in any order, each asked of one of the three | Every line is taken, left as not understood, or not held for want of room, and counted once as one of them. What is kept and read back holds as many systems, items and relationships, and says of every hardware address what was said of it before |
| `graph_patterns` | Logins from a few addresses to a few hosts at minutes of half a day, some refused | A pattern that asks which other hosts refused an address in the hour before it was let in is answered just the hosts that did, as working it out from the rows finds them, and finds what it says just when there are enough. Nothing it is asked about makes the rule fail, and nothing is said to be unknown where every answer is whole |
| `graph_profiles` | What a few accounts did, on which days and at what hours, one of them to ask about and a time | A profile counts what counting by hand does, hour by hour and day by day; one account resembles another just when the other resembles it, and takes turns just when the other does; and every pair there is says what asking each of its ends does |
| `graph_reach` | What a few accounts and hosts did to each other, some of it refused, one of them to begin from and how many steps | What is within reach is what following every edge that worked, and every account back from what it logs in to, finds: the same things, each at its fewest steps and reached from something one step nearer, and further to go said just when one step more would find something new |
| `graph_rings` | What a few accounts used and did to each other | The rings found are the sets that joining every two tied by a half gives, worked out by hand; no account is in two; every tie in a ring is between two of its members and comes to what its parts do; a mark is carried by two members at least; and a ring that stands is found again no smaller |
| `graph_scheduled` | Logins from a few addresses over eight days, some refused | A pattern on a schedule that is asked of every address over three days is asked about just the addresses that did anything in them, is told of each how often it was refused and on how many days as counting the rows finds, and finds what it says just of those it is so of. It is asked of no edge, and nothing it is asked about makes the rule fail |
| `graph_shares` | What a few accounts used and logged in to, however it went, one of them to ask about, a bound and a time | What it shares is what comparing every two accounts' things by hand gives: the same others through the same things, each weighing one over how many others carry it, nothing through a thing too many carry or that was only refused, and every tie says what each of its ends does |
| `graph_walks` | Edges between a few hosts at minutes of a few days, where to begin and end, how many steps, and a time to keep to | What followed from a host, and how it came about, is what trying every edge at every step finds: the same hosts, each at the same time, and further to go said just when one step more would find something better. A path is found just when the walk reaches its end, and is a chain of edges that were told of, each no earlier than the last. Once stretches are widened, a walk says nothing was reached that was not, and nothing sooner than it could have been |
| `model_sequence` | What a few entities did at minutes of forty days, the model's order and run, how far back is judged, and who was said of before | After any context the chances of everything seen, and of one thing that never was, come to one, so that no surprise is below nought or without end. The same things told in another order are judged the same. Nobody is said of where too little is usual to draw a line through; who is said of scored beyond the line, and is said of once |
| `model_embedding` | Which of a few texts a few entities used at minutes of forty days, whether a text is weighed against the entity's own past, everybody's or texts that are known, how far back is judged, who was said of before, and numbers to give it in place of those of its texts | Against its own past, what is said of an entity is what working it out by hand says: the most any text of a period is unlike every text the entity used in an earlier one, and how many of the period's texts it never used. The same things told in another order are judged the same. Nobody is said of where too little is usual to draw a line through; who is said of scored beyond the line, and is said of once. Numbers that are not the numbers of its texts are taken or refused, and never stop it |
| `model_link` | What a few accounts logged in to at minutes of forty days, how far back is judged, and who was said of before | What is said of an account is what working it out by hand says, looking through everything again for each period in place of keeping a graph: the edges new to it, each with the chance those like it give it, added up. The same rows told in another order are judged the same. Nobody is said of where too little is usual to draw a line through; who is said of scored beyond the line, and is said of once. A host nobody had logged in to is not weighed |
| `indicators` | A feed of indicators, a line each | No panic. What is read is written the one way it is kept, and read again is itself. Each marks its own value; an address marks only what is in its network, and a domain only itself and what is under it |
| `word_filter` | The records of a data file, and something to search them for | If any record holds it, as `has_word` reads "holds", the file's filter of words says the file could |

Not fuzzed: SQL, which is DataFusion's parser and planner and has its own.

A mapping's own text is not fuzzed, nor a derivation's, whose `emit` is one, and that
is a decision and not an omission. VRL's compiler was not written for hostile programs: a chain of a few hundred
operators takes it seconds, since its time grows with the cube of the chain, and
deep nesting overflows its stack. So a mapping nobody has approved is compiled and
tested in a process of its own (`helios pack test`), which can be given limits and
killed, and the server compiles only what a person has approved (DESIGN 5.2).

## Running

It needs a nightly compiler, pinned in `rust-toolchain.toml` here and fetched by
`rustup` on first use, and `cargo-fuzz`:

```bash
cargo install cargo-fuzz --locked
```

Every target for a minute each, or for as long as you say, or only some:

```bash
fuzz/run.sh
```

```bash
fuzz/run.sh 600 parse_syslog syslog_frames
```

What a run learns is kept in `fuzz/corpus` and the next run starts from it. The
examples in `fuzz/seeds` are read as well, so that a new checkout starts from real
messages and not from nothing.

CI runs every target for thirty seconds on a pull request that touches the crates
or this directory, and for five minutes every night.

## When one fails

The input is written to `fuzz/artifacts/<target>/` and the log ends with the
command that replays it, of the form:

```bash
cd fuzz && cargo fuzz run parse_syslog artifacts/parse_syslog/crash-0123abcd
```

Fix the code or, if the promise was wrong, the target. Then add a test beside the
code with that input, so that the ordinary test run keeps it fixed without a
fuzzer.

## What it has found

- The collector endpoint took a JSON array for an event and read its elements in
  order as the index, the source type and the host.
- A record whose time received lay outside the calendar could not be made into a
  row, which would have stopped everything behind it.

And what writing the mapper's target found before the fuzzer ran, by trying VRL's
functions against the inputs a target would make:

- Four functions (`parse_xml`, `parse_ruby_hash`, `unflatten`, and `set` with a
  path from the record) go as deep into the stack as their input is nested, which
  ends the process. They are not offered to mappings.
- A value nested deeper than the stack ended the process when it was written out
  or freed. What a program leaves is now measured before anything walks it.
- VRL reads a time with no zone in the zone of the machine. Mappings are given UTC.

## Adding a target

Put it in `fuzz_targets/`, add a `[[bin]]` for it to `Cargo.toml`, and give it a
row above. State what must hold and check it: a target that only looks for panics
finds half of what one with a promise to break does.
