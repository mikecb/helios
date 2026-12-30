# Helios

A security event platform in Rust: it takes in every log an estate produces, keeps
it in an open format, turns it into events in one schema, derives from those the larger things that
happened, folds them into a graph of who did what to what over time, and runs rules
and models over all of it.

It sits below [Horae](https://github.com/mikecb/horae), which explains and projects,
and beside [Nomos](https://github.com/mikecb/nomos), which says what exists and what
is permitted.

Nothing is built yet. Start with [DESIGN.md](DESIGN.md).

MIT licensed.
