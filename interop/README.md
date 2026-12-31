# Read by another implementation

Helios writes one kind of Iceberg commit itself: the one that replaces an hour's
small files with one (`crates/helios-store/src/compact.rs`). Iceberg's Rust library
has no such commit yet. That the library can read back what was written beside it
proves little, so here a second implementation reads it.

```bash
dir=$(mktemp -d)
cargo run -q -p helios-store --example compacted -- "$dir/store" > "$dir/expected.json"
python3 -m venv "$dir/venv"
"$dir/venv/bin/pip" install -q -r interop/requirements.txt
"$dir/venv/bin/python" -I interop/read.py "$dir/expected.json"
```

The example appends to a table, compacts it, appends late rows and compacts again,
and prints what each snapshot should hold. `read.py` reads every snapshot with
[PyIceberg](https://py.iceberg.apache.org) and checks the rows, the chain of
snapshots, the summaries, the live files, the sequence numbers of files carried
over, and a filter answered from the partitions. CI runs it on every pull request.
