"""Reads a table Helios wrote with PyIceberg, and says whether it is what
Helios said it wrote.

Helios writes the commit that replaces small files with one itself, since the
Rust library has none (DESIGN 16). A commit the library that wrote it can
read back proves little. This is the other reader.

    cargo run -q -p helios-store --example compacted -- "$dir" > expected.json
    python interop/read.py expected.json
"""

import json
import pathlib
import sys

from pyiceberg.table import StaticTable


def newest_metadata(table: pathlib.Path) -> pathlib.Path:
    files = (table / "metadata").glob("*.metadata.json")
    return max(files, key=lambda p: int(p.name.split("-", 1)[0]))


def main() -> int:
    expected = json.loads(pathlib.Path(sys.argv[1]).read_text())
    table = StaticTable.from_metadata(str(newest_metadata(pathlib.Path(expected["table"]))))
    wrong = []

    def check(what, got, want):
        if got != want:
            wrong.append(f"{what}: {got!r}, and Helios said {want!r}")

    snapshots = sorted(table.snapshots(), key=lambda s: s.sequence_number)
    check("snapshots", len(snapshots), len(expected["snapshots"]))
    parent = None
    for snapshot, want in zip(snapshots, expected["snapshots"]):
        name = f"snapshot {snapshot.sequence_number}"
        check(f"{name} operation", snapshot.summary.operation.value, want["operation"])
        check(f"{name} parent", snapshot.parent_snapshot_id, parent)
        parent = snapshot.snapshot_id
        # Every row of every snapshot, read from the files it names.
        rows = table.scan(snapshot_id=snapshot.snapshot_id).to_arrow()
        check(f"{name} rows", rows.num_rows, want["rows"])
        check(f"{name} distinct rows", len(set(rows.column("raw").to_pylist())), want["rows"])
        check(f"{name} total-records", int(snapshot.summary["total-records"]), want["rows"])

    check("current snapshot", table.current_snapshot().snapshot_id, parent)
    # The live files, as the manifests give them, and what they add up to.
    files = table.inspect.files().to_pylist()
    check("live files", len(files), expected["files"])
    check("rows in live files", sum(f["record_count"] for f in files), expected["snapshots"][-1]["rows"])
    summary = table.current_snapshot().summary
    check("total-data-files", int(summary["total-data-files"]), expected["files"])
    check("total-files-size", int(summary["total-files-size"]), sum(f["file_size_in_bytes"] for f in files))
    # Entries carried over keep the sequence number of the commit that added
    # their file, and none is newer than the table.
    entries = table.inspect.entries().to_pylist()
    last = table.metadata.last_sequence_number
    for entry in entries:
        if entry["sequence_number"] is None or not 0 < entry["sequence_number"] <= last:
            wrong.append(f"an entry with sequence number {entry['sequence_number']!r}")
    # Status 2 marks a file the newest snapshot took out: the last
    # compaction's inputs. The rest are the live files.
    removed = [e for e in entries if e["status"] == 2]
    check("live entries", len(entries) - len(removed), expected["files"])
    check("entries for files replaced", len(removed), expected["replaced"])
    for entry in removed:
        check("who removed it", entry["snapshot_id"], table.current_snapshot().snapshot_id)
    # A filter on time is answered from the partitions.
    noon = table.scan(row_filter="time < '2026-12-30T13:00:00+00:00'").to_arrow()
    check("rows before one o'clock", noon.num_rows, 24 + 4)

    for line in wrong:
        print("WRONG", line)
    if not wrong:
        print(f"PyIceberg read {len(snapshots)} snapshots as Helios wrote them")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
