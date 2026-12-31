#!/bin/sh
# Fuzzes every target, or the ones named, for a number of seconds each.
#
#   fuzz/run.sh                     every target, 60 seconds each
#   fuzz/run.sh 600                 every target, ten minutes each
#   fuzz/run.sh 600 parse_syslog    one target
#
# What a run learns is kept in fuzz/corpus, so the next run starts from it. An
# input that fails is written to fuzz/artifacts with the command to replay it.
set -eu
cd "$(dirname "$0")"

seconds=${1:-60}
[ $# -gt 0 ] && shift
case $seconds in
    '' | *[!0-9]*) echo "usage: $0 [seconds] [target...]" >&2; exit 2 ;;
esac
targets=${*:-$(cargo fuzz list)}

cargo fuzz build

failed=
for target in $targets; do
    echo "== $target"
    mkdir -p "corpus/$target"
    set -- "corpus/$target"
    [ -d "seeds/$target" ] && set -- "$@" "seeds/$target"
    # An input that takes ten seconds is a failure too: these parsers read
    # whatever the network sends.
    cargo fuzz run "$target" "$@" -- -max_total_time="$seconds" -max_len=65536 -timeout=10 \
        || failed="$failed $target"
done

if [ -n "$failed" ]; then
    echo "failed:$failed" >&2
    exit 1
fi
echo "every target ran clean for $seconds seconds"
