#!/bin/sh
# Starts a private broker and measures it. Usage: run.sh BIN_DIR [ipc_bench options]
set -e
bin=$1
shift
dir=$(mktemp -d)
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -rf "$dir"' EXIT

"$bin/ipc_controller" -s "$dir/socket" -l error &
pid=$!
while [ ! -S "$dir/socket" ]; do sleep 0.05; done
"$bin/ipc_bench" -s "$dir/socket" "$@"
