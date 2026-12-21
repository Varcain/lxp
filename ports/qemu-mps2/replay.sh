#!/bin/bash
# Run from ports/qemu-mps2 with a compiled FDPIC guest.
set -euo pipefail

runner=(bash run.sh)
if [[ ${1:-} == --capture ]]; then
    if (( $# != 3 )); then
        echo "usage: bash replay.sh --capture APP INPUT" >&2
        exit 2
    fi
    runner+=(--capture)
    shift
elif (( $# < 3 )); then
    echo "usage: bash replay.sh APP INPUT LINE..." >&2
    echo "       bash replay.sh --capture APP INPUT" >&2
    exit 2
fi
app=$1
input=$2
shift 2
for file in "$app" "$input"; do
    if [[ ! -f "$file" ]]; then
        echo "not a regular file: $file" >&2
        exit 2
    fi
done

work=$(mktemp -d ./.replay.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
(cd "$work" && cpio -id bin lib 'lib/*') < guest/rootfs_m3.cpio
cp -- "$app" "$work/bin/app"
cp -- "$input" "$work/input"
(cd "$work" && find bin lib input | cpio -o -H newc > demo.cpio)

M=app M3_CPIO="$work/demo.cpio" EXPECT="${1:-}" "${runner[@]}" > "$work/runner.log" 2>&1 || {
    status=$?
    cat "$work/runner.log" || true
    if mv -fT -- "$work/runner.log" "$input.failed.log"; then
        echo "Saved runner transcript to $input.failed.log" >&2 || true
    fi
    exit "$status"
}
cat build/app.log
cp -T -- build/app.log "$input.log"
if (( $# == 0 )); then
    exit 0
fi
if printf '%s\n' "$@" | diff -u -- - "$input.log"; then
    echo "PASS: replay matched all lines"
else
    status=$?
    echo "FAIL: replay comparison failed"
    exit "$status"
fi
