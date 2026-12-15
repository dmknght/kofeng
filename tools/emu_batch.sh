#!/usr/bin/env bash
# Run one emulator process per file and mirror the input tree under the log directory.
set -euo pipefail

usage() {
    echo "Usage: $0 [--db DIR] [--examiner PATH] [--timeout SECONDS] INPUT_DIR LOG_DIR"
    echo "Defaults: build/release/{databases,bin/kofexaminer}, 120 seconds per file (0 disables timeout)."
}

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
db=$root/build/release/databases
examiner=$root/build/release/bin/kofexaminer
seconds=120
while (($#)); do
    case $1 in
        --db)       db=${2:?Missing database directory} ;;
        --examiner) examiner=${2:?Missing kofexaminer path} ;;
        --timeout)  seconds=${2:?Missing timeout} ;;
        -h|--help)  usage; exit 0 ;;
        --)         shift; break ;;
        -*)         usage >&2; exit 2 ;;
        *)          break ;;
    esac
    shift 2
done
if [[ $# != 2 || ! $seconds =~ ^[0-9]+$ ]]; then
    usage >&2
    exit 2
fi
[[ -x $examiner && -f $examiner ]] || { echo "Cannot run $examiner" >&2; exit 2; }
[[ -d $db ]] || { echo "Missing database directory: $db" >&2; exit 2; }
[[ -d $1 ]] || { echo "Missing input directory: $1" >&2; exit 2; }
input=$(realpath -- "$1")
mkdir -p -- "$2"
out=$(realpath -- "$2")
[[ ! $input -ef $out ]] || { echo "Use a separate log directory." >&2; exit 2; }

# Keep partial logs on failure. Publish each log only after the process exits.
tmp=$(mktemp -d -- "$out/.emu.XXXXXXXX")
trap 'rm -f -- "$tmp/report" "$tmp/stderr"; rmdir -- "$tmp"' EXIT
ulimit -c 0
total=0
failed=0
shopt -s lastpipe
find "$input" -type d -samefile "$out" -prune -o -type f -print0 |
while IFS= read -r -d '' file; do
    rel=${file#"${input%/}/"}
    log=$out/$rel.log
    mkdir -p -- "${log%/*}"
    ((++total))
    printf '[%d] %q\n' "$total" "$rel"
    status=0
    timeout -k 5s "${seconds}s" "$examiner" --emu --db "$db" --log "$tmp/report" "$file" \
        </dev/null 2>"$tmp/stderr" || status=$?
    cat "$tmp/stderr" >>"$tmp/report"
    if ((status)); then
        ((++failed))
        printf '\n[batch] exit=%d\n' "$status" >>"$tmp/report"
        printf '  Failed (exit %d): %q\n' "$status" "$rel" >&2
    fi
    mv -fT -- "$tmp/report" "$log"
done
printf 'Files: %d | Failed: %d | Logs: %s\n' "$total" "$failed" "$out"
((failed == 0))
