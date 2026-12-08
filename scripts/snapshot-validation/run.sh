#!/usr/bin/env bash
#
# Drive `phantom snapshot` over a curated list of repositories and dump
# per-repo JSON results. Read by `aggregate.sh` to produce
# docs/SNAPSHOT-VALIDATION.md.
#
# Idempotent: repos are cloned once into target/snapshot-validation-cache/,
# subsequent runs reuse the cache. Uses full clones (no --filter): blobless
# clones save bandwidth up front but trigger lazy on-demand fetches during
# `git log --name-only`, which makes the run brittle on flaky networks.
# Full clones cost a few hundred MB total and execute reliably offline once
# done.
#
# Per-repo errors are caught and logged so one bad repo does not abort the
# whole run.
#
# Usage:
#   ./run.sh                  # full list
#   ./run.sh serde tokio      # subset by nickname

set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
REPOS_FILE="$HERE/repos.tsv"
CACHE_DIR="$ROOT/target/snapshot-validation-cache"
RESULTS_DIR="$HERE/results"
PHANTOM_BIN="$ROOT/target/release/phantom"

mkdir -p "$CACHE_DIR" "$RESULTS_DIR"

if [ ! -x "$PHANTOM_BIN" ]; then
    echo "Building phantom (release)…" >&2
    (cd "$ROOT" && cargo build --release --bin phantom)
fi

echo "phantom: $("$PHANTOM_BIN" --version)"
echo "cache:   $CACHE_DIR"
echo "results: $RESULTS_DIR"
echo

# Build a "wanted" set from CLI args; empty means "all".
declare -A wanted=()
for n in "$@"; do
    wanted["$n"]=1
done

process_repo() {
    local nick="$1" url="$2" ref="$3" category="$4" note="$5"
    local repo_dir="$CACHE_DIR/$nick"
    local out_file="$RESULTS_DIR/$nick.json"

    if [ "${#wanted[@]}" -gt 0 ] && [ -z "${wanted[$nick]:-}" ]; then
        return 0
    fi

    printf '\033[1m▶ %s\033[0m (%s)  %s\n' "$nick" "$category" "$note"

    if [ ! -d "$repo_dir/.git" ]; then
        echo "  clone $url"
        if ! git clone --quiet "$url" "$repo_dir"; then
            echo "  ✗ clone failed; skipping"
            return 0
        fi
    elif git -C "$repo_dir" config --get remote.origin.promisor 2>/dev/null | grep -q true; then
        # An older partial-clone is in the cache; nuke and re-clone fully so
        # `git log --name-only` does not trigger lazy fetches that can fail
        # on flaky networks.
        echo "  cache was a partial clone; re-cloning fully…"
        rm -rf "$repo_dir"
        if ! git clone --quiet "$url" "$repo_dir"; then
            echo "  ✗ re-clone failed; skipping"
            return 0
        fi
    else
        echo "  cached"
    fi

    if [ -n "$ref" ] && [ "$ref" != "-" ]; then
        echo "  checkout $ref"
        if ! git -C "$repo_dir" -c advice.detachedHead=false checkout --quiet "$ref"; then
            echo "  ✗ checkout failed; skipping"
            return 0
        fi
    fi

    # We run BOTH modes so the aggregator can show the v0.1 absolute regime's
    # findings (the noisy baseline) next to the new auto regime's findings
    # (relative scoring + shape filter). That comparison is the validation.
    for mode in auto absolute; do
        local mode_file="$RESULTS_DIR/$nick.$mode.json"
        echo "  running phantom snapshot --mode $mode…"
        if ! "$PHANTOM_BIN" --format json --fail-on never \
            snapshot "$repo_dir" --min-commits 10 --mode "$mode" \
            > "$mode_file" 2>/tmp/phantom-snapshot-err.$$
        then
            echo "  ✗ snapshot failed:"
            sed 's/^/      /' /tmp/phantom-snapshot-err.$$
            rm -f "$mode_file"
        else
            echo "  ✓ $mode_file"
        fi
        rm -f /tmp/phantom-snapshot-err.$$
    done
    echo
}

while IFS=$'\t' read -r nick url ref category note || [ -n "$nick" ]; do
    case "$nick" in
        ''|\#*) continue ;;
    esac
    process_repo "$nick" "$url" "$ref" "$category" "$note"
done < "$REPOS_FILE"

echo "done."
