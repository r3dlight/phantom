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
PIN_DIR="$ROOT/target/snapshot-validation-pinned"
RESULTS_DIR="$HERE/results"
PHANTOM_BIN="$ROOT/target/release/phantom"

mkdir -p "$CACHE_DIR" "$PIN_DIR" "$RESULTS_DIR"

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

    # `phantom snapshot` reads every ref (`git log --all`), so checking the
    # tag out is not enough: later branches and tags would still be counted
    # and the figures would drift each time upstream moves. Build a second
    # repository that holds nothing but the history reachable from `ref`.
    local scan_dir="$repo_dir"
    if [ -n "$ref" ] && [ "$ref" != "-" ]; then
        local pin_dir="$PIN_DIR/$nick"
        rm -rf "$pin_dir"
        if ! git init --quiet "$pin_dir" \
            || ! git -C "$pin_dir" fetch --quiet --no-tags "$repo_dir" "$ref" \
            || ! git -C "$pin_dir" update-ref refs/heads/pinned \
                "$(git -C "$pin_dir" rev-parse 'FETCH_HEAD^{commit}')"
        then
            echo "  ✗ could not pin history at $ref; skipping"
            return 0
        fi
        git -C "$pin_dir" symbolic-ref HEAD refs/heads/pinned
        echo "  pinned at $ref ($(git -C "$pin_dir" rev-parse --short HEAD))"
        scan_dir="$pin_dir"
    fi

    # We run BOTH modes so the aggregator can show the v0.1 absolute regime's
    # findings (the noisy baseline) next to the new auto regime's findings
    # (relative scoring + shape filter). That comparison is the validation.
    local err_file
    err_file="$(mktemp)"
    for mode in auto absolute; do
        local mode_file="$RESULTS_DIR/$nick.$mode.json"
        echo "  running phantom snapshot --mode $mode…"
        if ! "$PHANTOM_BIN" --format json --fail-on never \
            snapshot "$scan_dir" --min-commits 10 --mode "$mode" \
            > "$mode_file" 2>"$err_file"
        then
            echo "  ✗ snapshot failed:"
            sed 's/^/      /' "$err_file"
            rm -f "$mode_file"
        else
            echo "  ✓ $mode_file"
        fi
    done
    rm -f "$err_file"
    echo
}

while IFS=$'\t' read -r nick url ref category note || [ -n "$nick" ]; do
    case "$nick" in
        ''|\#*) continue ;;
    esac
    process_repo "$nick" "$url" "$ref" "$category" "$note"
done < "$REPOS_FILE"

echo "done."
