#!/usr/bin/env bash
#
# Read per-repo JSON results produced by `run.sh` and emit a single
# markdown report at docs/SNAPSHOT-VALIDATION.md. The report compares
# `--mode auto` (new default) against `--mode absolute` (v0.1 behaviour)
# per repository and computes the noise-reduction ratio.

set -euo pipefail

# Decimal points whatever the caller's locale (awk prints `19,8%` in fr_FR).
export LC_NUMERIC=C

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
REPOS_FILE="$HERE/repos.tsv"
RESULTS_DIR="$HERE/results"
OUT_FILE="$ROOT/docs/SNAPSHOT-VALIDATION.md"

mkdir -p "$(dirname "$OUT_FILE")"

if ! command -v jq >/dev/null 2>&1; then
    echo "error: jq is required for aggregation" >&2
    exit 1
fi

phantom_ver="$("$ROOT/target/release/phantom" --version 2>/dev/null | awk '{print $2}' || echo unknown)"
generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# JSON helpers -------------------------------------------------------------

# jq filter: pull the snapshot-summary evidence object.
SUMMARY_FILTER='.findings[] | select(.rule=="snapshot-summary") | .evidence'

# jq filter: render one finding as a markdown bullet.
FINDING_TEMPLATE='
  .findings | map(select(.rule=="build-system-attraction")) | .[] |
  "  - **\(.severity | ascii_upcase)** `\(.evidence.author_email)` " +
  "— attraction \(.evidence.build_attraction * 100 | floor)% " +
  "over \(.evidence.n_commits) commits, " +
  "build-only \(.evidence.n_build_only_commits)/\(.evidence.n_build_commits) " +
  "(ratio \(.evidence.build_only_ratio * 100 | floor)%)" +
  (if .evidence.z_score then ", z=\(.evidence.z_score * 10 | floor / 10)" else "" end)
'

pct() {
    awk -v v="$1" 'BEGIN { if (v == "null" || v == "") print "n/a"; else printf "%.1f%%", v*100 }'
}

repo_section() {
    local nick="$1" category="$2" note="$3"
    local auto_file="$RESULTS_DIR/$nick.auto.json"
    local abs_file="$RESULTS_DIR/$nick.absolute.json"

    printf '### %s — %s\n\n_%s_\n\n' "$nick" "$category" "$note"

    if [ ! -f "$auto_file" ] || [ ! -f "$abs_file" ]; then
        printf '**Skipped:** missing result file (clone or run failed).\n\n'
        return
    fi

    local total contribs eligible regime median mad
    total=$(jq -r "$SUMMARY_FILTER | .total_commits" "$auto_file")
    contribs=$(jq -r "$SUMMARY_FILTER | .total_contributors" "$auto_file")
    eligible=$(jq -r "$SUMMARY_FILTER | .eligible_contributors" "$auto_file")
    regime=$(jq -r "$SUMMARY_FILTER | .regime" "$auto_file")
    median=$(jq -r "$SUMMARY_FILTER | (.median_attraction // null)" "$auto_file")
    mad=$(jq -r "$SUMMARY_FILTER | (.mad_attraction // null)" "$auto_file")

    local n_auto n_abs
    n_auto=$(jq '[.findings[] | select(.rule=="build-system-attraction")] | length' "$auto_file")
    n_abs=$(jq '[.findings[] | select(.rule=="build-system-attraction")] | length' "$abs_file")

    printf -- '- **Commits:** %s across %s contributors (%s eligible at ≥10 commits)\n' \
        "$total" "$contribs" "$eligible"
    if [ "$regime" = "relative" ]; then
        printf -- '- **Auto regime:** `relative` — median %s, MAD %s\n' \
            "$(pct "$median")" "$(pct "$mad")"
    else
        printf -- '- **Auto regime:** `absolute` (fallback — fewer than 3 eligible or uniform distribution)\n'
    fi
    printf -- '- **Findings — auto (v0.2 default):** %s\n' "$n_auto"
    printf -- '- **Findings — absolute (v0.1 behaviour):** %s\n' "$n_abs"
    printf '\n'

    if [ "$n_abs" -gt 0 ]; then
        printf 'Findings under `--mode absolute` (the v0.1 noise baseline):\n\n'
        jq -r "$FINDING_TEMPLATE" "$abs_file"
        printf '\n'
    fi

    if [ "$n_auto" -gt 0 ]; then
        printf 'Findings under `--mode auto` (v0.2 default):\n\n'
        jq -r "$FINDING_TEMPLATE" "$auto_file"
        printf '\n'
    fi

    # Quick verdict line.
    if [ "$n_abs" -gt "$n_auto" ]; then
        printf '> **Noise mitigation:** %s → %s findings (-%s).\n\n' \
            "$n_abs" "$n_auto" "$((n_abs - n_auto))"
    elif [ "$n_abs" -eq "$n_auto" ] && [ "$n_abs" -gt 0 ]; then
        printf '> Both regimes flag the same contributor(s).\n\n'
    elif [ "$n_abs" -eq 0 ] && [ "$n_auto" -eq 0 ]; then
        printf '> Both regimes stay quiet on this repo.\n\n'
    fi
}

# Aggregate totals as we go.
total_repos=0
total_auto=0
total_abs=0
processed_repos=()

# Body builder ------------------------------------------------------------
body="$(
    while IFS=$'\t' read -r nick url ref category note || [ -n "$nick" ]; do
        case "$nick" in
            ''|\#*) continue ;;
        esac
        repo_section "$nick" "$category" "$note"
    done < "$REPOS_FILE"
)"

# Aggregate count (re-walk JSON files; cheaper than coordinating from the loop above).
for auto_file in "$RESULTS_DIR"/*.auto.json; do
    [ -e "$auto_file" ] || continue
    nick=$(basename "$auto_file" .auto.json)
    abs_file="$RESULTS_DIR/$nick.absolute.json"
    [ -f "$abs_file" ] || continue
    total_repos=$((total_repos + 1))
    n_auto=$(jq '[.findings[] | select(.rule=="build-system-attraction")] | length' "$auto_file")
    n_abs=$(jq '[.findings[] | select(.rule=="build-system-attraction")] | length' "$abs_file")
    total_auto=$((total_auto + n_auto))
    total_abs=$((total_abs + n_abs))
    processed_repos+=("$nick")
done

if [ "$total_abs" -gt 0 ]; then
    reduction_pct=$(awk -v a="$total_auto" -v b="$total_abs" 'BEGIN { printf "%.0f", (1 - a/b)*100 }')
else
    reduction_pct=n/a
fi

# Final report -----------------------------------------------------------

# The Interpretation section is written by hand: keep the one already in the
# report instead of overwriting it. Its figures are NOT refreshed by this
# script — reread it against the new per-repo sections after each run.
PLACEHOLDER='(Manual: read the per-repo sections above and write your conclusion here.)'
interpretation="$PLACEHOLDER"
if [ -f "$OUT_FILE" ]; then
    kept="$(awk 'found { print } /^## Interpretation$/ { found = 1 }' "$OUT_FILE" | sed '1{/^$/d}')"
    if [ -n "$kept" ]; then
        interpretation="$kept"
    fi
fi

cat > "$OUT_FILE" <<EOF
# \`phantom snapshot\` — empirical validation

_Generated $generated_at by \`scripts/snapshot-validation/aggregate.sh\`. Phantom $phantom_ver._

## Question

The snapshot detector graduated to v0.2 with two noise mitigations:

1. **Relative scoring** — when a repo has ≥ 3 eligible contributors with a
   non-uniform attraction distribution, each contributor is judged against
   the repo's own median + MAD instead of the v0.1 fixed thresholds.
2. **Shape filter** — contributors whose build-touching commits are mostly
   mixed with code (\`build_only_ratio < 0.6\`) are suppressed.

The question this report answers: across a curated set of real-world
repositories, do these mitigations actually suppress the dominant
false-positive class — legitimate build-system maintainers — without
hiding signals that should fire?

## Methodology

For each repository in [\`scripts/snapshot-validation/repos.tsv\`](../scripts/snapshot-validation/repos.tsv):

1. Clone the repo (full clone) and check out the specified tag.
2. Run \`phantom snapshot --mode auto\` (the v0.2 default).
3. Run \`phantom snapshot --mode absolute\` (reproduces v0.1 thresholds:
   Medium ≥ 25 %, High ≥ 50 % build-attraction, no shape filter).
4. Compare the two finding sets per repo.

The interesting cases are repos where \`--mode absolute\` would have
fired on a contributor that \`--mode auto\` correctly suppresses.

## Aggregate

| Metric | Value |
|--------|-------|
| Repos analyzed | $total_repos |
| Findings — \`--mode absolute\` (v0.1 noise baseline) | $total_abs |
| Findings — \`--mode auto\` (v0.2 default) | $total_auto |
| Reduction | $reduction_pct% |

## Per-repository results

$body

## Interpretation

$interpretation
EOF

echo "wrote $OUT_FILE"
