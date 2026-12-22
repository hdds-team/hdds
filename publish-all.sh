#!/usr/bin/env bash
# HDDS - Publish the release crates to crates.io in dependency order
# Usage: ./publish-all.sh [--dry-run] [--no-verify]
#
# Handles the crates.io rate limit by publishing in batches with a cooldown.
# Safe to re-run: already-published crates are skipped.
#
# THE LIST BELOW IS THE PUBLICATION. It is an explicit list of crate NAMES, not
# a walk of the workspace, because publishing to crates.io cannot be undone: a
# yank hides a version, it never removes it. A crate reaches crates.io only by
# being written here by a human.
#
# The sample crates (hdds-samples-*) are NOT published, by decision. They are
# absent from this list AND each carries `publish = false` in its own
# Cargo.toml, so neither this script nor a hand-run `cargo publish -p ...` can
# send one. Both guards are deliberate: the list protects this path, the
# manifest flag protects every other path.

set -euo pipefail

DRY_RUN=""
VERIFY=1
ONLY_TIER=""
for arg in "$@"; do
    case "$arg" in
        --dry-run)   DRY_RUN="--dry-run" ;;
        --no-verify) VERIFY=0 ;;
        --tier=*)    ONLY_TIER="${arg#--tier=}" ;;
        --batch-cooldown) PREEMPTIVE_COOLDOWN=1 ;;
        *) echo "unknown argument: $arg" >&2
           echo "usage: $0 [--dry-run] [--no-verify] [--tier=0|1|2|3] [--batch-cooldown]" >&2
           exit 2 ;;
    esac
done
[[ -n "$DRY_RUN" ]] && echo "=== DRY RUN MODE ==="

# `cargo publish` builds the packaged crate before sending it unless this is
# passed. Skipping that check means a crate that does not compile FROM ITS
# PACKAGE can still be published, and that cannot be taken back; it also makes
# a --dry-run prove almost nothing. So verification is the default here and
# skipping it is an explicit, noisy choice.
NO_VERIFY=""
if [[ $VERIFY -eq 0 ]]; then
    NO_VERIFY="--no-verify"
    echo "WARNING: --no-verify given. The packaged crates will NOT be built"
    echo "         before publication, so this run cannot tell you whether"
    echo "         they compile from their package."
fi

# The long cooldown is for the NEW-CRATE rate limit (crates.io throttles a new
# crate name much harder than a new version of an existing one). Measured
# 2026-11-17: all 24 crates of this release ALREADY EXIST on crates.io, so that
# limit cannot trigger, and a preemptive cooldown every BATCH_SIZE publishes
# would have added about five hours of pure waiting to the run for nothing.
# So the long cooldown is now REACTIVE: it fires when crates.io actually answers
# 429, which the handler below already does, and preemptively only when asked
# with --batch-cooldown (use it when the run contains a crate name that does not
# exist on crates.io yet).
BATCH_SIZE=4
BATCH_COOLDOWN=3660  # 61 minutes (safe margin over the 1h rate limit window)
PREEMPTIVE_COOLDOWN=0

# Topologically sorted: dependencies before dependents.
# Crate NAMES, as `cargo publish -p` takes them, grouped by tier because the
# procedure verifies from the OUTSIDE at every tier boundary before starting the
# next one. That check is not a precaution on top of the dry run: a dry run
# cannot reach past tier 0 (see UNVERIFIABLE below), so for tiers 1 to 3 the
# external check is the only validation they ever get.
TIER0=(
    "hdds-admin"
    "hdds-codegen"
    "hdds-debugger"
    "hdds-gateway"
    "hdds-micro"
    "hdds-shm-viewer"
    "hdds-telemetry-otlp"
)
TIER1=(
    "hdds"
    "hdds-micro-c"
)
TIER2=(
    "hdds-discovery-server"
    "hdds-persistence"
    "hdds-recording"
    "hdds-router"
    "hdds-logger"
    "hdds-gen"
    "hddsctl"
    "hdds-convert-qos"
    "hdds-ws"
    "hdds-topic-echo"
    "hdds-latency-probe"
    "hdds-stress"
    "hdds-discovery-dump"
    "hdds-c"
)
TIER3=(
    "rmw-hdds"
)

ALL_CRATES=("${TIER0[@]}" "${TIER1[@]}" "${TIER2[@]}" "${TIER3[@]}")

# --tier N restricts the run to one tier. The count check below always runs
# against the FULL list, so restricting the run can never hide a list someone
# edited without checking.
if [[ -n "$ONLY_TIER" ]]; then
    case "$ONLY_TIER" in
        0) CRATES=("${TIER0[@]}") ;;
        1) CRATES=("${TIER1[@]}") ;;
        2) CRATES=("${TIER2[@]}") ;;
        3) CRATES=("${TIER3[@]}") ;;
        *) echo "unknown tier: $ONLY_TIER (expected 0, 1, 2 or 3)" >&2; exit 2 ;;
    esac
    echo "=== TIER ${ONLY_TIER} ONLY: ${#CRATES[@]} of ${#ALL_CRATES[@]} crates ==="
else
    CRATES=("${ALL_CRATES[@]}")
fi

# The count is part of the contract. If someone adds or removes a line above
# without meaning to, this stops the run before anything irreversible happens.
EXPECTED_TOTAL=24
TOTAL=${#CRATES[@]}
if [[ ${#ALL_CRATES[@]} -ne $EXPECTED_TOTAL ]]; then
    echo "ERROR: the list holds ${#ALL_CRATES[@]} crates, the release publishes ${EXPECTED_TOTAL}." >&2
    echo "       If the change is intended, update EXPECTED_TOTAL in the same commit" >&2
    echo "       and say why in the commit message. Refusing to publish a list" >&2
    echo "       nobody checked." >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Preflight. Everything that can be checked without contacting crates.io is
# checked here, because the first irreversible byte leaves on the first publish.
# ---------------------------------------------------------------------------
echo ""
echo "=== Preflight on ${TOTAL} crates ==="

preflight_failed=0

# 1. Nothing excluded may appear in the list.
for name in "${CRATES[@]}"; do
    case "$name" in
        hdds-samples-*)
            echo "  REFUSED: ${name} is a sample crate and is not published." >&2
            preflight_failed=1 ;;
        hdds-sdk)
            echo "  REFUSED: hdds-sdk carries publish = false and is not published." >&2
            preflight_failed=1 ;;
    esac
done

# 2. Every name must be a real workspace member, and must not be marked
#    unpublishable. A typo here would otherwise surface as a late failure in
#    the middle of a multi-hour run.
manifests=$(cargo metadata --no-deps --format-version 1 \
    | python3 -c 'import json,sys
md = json.load(sys.stdin)
for p in md["packages"]:
    print(p["name"], p["manifest_path"], ("false" if p.get("publish") == [] else "true"), sep="\t")')

for name in "${CRATES[@]}"; do
    line=$(printf '%s\n' "$manifests" | awk -F'\t' -v n="$name" '$1==n {print; exit}')
    if [[ -z "$line" ]]; then
        echo "  MISSING: ${name} is not a member of this workspace." >&2
        preflight_failed=1
        continue
    fi
    if [[ "$(printf '%s' "$line" | cut -f3)" == "false" ]]; then
        echo "  REFUSED: ${name} carries publish = false." >&2
        preflight_failed=1
    fi
done

# 3. Nothing publishable may be silently left out. This catches a crate that
#    becomes publishable later (its publish = false removed) and that nobody
#    added here: without it the release would quietly ship 24 of 26. Crates
#    deliberately published OUTSIDE this release carry their own version line
#    and are named here with the reason.
# hdds-xrce and hdds-influx-sink are versioned on their own 0.1.x line and
# 0.1.0 is already on crates.io; a new version of either is published by
# itself, after a version bump, not by this script.
OUT_OF_RELEASE=(hdds-xrce hdds-influx-sink)
publishable=$(printf '%s\n' "$manifests" | awk -F'\t' '$3=="true" {print $1}' | sort)
accounted=$(printf '%s\n' "${ALL_CRATES[@]}" "${OUT_OF_RELEASE[@]}" | sort -u)
unlisted=$(comm -23 <(printf '%s\n' "$publishable") <(printf '%s\n' "$accounted"))
if [[ -n "$unlisted" ]]; then
    echo "  ERROR: publishable crate(s) in neither the release list nor OUT_OF_RELEASE:" >&2
    printf '           %s\n' $unlisted >&2
    echo "         Add each to a tier, or to OUT_OF_RELEASE with the reason, or" >&2
    echo "         mark it publish = false. Refusing to ship a partial workspace." >&2
    preflight_failed=1
fi

# 4. Report the denominators, so a clean preflight shows what it checked and
#    not merely that it found nothing.
samples_guarded=0
samples_total=0
while IFS=$'\t' read -r name _ publishable; do
    case "$name" in
        hdds-samples-*)
            samples_total=$((samples_total + 1))
            [[ "$publishable" == "false" ]] && samples_guarded=$((samples_guarded + 1)) ;;
    esac
done <<< "$manifests"

echo "  list: ${TOTAL} crates, all workspace members, none marked unpublishable"
echo "  sample crates in the workspace: ${samples_total}, of which ${samples_guarded} carry publish = false"
if [[ $samples_total -ne $samples_guarded ]]; then
    # WARNING, not a refusal, and the line matters. This run cannot publish a
    # sample crate: the list above holds none, and cargo only publishes what it
    # is named. An unguarded manifest is a hygiene gap for OTHER paths (a
    # hand-run `cargo publish -p hdds-samples-qos`, a future script), not a
    # hazard for this run. Refusing here would also block publishing from an
    # already-tagged tree whose manifests predate the guard, which is exactly
    # when a release needs to go out unchanged. So: say it loudly, do not stop.
    echo "  WARNING: $((samples_total - samples_guarded)) sample crate(s) carry no publish = false," >&2
    echo "           so they can still be published by hand from this tree. This run" >&2
    echo "           cannot publish them (they are not in the list), but add the flag" >&2
    echo "           to each manifest so no other path can either." >&2
fi

if [[ $preflight_failed -ne 0 ]]; then
    echo ""
    echo "Preflight failed. Nothing was published." >&2
    exit 1
fi
echo "  preflight OK"

PUBLISHED=0
SKIPPED=0
FAILED=()
# A --dry-run cannot reach past tier 0 on a coordinated version bump: `hdds`
# requires `hdds-codegen = "^<this version>"`, and that version only exists on
# crates.io once it has really been published. Cargo then refuses with
# "failed to select a version for the requirement", which is the dry run
# telling us it cannot answer -- NOT a defect in the crate. Those are counted
# apart and reported as UNVERIFIABLE, loudly, so nobody reads a dry run as a
# clean bill of health for 24 crates when it only ever proves tier 0.
UNVERIFIABLE=()
BATCH_COUNT=0

echo ""
echo "Publishing $TOTAL crates to crates.io (batches of $BATCH_SIZE, ${BATCH_COOLDOWN}s cooldown)..."
echo "Started at: $(date)"
echo ""

for i in "${!CRATES[@]}"; do
    name="${CRATES[$i]}"
    num=$((i + 1))

    echo "[$num/$TOTAL] Publishing $name..."

    OUTPUT=$(cargo publish -p "$name" $NO_VERIFY $DRY_RUN 2>&1) && {
        echo "  OK: $name"
        PUBLISHED=$((PUBLISHED + 1))
        BATCH_COUNT=$((BATCH_COUNT + 1))
    } || {
        if echo "$OUTPUT" | grep -q "already"; then
            echo "  SKIP: $name (already published)"
            SKIPPED=$((SKIPPED + 1))
        elif [[ -n "$DRY_RUN" ]] && echo "$OUTPUT" | grep -q "failed to select a version for the requirement"; then
            dep=$(echo "$OUTPUT" | grep -oE 'requirement `[^`]+`' | head -1 | sed 's/requirement //; s/`//g')
            echo "  UNVERIFIABLE (dry run): $name needs ${dep:-an unpublished sibling}, not on crates.io yet"
            UNVERIFIABLE+=("$name")
        elif echo "$OUTPUT" | grep -q "429\|Too Many Requests\|rate limit"; then
            echo "  RATE LIMITED on $name - waiting ${BATCH_COOLDOWN}s..."
            sleep "$BATCH_COOLDOWN"
            # Retry once after cooldown
            OUTPUT2=$(cargo publish -p "$name" $NO_VERIFY $DRY_RUN 2>&1) && {
                echo "  OK (retry): $name"
                PUBLISHED=$((PUBLISHED + 1))
                BATCH_COUNT=$((BATCH_COUNT + 1))
            } || {
                echo "$OUTPUT2"
                echo "  FAILED (after retry): $name"
                FAILED+=("$name")
            }
        else
            echo "$OUTPUT"
            echo "  FAILED: $name"
            FAILED+=("$name")
        fi
    }

    if [[ $num -lt $TOTAL ]] && [[ -z "$DRY_RUN" ]]; then
        # Every BATCH_SIZE new publishes, take a long cooldown
        if [[ $PREEMPTIVE_COOLDOWN -eq 1 ]] && [[ $BATCH_COUNT -ge $BATCH_SIZE ]]; then
            echo ""
            echo "  === Batch of $BATCH_SIZE done. Cooling down ${BATCH_COOLDOWN}s (~1h) ==="
            echo "  Resume at: $(date -d "+${BATCH_COOLDOWN} seconds" 2>/dev/null || date -v+${BATCH_COOLDOWN}S 2>/dev/null || echo "~1h from now")"
            echo ""
            sleep "$BATCH_COOLDOWN"
            BATCH_COUNT=0
        else
            echo "  Waiting 30s for index..."
            sleep 30
        fi
    fi

    echo ""
done

echo "==========================================="
echo "DONE at: $(date)"
echo "Published: $PUBLISHED | Skipped: $SKIPPED | Unverifiable: ${#UNVERIFIABLE[@]} | Failed: ${#FAILED[@]} | Total: $TOTAL"
if [[ ${#UNVERIFIABLE[@]} -gt 0 ]]; then
    echo ""
    echo "UNVERIFIABLE in this dry run (${#UNVERIFIABLE[@]} of ${TOTAL}): ${UNVERIFIABLE[*]}"
    echo "  Each needs a sibling crate at this release's version, which only"
    echo "  reaches crates.io when it is really published. A dry run therefore"
    echo "  CANNOT validate them: their first real test is the publication"
    echo "  itself. That is why the order is tier by tier, and why each tier is"
    echo "  checked from the outside before the next one starts."
fi
if [[ ${#FAILED[@]} -gt 0 ]]; then
    echo "Failed crates: ${FAILED[*]}"
    exit 1
elif [[ -n "$DRY_RUN" ]]; then
    # Say what actually happened. A dry run sends nothing, and a line claiming
    # otherwise is the kind of false reassurance this script exists to avoid.
    echo "DRY RUN complete: nothing was sent to crates.io."
else
    echo "All crates published successfully!"
fi
