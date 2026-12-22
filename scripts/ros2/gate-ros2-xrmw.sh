#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# Cross-RMW gate: rmw_hdds against the other ROS 2 middlewares shipped in the
# gate images (rmw_fastrtps_cpp, rmw_cyclonedds_cpp), in both directions. Every
# node runs in its own container; all of them share one private bridge and one
# leased DDS domain.
#
# For each peer RMW P, these cases (plus the pair cases at the end of a run):
#   control    pubsub_P_to_P              both sides on P, must PASS
#   pub/sub    pubsub_P_to_hdds           talker on P,    listener on hdds
#              pubsub_hdds_to_P           talker on hdds, listener on P
#   services   service_P_to_hdds          server on P,    client on hdds
#              service_hdds_to_P          server on hdds, client on P
#   graph      graph_nodes_P_sees_hdds    observer on P,  remote talker on hdds
#              graph_nodes_hdds_sees_P    observer on hdds, remote talker on P
#              graph_topics_P_sees_hdds   observer on P,  remote talker and service on hdds
#              graph_topics_hdds_sees_P   observer on hdds, remote talker and service on P
#   renamed    pubsub_renamed_P_to_P      control, as pubsub_P_to_P, but both sides
#                                         remapped from /chatter to /xrmw_renamed
#              pubsub_renamed_P_to_hdds   the remapped pair, cross direction
#              pubsub_renamed_hdds_to_P   the remapped pair, reverse direction
#              rmw_hdds picks its codec from the message type, not the topic name.
#              The renamed cases exercise the topic path under another name.
#   big        service_big_P_to_P         control: client and oracle on P, a
#                                         64 KB request answered by a 64 KB reply
#                                         (both above the 8192-byte unfragmented
#                                         limit), checksummed
#              service_big_fast_to_hdds   client on Fast, oracle on hdds
#              service_big_cyclone_to_hdds  client on Cyclone, oracle on hdds
#              service_big_hdds_to_fast   client on hdds, oracle on Fast
#              service_big_hdds_to_cyclone  client on hdds, oracle on Cyclone
#              Answered with its own payload, carried back in the reply, and
#              executed once. Any other outcome fails.
#              The big names read client first; service_P_to_hdds reads server first.
#   fanout     service_fanout_P_serves_P  control: one oracle on P, two clients
#                                         on P (calls (7,-3) and (100,23))
#              service_hdds_serves_fast_and_cyclone  one hdds oracle, one Fast
#                                         and one Cyclone client at the same time,
#                                         each gets the sum of its own arguments
#              service_empty_P_serves_P   control: the Empty calls on P, three each
#              service_empty_hdds_serves_fast_and_cyclone  the Empty variant of the
#                                         fanout case: six answers, six executions
#   stream     service_stream_cyclone_to_cyclone  control: client and oracle on Cyclone
#              service_stream_hdds_to_cyclone_late_server  an hdds client sends a
#                                         request every 200 ms and never waits; a
#                                         Cyclone oracle starts 5 s later. Every
#                                         execution must carry a pair the client
#                                         sent, with b = 1000*a+7.
#
# The fanout and stream cross cases need both Fast and Cyclone (stream: Cyclone)
# in the peer list; without them they are not planned and not counted.
#
# Naming: for pub/sub and services the first side is the one that publishes or
# serves; for graph cases the first side is the observer.
#
# Verdicts:
#   PASS  the claim held
#   FAIL  the claim did not hold, and the same-variant control of that peer passed
#         (variant: /chatter cases need the chatter control, renamed cases the
#         renamed control)
#   ENV   the control of that peer and variant did not pass (its verdict is ENV
#         too), or a container did not start: not attributed to rmw_hdds
#
# Exit code, a verdict and not a count (the counts are in the RESULT line and in
# <distro>/xrmw-result.json):
#   0    every case PASS
#   1    at least one cross-RMW case FAIL
#   2    usage error, internal bookkeeping error, or a build volume built from
#        another tree (refused before any case runs)
#   3    no FAIL, but at least one ENV verdict
#   77   SKIP: no distro could run
#
# Isolation: one private bridge per distro (subnet chosen by trial), a leased
# ROS_DOMAIN_ID (scripts/domain-lease.sh), the tree and the build volume mounted
# read only. Nothing is pulled or built here: the images and the build volume
# must already exist (tools/docker-ros2/build-image.sh and
# scripts/ros2/gate-ros2-build.sh prepare them).
set -uo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SKIP_CODE=77
ENV_CODE=3
USAGE_CODE=2
FAIL_CODE=1
CASES_PER_PEER=19
RENAMED_TOPIC="/xrmw_renamed"

SETTLE=5             # seconds the first side runs alone
PUBSUB_WINDOW=25     # seconds the pub/sub listener is measured
SERVICE_WINDOW=35    # seconds the service client gets to print its answer
BIG_WINDOW=50        # seconds the large-request client gets (discovery, then one answer)
FANOUT_WINDOW=60     # seconds each fan-out client gets (at most three calls)
STREAM_WINDOW=45     # seconds the streaming client runs (15 s of sends, then a drain)
GRAPH_WINDOW=45      # seconds the graph observer runs its three ros2 commands
MIN_SAMPLES=5        # samples a pub/sub case needs to pass

DISTROS=()
PEERS=""
EVIDENCE_DIR="${HDDS_ROS2_EVIDENCE_DIR:-}"

usage() {
    cat <<'EOF'
Usage: scripts/ros2/gate-ros2-xrmw.sh [--distro NAME]... [options]

Cross-RMW gate: rmw_hdds against the other middlewares in the gate images.

Options:
  --distro NAME       humble | jazzy (repeatable; default: both)
  --peers LIST        comma-separated peer RMWs
                      (default: rmw_fastrtps_cpp,rmw_cyclonedds_cpp)
  --evidence-dir DIR  per-case logs, <distro>/xrmw-result.json and
                      <distro>/xrmw-table.txt go here
                      (default: a temporary directory, printed at the end)
  -h, --help          this text

Needs the image hdds-ros2:<distro> and the build volume hdds-ros2-build-<distro>
that scripts/ros2/gate-ros2-build.sh prepares. Never pulls, builds or uses the
network.
EOF
}

need_value() {
    if [[ $# -lt 2 ]]; then
        echo "error: $1 needs a value" >&2
        exit "$USAGE_CODE"
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --distro) need_value "$@"; DISTROS+=("$2"); shift 2 ;;
        --peers) need_value "$@"; PEERS="$2"; shift 2 ;;
        --evidence-dir) need_value "$@"; EVIDENCE_DIR="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit "$USAGE_CODE" ;;
    esac
done

[[ ${#DISTROS[@]} -gt 0 ]] || DISTROS=(humble jazzy)
for d in "${DISTROS[@]}"; do
    case "$d" in
        humble|jazzy) ;;
        *) echo "error: --distro must be humble or jazzy (got '${d}')" >&2; exit "$USAGE_CODE" ;;
    esac
done

[[ -n "$PEERS" ]] || PEERS="rmw_fastrtps_cpp,rmw_cyclonedds_cpp"
IFS=',' read -r -a PEER_LIST <<< "$PEERS"
for p in "${PEER_LIST[@]}"; do
    if [[ ! "$p" =~ ^rmw_[a-z0-9_]+$ || "$p" == rmw_hdds ]]; then
        echo "error: --peers takes peer RMW names other than rmw_hdds (got '${p}')" >&2
        exit "$USAGE_CODE"
    fi
done

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "SKIP: docker not available"
    exit "$SKIP_CODE"
fi

[[ -n "$EVIDENCE_DIR" ]] || EVIDENCE_DIR=$(mktemp -d -t hdds-ros2-xrmw-XXXXXX)
mkdir -p "$EVIDENCE_DIR"
EVIDENCE_DIR=$(cd "$EVIDENCE_DIR" && pwd)

# Leased the same way gate-ros2-pubsub.sh leases it: one domain for the whole
# run, so two gates on one host cannot pick the same number.
# shellcheck source=../domain-lease.sh
source "${REPO_ROOT}/scripts/domain-lease.sh"
if ! hdds_domain_lease_acquire; then
    echo "SKIP: could not lease a DDS test domain (see stderr above)"
    exit "$SKIP_CODE"
fi
ROS_DOMAIN="$HDDS_LEASED_DOMAIN"

CONTAINERS=()
NET=""
cleanup() {
    local c
    for c in "${CONTAINERS[@]:-}"; do
        [[ -n "$c" ]] && docker rm -f "$c" >/dev/null 2>&1
    done
    [[ -n "$NET" ]] && docker network rm "$NET" >/dev/null 2>&1
    hdds_domain_lease_release
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Per-run state. R_* hold one entry per recorded case, in run order.
R_NAME=(); R_KIND=(); R_PEER=(); R_VERDICT=(); R_DETAIL=()
declare -A CONTROL_OK=()
CASE_NO=0
DISTRO=""; IMAGE=""; VOLUME=""; LOG_DIR=""; IMAGE_ID=""; TREE_SHA=""
SUBNET=""; IP_A=""; IP_B=""; IP_C=""
TREE_IDENTITY=""

RAN=0; SKIPPED=0; FAILED=0; ENV_N=0; INTERNAL=0

# ---------------------------------------------------------------------------
# Docker plumbing
# ---------------------------------------------------------------------------

# preflight: 0 when the image, the build volume and every middleware library
# the run needs are present; 77 (with the reason on stdout) otherwise.
preflight() {
    if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
        echo "image ${IMAGE} absent (tools/docker-ros2/build-image.sh --distro ${DISTRO})"
        return "$SKIP_CODE"
    fi
    if ! docker volume inspect "$VOLUME" >/dev/null 2>&1; then
        echo "build volume ${VOLUME} absent (scripts/ros2/gate-ros2-build.sh --distro ${DISTRO} first)"
        return "$SKIP_CODE"
    fi
    local libs=("/build/ws/install/rmw_hdds/lib/librmw_hdds.so") p out rc
    for p in "${PEER_LIST[@]}"; do
        libs+=("/opt/ros/${DISTRO}/lib/lib${p}.so")
    done
    # Only the "missing:" lines count: the image entrypoint may print its own
    # chatter, and docker's stderr is not a library verdict.
    out=$(docker run --rm --network none --name "hdds-xrmw-preflight-${DISTRO}-$$" \
        -v "${VOLUME}:/build:ro" "$IMAGE" \
        bash -c 'for f in "$@"; do [ -f "$f" ] || echo "missing: $f"; done' _ "${libs[@]}" 2>/dev/null)
    rc=$?
    if [[ $rc -ne 0 ]]; then
        echo "preflight container failed (rc ${rc}); is the docker daemon healthy?"
        return "$SKIP_CODE"
    fi
    out=$(grep '^missing: ' <<< "$out")
    if [[ -n "$out" ]]; then
        echo "image or volume lacks a library: $(echo "$out" | tr '\n' ' ')"
        return "$SKIP_CODE"
    fi
    return 0
}

# create_network: a private bridge with a subnet nobody else holds. Candidates
# are 172.31.100-199.0/24; the first one docker accepts wins.
create_network() {
    local i oct
    for (( i = 0; i < 100; i++ )); do
        oct=$(( 100 + ( ($$ + i * 7) % 100 ) ))
        if docker network create --driver bridge --subnet "172.31.${oct}.0/24" "$NET" >/dev/null 2>&1; then
            SUBNET="172.31.${oct}.0/24"
            IP_A="172.31.${oct}.10"; IP_B="172.31.${oct}.11"; IP_C="172.31.${oct}.12"
            return 0
        fi
    done
    return 1
}

begin_case() { CASE_NO=$((CASE_NO + 1)); }
cname() { printf 'hdds-xrmw-%s-%02d-%s-%s' "$DISTRO" "$CASE_NO" "$1" "$$"; }

# start_side <container> <rmw> <role> <seconds> <ip> [gate-topic]
# A gate-topic is passed to run-case.sh as GATE_TOPIC (the chatter remap); when
# it is empty no GATE_TOPIC variable is set at all.
start_side() {
    local name="$1" rmw="$2" role="$3" secs="$4" ip="$5" topic="${6:-}"
    local topic_env=()
    [[ -n "$topic" ]] && topic_env=(-e "GATE_TOPIC=${topic}")
    CONTAINERS+=("$name")
    docker run -d --name "$name" --network "$NET" --ip "$ip" \
        -v "${REPO_ROOT}:/hdds:ro" \
        -v "${VOLUME}:/build:ro" \
        -e "ROS_DISTRO=${DISTRO}" \
        -e "ROS_DOMAIN_ID=${ROS_DOMAIN}" \
        -e "RMW_IMPLEMENTATION=${rmw}" \
        ${topic_env[@]+"${topic_env[@]}"} \
        "$IMAGE" \
        bash /hdds/tools/docker-ros2/in-container/run-case.sh "$role" "$secs" >/dev/null 2>&1
}

# wait_side <container> <bound-seconds>: returns when the container has exited
# or the bound has passed, whichever is first.
wait_side() { timeout -k 5 "$2" docker wait "$1" >/dev/null 2>&1 || true; }
dump_side() { docker logs "$1" > "$2" 2>&1 || true; }
stop_side() { docker rm -f "$1" >/dev/null 2>&1 || true; }

# section <header-line> <log>: the lines after an exact header, up to the next
# "--- " header. run-case.sh's graph_probe prints one header per ros2 command.
section() { awk -v h="$1" '$0 == h { on = 1; next } /^--- / { on = 0 } on' "$2"; }

json_str() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    printf '%s' "$s"
}

json_list() {
    local first=1 x
    for x in "$@"; do
        [[ $first -eq 1 ]] || printf ', '
        printf '"%s"' "$x"
        first=0
    done
}

# ---------------------------------------------------------------------------
# Recording
# ---------------------------------------------------------------------------

record() { # <name> <kind> <peer> <verdict> <detail>
    R_NAME+=("$1"); R_KIND+=("$2"); R_PEER+=("$3"); R_VERDICT+=("$4"); R_DETAIL+=("$5")
    printf '[gate-ros2-xrmw] %-7s %-50s %-4s %s\n' "$DISTRO" "$1" "$4" "$5"
}

# judge <name> <kind control|cross> <peer> <variant chatter|renamed> <met yes|no>
#       <pass-detail> <fail-detail>
# The control that a cross verdict depends on is the one with the same peer AND
# the same topic variant: a /chatter failure is never blamed on a renamed control.
judge() {
    local name="$1" kind="$2" peer="$3" variant="$4" met="$5" ok="$6" bad="$7"
    local key="${peer}:${variant}"
    if [[ "$kind" == control ]]; then
        if [[ "$met" == yes ]]; then
            CONTROL_OK[$key]=yes
            record "$name" control "$peer" PASS "$ok"
        else
            CONTROL_OK[$key]=no
            record "$name" control "$peer" ENV "environment, not rmw_hdds: ${bad}"
        fi
        return 0
    fi
    if [[ "$met" == yes ]]; then
        record "$name" cross "$peer" PASS "$ok"
    elif [[ "${CONTROL_OK[$key]:-no}" == yes ]]; then
        record "$name" cross "$peer" FAIL "$bad"
    else
        record "$name" cross "$peer" ENV "${bad}; the ${peer} ${variant} control did not pass, so not attributed to rmw_hdds"
    fi
}

# ---------------------------------------------------------------------------
# Cases. Each one records exactly one verdict.
# ---------------------------------------------------------------------------

# run_pubsub <name> <talker-rmw> <listener-rmw> <peer> <control|cross> [gate-topic]
run_pubsub() {
    local name="$1" tx="$2" rx="$3" peer="$4" kind="$5" topic="${6:-}"
    local variant=chatter
    [[ -n "$topic" ]] && variant=renamed
    local ta tb rc_a=0 rc_b=0 got log
    begin_case
    ta=$(cname talker); tb=$(cname listener)
    start_side "$ta" "$tx" talker_cpp $((SETTLE + PUBSUB_WINDOW + 20)) "$IP_A" "$topic" || rc_a=1
    sleep "$SETTLE"
    start_side "$tb" "$rx" listener_cpp "$PUBSUB_WINDOW" "$IP_B" "$topic" || rc_b=1
    wait_side "$tb" $((PUBSUB_WINDOW + 20))
    log="${LOG_DIR}/${name}.listener.log"
    dump_side "$ta" "${LOG_DIR}/${name}.talker.log"
    dump_side "$tb" "$log"
    stop_side "$ta"; stop_side "$tb"

    got=$(grep -c 'I heard' "$log" 2>/dev/null)
    got=${got:-0}
    if [[ $rc_a -ne 0 || $rc_b -ne 0 ]]; then
        judge "$name" "$kind" "$peer" "$variant" no "" "a container did not start (docker run failed)"
    elif [[ $got -ge $MIN_SAMPLES ]]; then
        judge "$name" "$kind" "$peer" "$variant" yes \
            "${got} samples heard on ${rx} (>= ${MIN_SAMPLES}) in ${PUBSUB_WINDOW}s; talker on ${tx}; topic ${topic:-/chatter}" ""
    else
        judge "$name" "$kind" "$peer" "$variant" no "" \
            "${got} samples heard on ${rx} (< ${MIN_SAMPLES}) in ${PUBSUB_WINDOW}s; talker on ${tx}; topic ${topic:-/chatter}; see ${log}"
    fi
}

# run_service <name> <server-rmw> <client-rmw> <peer>
run_service() {
    local name="$1" sx="$2" cx="$3" peer="$4"
    local sa sb rc_a=0 rc_b=0 log
    begin_case
    sa=$(cname server); sb=$(cname client)
    start_side "$sa" "$sx" service_server $((SETTLE + SERVICE_WINDOW + 20)) "$IP_A" || rc_a=1
    sleep "$SETTLE"
    start_side "$sb" "$cx" service_call "$SERVICE_WINDOW" "$IP_B" || rc_b=1
    wait_side "$sb" $((SERVICE_WINDOW + 20))
    log="${LOG_DIR}/${name}.client.log"
    dump_side "$sa" "${LOG_DIR}/${name}.server.log"
    dump_side "$sb" "$log"
    stop_side "$sa"; stop_side "$sb"

    if [[ $rc_a -ne 0 || $rc_b -ne 0 ]]; then
        judge "$name" cross "$peer" chatter no "" "a container did not start (docker run failed)"
    elif grep -q 'sum=5' "$log" 2>/dev/null; then
        judge "$name" cross "$peer" chatter yes \
            "add_two_ints(2,3) answered sum=5; server on ${sx}, client on ${cx}" ""
    else
        judge "$name" cross "$peer" chatter no "" \
            "no add_two_ints answer (sum=5) in the client log; server on ${sx}, client on ${cx}; see ${log}"
    fi
}

# run_three_int <name> <server-rmw> <client-rmw> <peer> <control|cross>
# A request with three int64 arguments (a 24-byte body) is called twice,
# with (7,-3,5) and (1,2,3). The claim: the server EXECUTES each call with the
# arguments the client sent, and the client gets their sums back. The server is
# the hdds oracle when it is on hdds (add_three_oracle_server logs every
# execution), so a wrong execution is visible even when no answer arrives.
run_three_int() {
    local name="$1" sx="$2" cx="$3" peer="$4" kind="$5"
    local sa sb rc_a=0 rc_b=0 client_log server_log executions
    begin_case
    sa=$(cname server); sb=$(cname client)
    start_side "$sa" "$sx" add_three_oracle_server $((SETTLE + SERVICE_WINDOW + 20)) "$IP_A" || rc_a=1
    sleep "$SETTLE"
    start_side "$sb" "$cx" add_three_client "$SERVICE_WINDOW" "$IP_B" || rc_b=1
    wait_side "$sb" $((SERVICE_WINDOW + 20))
    client_log="${LOG_DIR}/${name}.client.log"
    server_log="${LOG_DIR}/${name}.server.log"
    dump_side "$sa" "$server_log"
    dump_side "$sb" "$client_log"
    stop_side "$sa"; stop_side "$sb"
    executions=$(grep -c '^ORACLE_EXEC ' "$server_log" 2>/dev/null || true)
    local met=no bad="" ok=""
    if [[ $rc_a -ne 0 || $rc_b -ne 0 ]]; then
        bad="a container did not start (docker run failed)"
    elif grep -q 'args=7,-3,5 got=9 expect=9 verdict=OK$' "$client_log" \
         && grep -q 'args=1,2,3 got=6 expect=6 verdict=OK$' "$client_log" \
         && grep -q '^ORACLE_EXEC n=1 a=7 b=-3 c=5$' "$server_log" \
         && grep -q '^ORACLE_EXEC n=2 a=1 b=2 c=3$' "$server_log" \
         && [[ "${executions:-0}" -eq 2 ]]; then
        met=yes
        ok="both calls executed with their arguments (7,-3,5) and (1,2,3) and answered 9 and 6; server ${sx}, client ${cx}"
    else
        bad="executions ${executions:-0} (need 2): $(grep -h '^ORACLE_EXEC ' "$server_log" | tr '\n' ' ')answers: $(grep -h 'CALL_RESULT' "$client_log" | tr '\n' ' ')server ${sx}, client ${cx}; see ${server_log} and ${client_log}"
    fi
    judge "$name" "$kind" "$peer" three "$met" "$ok" "$bad"
}

# peer_short <peer-rmw>: the short peer name used in the new case names.
peer_short() {
    case "$1" in
        rmw_fastrtps_cpp) echo fast ;;
        rmw_cyclonedds_cpp) echo cyclone ;;
        *) local s="${1#rmw_}"; echo "${s%_cpp}" ;;
    esac
}

# peer_listed <peer-rmw>: whether the run's peer list names this peer.
peer_listed() {
    local p
    for p in "${PEER_LIST[@]}"; do
        [[ "$p" == "$1" ]] && return 0
    done
    return 1
}

# log_field <key> <line>: the value of key=value in one probe line.
log_field() { printf '%s\n' "$2" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -n 1; }

# judge_fanout <name> <variant> <met yes|no> <pass-detail> <fail-detail>
# A cross case with two peers. FAIL needs the same-variant control of BOTH
# peers to have passed; otherwise the verdict is ENV, as for any cross case.
judge_fanout() {
    local name="$1" variant="$2" met="$3" ok="$4" bad="$5"
    local fast=rmw_fastrtps_cpp cyc=rmw_cyclonedds_cpp
    local label="${fast}+${cyc}"
    if [[ "$met" == yes ]]; then
        record "$name" cross "$label" PASS "$ok"
    elif [[ "${CONTROL_OK[$fast:$variant]:-no}" == yes && "${CONTROL_OK[$cyc:$variant]:-no}" == yes ]]; then
        record "$name" cross "$label" FAIL "$bad"
    else
        record "$name" cross "$label" ENV "${bad}; the ${variant} control of ${fast} or ${cyc} did not pass, so not attributed to rmw_hdds"
    fi
}

# run_big <name> <client-rmw> <oracle-rmw> <peer> <control|cross>
# A 64 KB request, above the unfragmented limit, with a checksum computed on
# both ends; the oracle echoes the payload, so the reply is 64 KB too. Answered:
# the client gets its own payload back and the oracle ran once with it. Any
# other outcome is a FAIL.
run_big() {
    local name="$1" cx="$2" ox="$3" peer="$4" kind="$5"
    local sa sb rc_a=0 rc_b=0 client_log server_log line verdict sent_sum got_sum got_len
    local executions answered=no met=no ok="" bad=""
    begin_case
    sa=$(cname oracle); sb=$(cname client)
    start_side "$sa" "$ox" echo_blob_oracle_server $((SETTLE + BIG_WINDOW + 40)) "$IP_A" || rc_a=1
    sleep "$SETTLE"
    start_side "$sb" "$cx" echo_blob_client "$BIG_WINDOW" "$IP_B" || rc_b=1
    wait_side "$sb" $((BIG_WINDOW + 20))
    client_log="${LOG_DIR}/${name}.client.log"
    server_log="${LOG_DIR}/${name}.server.log"
    dump_side "$sa" "$server_log"
    dump_side "$sb" "$client_log"
    stop_side "$sa"; stop_side "$sb"

    executions=$(grep -c '^ORACLE_EXEC ' "$server_log" 2>/dev/null || true)
    executions=${executions:-0}
    line=$(grep -h '^CALL_RESULT blob ' "$client_log" 2>/dev/null | head -n 1)
    verdict=$(log_field verdict "$line")
    sent_sum=$(log_field sent_checksum "$line")
    got_sum=$(log_field got_checksum "$line")
    got_len=$(log_field got_len "$line")
    if [[ $rc_a -ne 0 || $rc_b -ne 0 ]]; then
        bad="a container did not start (docker run failed)"
    elif [[ "$verdict" == OK && "$got_len" == 65536 && "$got_sum" == "$sent_sum" && "$executions" -eq 1 ]] \
         && grep -q "^ORACLE_EXEC len=65536 checksum=${sent_sum}\$" "$server_log"; then
        answered=yes
        ok="answered with its own 65536-byte payload in a 65536-byte reply (checksum ${sent_sum}), oracle executed it once; client ${cx}, oracle ${ox}"
    else
        bad="client verdict ${verdict:-none}, oracle executions ${executions}: ${line:-no client line}; client ${cx}, oracle ${ox}; see ${server_log} and ${client_log}"
    fi
    if [[ "$answered" == yes ]]; then met=yes; fi
    judge "$name" "$kind" "$peer" big "$met" "$ok" "$bad"
}

# run_stream <name> <client-rmw> <oracle-rmw> <peer> <control|cross>
# The client sends (i, 1000*i+7) every 200 ms and never waits for a server; the
# oracle starts 5 s after it. Every execution must carry a pair the client
# sent, with b = 1000*a+7, and at least one execution must happen.
run_stream() {
    local name="$1" cx="$2" ox="$3" peer="$4" kind="$5"
    local sa sb rc_a=0 rc_b=0 client_log server_log executions a b
    local bad_pairs=0 missing=0 met=no ok="" bad=""
    begin_case
    sa=$(cname client); sb=$(cname oracle)
    start_side "$sa" "$cx" service_stream_client "$STREAM_WINDOW" "$IP_B" || rc_a=1
    sleep "$SETTLE"
    start_side "$sb" "$ox" add_two_oracle_server $((STREAM_WINDOW + 20)) "$IP_A" || rc_b=1
    wait_side "$sa" $((STREAM_WINDOW + 20))
    client_log="${LOG_DIR}/${name}.client.log"
    server_log="${LOG_DIR}/${name}.server.log"
    dump_side "$sb" "$server_log"
    dump_side "$sa" "$client_log"
    stop_side "$sa"; stop_side "$sb"

    executions=$(grep -c '^ORACLE_EXEC ' "$server_log" 2>/dev/null || true)
    executions=${executions:-0}
    if [[ $rc_a -ne 0 || $rc_b -ne 0 ]]; then
        bad="a container did not start (docker run failed)"
    else
        while read -r a b; do
            [[ -n "$a" ]] || continue
            (( b == a * 1000 + 7 )) || bad_pairs=$((bad_pairs + 1))
            grep -q "^SENT i=${a} a=${a} b=${b}\$" "$client_log" || missing=$((missing + 1))
        done < <(awk '/^ORACLE_EXEC /{ split($3, x, "="); split($4, y, "="); print x[2], y[2] }' "$server_log")
        if [[ "$executions" -ge 1 && $bad_pairs -eq 0 && $missing -eq 0 ]]; then
            met=yes
            ok="oracle executed ${executions} time(s), each with a pair the client sent and b = 1000*a+7; client ${cx}, oracle ${ox}"
        else
            bad="oracle executions ${executions}, pairs with b != 1000*a+7: ${bad_pairs}, pairs the client never sent: ${missing}; client ${cx}, oracle ${ox}; see ${server_log} and ${client_log}"
        fi
    fi
    judge "$name" "$kind" "$peer" stream "$met" "$ok" "$bad"
}

# run_fanout <name> <control|cross> <add|empty> <peer> <oracle-rmw> <rmw-a> <rmw-b>
# Two clients in their own containers, started back to back after the oracle.
#   add    fanout_client_a calls (7,-3) and fanout_client_b calls (100,23) on
#          add_two_oracle_server: each gets its own sum, and the oracle ran
#          exactly those two pairs, once each.
#   empty  two empty_client containers, three calls each, on empty_oracle_server:
#          six answers and six executions.
# A control (one peer, both clients on it) is judged alone; a cross case goes
# through judge_fanout. <peer> is only used by a control.
run_fanout() {
    local name="$1" kind="$2" check="$3" peer="$4" ox="$5" ra_rmw="$6" rb_rmw="$7"
    local oracle_role ra_role rb_role variant=fanout
    local so sa sb rc_o=0 rc_a=0 rc_b=0 log_o log_a log_b execs met=no ok="" bad=""
    case "$check" in
        add) oracle_role=add_two_oracle_server; ra_role=fanout_client_a; rb_role=fanout_client_b ;;
        empty) oracle_role=empty_oracle_server; ra_role=empty_client; rb_role=empty_client; variant=empty ;;
    esac
    begin_case
    so=$(cname oracle); sa=$(cname client-a); sb=$(cname client-b)
    start_side "$so" "$ox" "$oracle_role" $((SETTLE + FANOUT_WINDOW + 60)) "$IP_A" || rc_o=1
    sleep "$SETTLE"
    start_side "$sa" "$ra_rmw" "$ra_role" "$FANOUT_WINDOW" "$IP_B" || rc_a=1
    start_side "$sb" "$rb_rmw" "$rb_role" "$FANOUT_WINDOW" "$IP_C" || rc_b=1
    wait_side "$sa" $((FANOUT_WINDOW + 20))
    wait_side "$sb" $((FANOUT_WINDOW + 20))
    log_o="${LOG_DIR}/${name}.oracle.log"
    log_a="${LOG_DIR}/${name}.client-a.log"
    log_b="${LOG_DIR}/${name}.client-b.log"
    dump_side "$so" "$log_o"
    dump_side "$sa" "$log_a"
    dump_side "$sb" "$log_b"
    stop_side "$so"; stop_side "$sa"; stop_side "$sb"

    local results_a results_b
    results_a=$(grep -h '^CALL_RESULT ' "$log_a" 2>/dev/null | tr '\n' ' ')
    results_b=$(grep -h '^CALL_RESULT ' "$log_b" 2>/dev/null | tr '\n' ' ')
    if [[ $rc_o -ne 0 || $rc_a -ne 0 || $rc_b -ne 0 ]]; then
        bad="a container did not start (docker run failed)"
    elif [[ "$check" == add ]]; then
        execs=$(grep -c '^ORACLE_EXEC ' "$log_o" 2>/dev/null || true)
        if grep -q '^CALL_RESULT args=7,-3 got=4 expect=4 verdict=OK$' "$log_a" \
           && grep -q '^CALL_RESULT args=100,23 got=123 expect=123 verdict=OK$' "$log_b" \
           && [[ "${execs:-0}" -eq 2 ]] \
           && grep -q '^ORACLE_EXEC n=[0-9]* a=7 b=-3$' "$log_o" \
           && grep -q '^ORACLE_EXEC n=[0-9]* a=100 b=23$' "$log_o"; then
            met=yes
            ok="each client got the sum of its own arguments (7,-3 gives 4, 100,23 gives 123) and the oracle ran exactly those two pairs, once each; ${ra_rmw} and ${rb_rmw} clients, oracle ${ox}"
        else
            bad="oracle executions ${execs:-0} (need 2, one per pair); client a: ${results_a:-none}; client b: ${results_b:-none}; ${ra_rmw}/${rb_rmw} clients, oracle ${ox}; see ${log_o}, ${log_a} and ${log_b}"
        fi
    else
        execs=$(grep -c '^ORACLE_EXEC_EMPTY ' "$log_o" 2>/dev/null || true)
        if [[ $(grep -c '^CALL_RESULT call=[0-9]* verdict=OK$' "$log_a" 2>/dev/null || true) -eq 3 ]] \
           && [[ $(grep -c '^CALL_RESULT call=[0-9]* verdict=OK$' "$log_b" 2>/dev/null || true) -eq 3 ]] \
           && [[ "${execs:-0}" -eq 6 ]]; then
            met=yes
            ok="both clients got three answers and the oracle executed six calls; ${ra_rmw} and ${rb_rmw} clients, oracle ${ox}"
        else
            bad="oracle executions ${execs:-0} (need 6); client a: ${results_a:-none}; client b: ${results_b:-none}; ${ra_rmw}/${rb_rmw} clients, oracle ${ox}; see ${log_o}, ${log_a} and ${log_b}"
        fi
    fi
    if [[ "$kind" == control ]]; then
        judge "$name" control "$peer" "$variant" "$met" "$ok" "$bad"
    else
        judge_fanout "$name" "$variant" "$met" "$ok" "$bad"
    fi
}

# run_graph_nodes <name> <remote-rmw> <observer-rmw> <peer>
run_graph_nodes() {
    local name="$1" rx="$2" ox="$3" peer="$4"
    local ra ob rc_r=0 rc_o=0 log nodes
    begin_case
    ra=$(cname remote); ob=$(cname observer)
    start_side "$ra" "$rx" talker_cpp $((SETTLE + GRAPH_WINDOW + 60)) "$IP_A" || rc_r=1
    sleep "$SETTLE"
    start_side "$ob" "$ox" graph_probe "$GRAPH_WINDOW" "$IP_B" || rc_o=1
    wait_side "$ob" $((3 * GRAPH_WINDOW + 30))
    log="${LOG_DIR}/${name}.observer.log"
    dump_side "$ra" "${LOG_DIR}/${name}.remote.log"
    dump_side "$ob" "$log"
    stop_side "$ra"; stop_side "$ob"

    if [[ $rc_r -ne 0 || $rc_o -ne 0 ]]; then
        judge "$name" cross "$peer" chatter no "" "a container did not start (docker run failed)"
        return 0
    fi
    if ! grep -qx -- '--- ros2 node list' "$log" 2>/dev/null; then
        judge "$name" cross "$peer" chatter no "" "graph probe printed no node list on ${ox}; see ${log}"
        return 0
    fi
    nodes=$(section "--- ros2 node list" "$log")
    if grep -qx '/talker' <<< "$nodes"; then
        judge "$name" cross "$peer" chatter yes "ros2 node list on ${ox} shows the remote /talker (on ${rx})" ""
    else
        judge "$name" cross "$peer" chatter no "" \
            "ros2 node list on ${ox} does not show the remote /talker (on ${rx}); see ${log}"
    fi
}

# run_graph_topics <name> <remote-rmw> <observer-rmw> <peer>
# The remote side runs a talker (for /chatter) AND a service server, so that
# the service transport topics the no-leak check looks for actually exist.
run_graph_topics() {
    local name="$1" rx="$2" ox="$3" peer="$4"
    local ra rs ob rc_r=0 rc_s=0 rc_o=0 log topics leaks
    begin_case
    ra=$(cname remote); rs=$(cname service); ob=$(cname observer)
    start_side "$ra" "$rx" talker_cpp $((SETTLE + GRAPH_WINDOW + 60)) "$IP_A" || rc_r=1
    start_side "$rs" "$rx" service_server $((SETTLE + GRAPH_WINDOW + 60)) "$IP_C" || rc_s=1
    sleep "$SETTLE"
    start_side "$ob" "$ox" graph_probe "$GRAPH_WINDOW" "$IP_B" || rc_o=1
    wait_side "$ob" $((3 * GRAPH_WINDOW + 30))
    log="${LOG_DIR}/${name}.observer.log"
    dump_side "$ra" "${LOG_DIR}/${name}.remote-talker.log"
    dump_side "$rs" "${LOG_DIR}/${name}.remote-service.log"
    dump_side "$ob" "$log"
    stop_side "$ra"; stop_side "$rs"; stop_side "$ob"

    if [[ $rc_r -ne 0 || $rc_s -ne 0 || $rc_o -ne 0 ]]; then
        judge "$name" cross "$peer" chatter no "" "a container did not start (docker run failed)"
        return 0
    fi
    if ! grep -qx -- '--- ros2 topic list' "$log" 2>/dev/null; then
        judge "$name" cross "$peer" chatter no "" "graph probe printed no topic list on ${ox}; see ${log}"
        return 0
    fi
    topics=$(section "--- ros2 topic list" "$log")
    leaks=$(grep -E '(^|/)r[qr]/' <<< "$topics" | tr '\n' ' ')
    if ! grep -qx '/chatter' <<< "$topics"; then
        judge "$name" cross "$peer" chatter no "" \
            "ros2 topic list on ${ox} does not show the remote /chatter (on ${rx}); see ${log}"
    elif [[ -n "$leaks" ]]; then
        judge "$name" cross "$peer" chatter no "" \
            "ros2 topic list on ${ox} shows service transport entries: ${leaks}; see ${log}"
    else
        judge "$name" cross "$peer" chatter yes \
            "ros2 topic list on ${ox} shows the remote /chatter (on ${rx}) and no rq/rr entry, with a remote service up" ""
    fi
}

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

print_table() {
    local i label
    printf '%s\n' "case | verdict | reason"
    for i in "${!R_NAME[@]}"; do
        label="${R_NAME[$i]}"
        [[ "${R_KIND[$i]}" == control ]] && label="${label} (control)"
        printf '%-50s | %-7s | %s\n' "$label" "${R_VERDICT[$i]}" "${R_DETAIL[$i]}"
    done
}

# write_outputs <fail-count> <env-count>
write_outputs() {
    local out="${LOG_DIR}/xrmw-result.json" i
    {
        printf '{\n'
        printf '  "gate": "xrmw",\n'
        printf '  "distro": "%s",\n' "$DISTRO"
        printf '  "image": "%s",\n' "$IMAGE"
        printf '  "image_id": "%s",\n' "$IMAGE_ID"
        printf '  "build_volume": "%s",\n' "$VOLUME"
        printf '  "peers": [%s],\n' "$(json_list "${PEER_LIST[@]}")"
        printf '  "renamed_topic": "%s",\n' "$RENAMED_TOPIC"
        printf '  "tree_sha": "%s",\n' "$TREE_SHA"
        printf '  "tree_identity": "%s",\n' "$(json_str "$TREE_IDENTITY")"
        printf '  "ros_domain_id": %s,\n' "$ROS_DOMAIN"
        printf '  "subnet": "%s",\n' "$SUBNET"
        printf '  "min_samples": %s,\n' "$MIN_SAMPLES"
        printf '  "window_s": %s,\n' "$PUBSUB_WINDOW"
        printf '  "date_utc": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf '  "cases": [\n'
        for i in "${!R_NAME[@]}"; do
            [[ $i -gt 0 ]] && printf ',\n'
            printf '    {"name": "%s", "kind": "%s", "peer": "%s", "verdict": "%s", "detail": "%s"}' \
                "$(json_str "${R_NAME[$i]}")" "${R_KIND[$i]}" "$(json_str "${R_PEER[$i]}")" \
                "${R_VERDICT[$i]}" "$(json_str "${R_DETAIL[$i]}")"
        done
        printf '\n  ],\n'
        printf '  "failed": %s,\n' "$1"
        printf '  "env": %s\n' "$2"
        printf '}\n'
    } > "$out"
}

# ---------------------------------------------------------------------------
# One distro
# ---------------------------------------------------------------------------

run_distro() {
    DISTRO="$1"
    IMAGE="hdds-ros2:${DISTRO}"
    VOLUME="hdds-ros2-build-${DISTRO}"
    LOG_DIR="${EVIDENCE_DIR}/${DISTRO}"
    mkdir -p "$LOG_DIR"
    R_NAME=(); R_KIND=(); R_PEER=(); R_VERDICT=(); R_DETAIL=()
    CONTROL_OK=()
    CASE_NO=0

    local why rc P s d_fail=0 d_env=0 i expected
    why=$(preflight); rc=$?
    if [[ $rc -ne 0 ]]; then
        echo "[gate-ros2-xrmw] ${DISTRO}: SKIP: ${why}"
        SKIPPED=$((SKIPPED + 1))
        return 0
    fi
    IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$IMAGE" 2>/dev/null)
    TREE_SHA=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)

    NET="hdds-xrmw-${DISTRO}-$$"
    if ! create_network; then
        echo "[gate-ros2-xrmw] ${DISTRO}: SKIP: no free bridge subnet among 100 candidates"
        SKIPPED=$((SKIPPED + 1))
        NET=""
        return 0
    fi
    RAN=$((RAN + 1))
    echo "[gate-ros2-xrmw] ${DISTRO}: image ${IMAGE_ID}, domain ${ROS_DOMAIN}, bridge ${SUBNET}, peers ${PEERS}"

    for P in "${PEER_LIST[@]}"; do
        run_pubsub "pubsub_${P}_to_${P}" "$P" "$P" "$P" control
        run_pubsub "pubsub_${P}_to_hdds" "$P" rmw_hdds "$P" cross
        run_pubsub "pubsub_hdds_to_${P}" rmw_hdds "$P" "$P" cross
        run_service "service_${P}_to_hdds" "$P" rmw_hdds "$P"
        run_service "service_hdds_to_${P}" rmw_hdds "$P" "$P"
        run_three_int "service_three_int_${P}_to_${P}" "$P" "$P" "$P" control
        run_three_int "service_three_int_hdds_serves_${P}" rmw_hdds "$P" "$P" cross
        run_graph_nodes "graph_nodes_${P}_sees_hdds" rmw_hdds "$P" "$P"
        run_graph_nodes "graph_nodes_hdds_sees_${P}" "$P" rmw_hdds "$P"
        run_graph_topics "graph_topics_${P}_sees_hdds" rmw_hdds "$P" "$P"
        run_graph_topics "graph_topics_hdds_sees_${P}" "$P" rmw_hdds "$P"
        run_pubsub "pubsub_renamed_${P}_to_${P}" "$P" "$P" "$P" control "$RENAMED_TOPIC"
        run_pubsub "pubsub_renamed_${P}_to_hdds" "$P" rmw_hdds "$P" cross "$RENAMED_TOPIC"
        run_pubsub "pubsub_renamed_hdds_to_${P}" rmw_hdds "$P" "$P" cross "$RENAMED_TOPIC"
        s=$(peer_short "$P")
        run_big "service_big_${s}_to_${s}" "$P" "$P" "$P" control
        run_big "service_big_${s}_to_hdds" "$P" rmw_hdds "$P" cross
        run_big "service_big_hdds_to_${s}" rmw_hdds "$P" "$P" cross
        run_fanout "service_fanout_${s}_serves_${s}" control add "$P" "$P" "$P" "$P"
        run_fanout "service_empty_${s}_serves_${s}" control empty "$P" "$P" "$P" "$P"
    done

    # Cases that name a pair of peers run after the loop: their controls are
    # the per-peer ones above, so those must have run first.
    if peer_listed rmw_fastrtps_cpp && peer_listed rmw_cyclonedds_cpp; then
        run_fanout "service_hdds_serves_fast_and_cyclone" cross add none \
            rmw_hdds rmw_fastrtps_cpp rmw_cyclonedds_cpp
        run_fanout "service_empty_hdds_serves_fast_and_cyclone" cross empty none \
            rmw_hdds rmw_fastrtps_cpp rmw_cyclonedds_cpp
    fi
    if peer_listed rmw_cyclonedds_cpp; then
        run_stream "service_stream_cyclone_to_cyclone" \
            rmw_cyclonedds_cpp rmw_cyclonedds_cpp rmw_cyclonedds_cpp control
        run_stream "service_stream_hdds_to_cyclone_late_server" \
            rmw_hdds rmw_cyclonedds_cpp rmw_cyclonedds_cpp cross
    fi

    docker network rm "$NET" >/dev/null 2>&1 || echo "[gate-ros2-xrmw] warning: network ${NET} was not removed" >&2
    NET=""

    expected=$(( ${#PEER_LIST[@]} * CASES_PER_PEER ))
    if peer_listed rmw_fastrtps_cpp && peer_listed rmw_cyclonedds_cpp; then
        expected=$((expected + 2))
    fi
    if peer_listed rmw_cyclonedds_cpp; then
        expected=$((expected + 2))
    fi
    if [[ ${#R_NAME[@]} -ne $expected ]]; then
        echo "[gate-ros2-xrmw] internal error: ${#R_NAME[@]} verdicts for ${expected} planned cases" >&2
        INTERNAL=$((INTERNAL + 1))
    fi

    for i in "${!R_NAME[@]}"; do
        case "${R_VERDICT[$i]}" in
            FAIL) d_fail=$((d_fail + 1)) ;;
            ENV) d_env=$((d_env + 1)) ;;
        esac
    done
    FAILED=$((FAILED + d_fail))
    ENV_N=$((ENV_N + d_env))

    write_outputs "$d_fail" "$d_env"
    echo
    echo "[gate-ros2-xrmw] ${DISTRO} table:"
    print_table | tee "${LOG_DIR}/xrmw-table.txt"
    echo
    echo "[gate-ros2-xrmw] ${DISTRO}: ${#R_NAME[@]} verdicts, ${d_fail} FAIL, ${d_env} ENV"
}

# ---------------------------------------------------------------------------
# Build-volume identity
# ---------------------------------------------------------------------------

# check_tree_identity: refuse to run on a build volume that was built from
# another tree. build-rmw.sh records the identity of the tree it built from in
# /build/tree-identity; a volume without a record counts as another tree. A
# distro whose image or volume is absent is left to preflight (SKIP). The read
# needs one short container per distro, started before any case container.
check_tree_identity() {
    local d volume recorded
    TREE_IDENTITY=$("$HERE/tree-identity.sh") || {
        echo "error: could not compute the tree identity (see above)" >&2
        exit "$USAGE_CODE"
    }
    for d in "${DISTROS[@]}"; do
        volume="hdds-ros2-build-${d}"
        docker image inspect "hdds-ros2:${d}" >/dev/null 2>&1 || continue
        docker volume inspect "$volume" >/dev/null 2>&1 || continue
        recorded=$(docker run --rm --network none -v "${volume}:/build:ro" "hdds-ros2:${d}" \
            cat /build/tree-identity 2>/dev/null) || recorded=""
        if [[ "$recorded" != "$TREE_IDENTITY" ]]; then
            echo "refusing to run: build volume ${volume} was built from [${recorded:-no identity recorded}], this tree is [${TREE_IDENTITY}]; rebuild with scripts/ros2/gate-ros2-build.sh --distro ${d}" >&2
            exit "$USAGE_CODE"
        fi
    done
}

check_tree_identity

for distro in "${DISTROS[@]}"; do
    run_distro "$distro"
done

echo "[gate-ros2-xrmw] evidence: ${EVIDENCE_DIR}"
if [[ $RAN -eq 0 ]]; then
    echo "[gate-ros2-xrmw] RESULT: SKIP (no distro could run; ${SKIPPED} skipped)"
    exit "$SKIP_CODE"
fi
if [[ $INTERNAL -gt 0 ]]; then
    echo "[gate-ros2-xrmw] RESULT: ERROR (internal bookkeeping mismatch; see above)"
    exit "$USAGE_CODE"
fi
if [[ $FAILED -gt 0 ]]; then
    echo "[gate-ros2-xrmw] RESULT: FAIL (${FAILED} cross-RMW case(s) failed, ${ENV_N} ENV, ${SKIPPED} distro(s) skipped)"
    exit "$FAIL_CODE"
fi
if [[ $ENV_N -gt 0 ]]; then
    echo "[gate-ros2-xrmw] RESULT: ENVIRONMENT (${ENV_N} verdict(s) not attributable to rmw_hdds)"
    exit "$ENV_CODE"
fi
echo "[gate-ros2-xrmw] RESULT: PASS (${RAN} distro(s) run, ${SKIPPED} skipped)"
exit 0
