#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# Gate: two ROS 2 nodes in SEPARATE containers, on a private bridge, talk to
# each other through rmw_hdds.
#
# Cases (each has a name, a hard pass/fail and its own log):
#   reader_first  rclpy listener up first, rclpy talker joins later
#   writer_first  rclpy talker up first, rclpy listener joins later
#                 -- the two orderings are separate cases ON PURPOSE: they do
#                 not behave the same today, and a gate that only ran the
#                 favourable one would be measuring its own setup
#   writer_first_peers
#                 the writer_first ordering again, with HDDS_DISCOVERY_PEERS
#                 pointing each container at the other's metatraffic unicast
#                 port: unicast SPDP instead of multicast SPDP
#   cli           `ros2 topic pub` -> `ros2 topic echo`
#   graph         the late container's graph cache carries the REMOTE node and
#                 topic (proof SEDP crossed the bridge); records two case
#                 names, graph_topics and graph_nodes
#   rclcpp        demo_nodes_cpp talker -> rclpy listener (C++ message path)
#   rclcpp_renamed, rclcpp_to_rclpy_renamed, rclpy_to_rclcpp_renamed
#                 the same talker/listener pairs on /gate_renamed. rmw_hdds
#                 picks its codec from the message type, not the topic name.
#                 The renamed pair exercises the topic path under another name.
#   rclcpp_float32_on_chatter
#                 demo_nodes_cpp content_filtering publisher -> subscriber, a
#                 Float32 on /chatter. The subscriber must survive its window
#                 and print values the publisher logged
#   rclcpp_message_content, rclcpp_to_rclpy_content
#                 fixed JointState, DiagnosticArray and ParameterValue
#                 instances, compared field by field: C++ -> C++ and C++ -> rclpy
#   sigint_listener  (no peer) a talker runs and stops, then SIGINT to the listener
#                 alone: it must exit with code 0 within 3 s
#   sigint_server    (no peer) an add_two_ints client makes one call and exits, then
#                 SIGINT to the idle server alone: it must exit with code 0 within 3 s
#   serialize_identity  (no peer) the same messages through the C and the C++
#                 type support must serialize to the same bytes
#   service       add_two_ints server + `ros2 service call` across containers
#   service_rclpy_to_rclcpp   add_two_ints served by rclcpp, called by rclpy (`ros2 service call`)
#   service_rclcpp_to_rclpy   add_two_ints served by rclpy, called by rclcpp
#   service_two_clients_a_first, service_two_clients_b_first
#                 two rclcpp clients in ONE process call one hdds server with
#                 interleaved bursts of four calls each, the first client first
#                 (or second). Every answer must be the sum of its own arguments,
#                 and the server must execute every call exactly once
#   service_same_process_hdds
#                 one node holds the server and the client of one service
#                 (no peer): the server must run exactly once, with (7,-3),
#                 and the client must get 4
#   service_same_container_hdds
#                 an add_two_ints server and its clients in ONE container, every
#                 transport at its default (the same-host path): five rclcpp
#                 calls and a run of rclpy calls, every one answered with 5
#   send_request_no_server_hdds
#   service_undeserializable_request_hdds
#                 an undecodable request under a valid identity is refused; the server goes on
#                 one request to a service nobody serves (no peer): the send
#                 must return RMW_RET_OK in under 100 ms
#   cpp_take_refuses_short_body
#                 a C++ subscriber must never deliver a body the walker refuses: a
#                 short SolidPrimitive (a definition without the polygon member)
#                 is sent between complete ones; the take fails and the
#                 subscriber delivers only the complete samples
#   security_enforce    ROS_SECURITY_STRATEGY=Enforce must REFUSE to start
#   security_permissive ... and Permissive must still start
#   domain_env    HDDS_DOMAIN_ID must beat ROS_DOMAIN_ID
#   rust_log      RUST_LOG must reach the engine from inside a ROS 2 node
#   take_sequence rmw_take_sequence short-reads and refuses both undersized
#                 sequences (no stock ROS 2 node ever calls it)
#
# Isolation: one freshly created bridge per run (named after the pid), so two
# gates on different distros never collide; ROS_DOMAIN_ID is LEASED per run
# (scripts/domain-lease.sh), not hardcoded, so this gate no longer collides
# with another gate, the TypeScript SDK suite, or a Rust test suite on the
# same host; the tree is bind-mounted read only; the build volume is
# mounted read only.
#
# Exit code: 0 every case passed, 1 at least one FAIL, 2 usage or internal
# error, 77 SKIP. The number of failed cases is in the summary line and in
# result.json; it is not the exit status.
set -uo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SKIP_CODE=77

DISTRO=""
# The full expected set, in one place. `graph` records TWO case names
# (graph_topics, graph_nodes); both are accepted as selectors so the names in
# the results table are the names you can ask for.
ALL_CASES=(reader_first writer_first writer_first_peers cli graph rclcpp
           rclcpp_renamed rclcpp_to_rclpy_renamed rclpy_to_rclcpp_renamed
           rclcpp_float32_on_chatter rclcpp_message_content rclcpp_to_rclpy_content
           service service_rclpy_to_rclcpp service_rclcpp_to_rclpy service_counts
           service_two_clients_a_first service_two_clients_b_first
           cpp_take_refuses_short_body
           security_enforce security_permissive domain_env rust_log
           take_sequence serialize_identity
           service_same_process_hdds service_same_container_hdds send_request_no_server_hdds
           service_undeserializable_request_hdds
           sigint_listener sigint_server)
CASE_ALIASES=(graph_topics graph_nodes)
CASES=$(IFS=,; echo "${ALL_CASES[*]}")
SETTLE=5           # seconds the first side gets before the second starts
WINDOW=25          # seconds the second side runs
COUNT_WINDOW=30   # seconds the service_counts observer samples for
MIN_SAMPLES=5      # a case passes on at least this many received samples
EVIDENCE_DIR="${HDDS_ROS2_EVIDENCE_DIR:-}"

usage() {
    cat <<'EOF'
Usage: scripts/ros2/gate-ros2-pubsub.sh --distro {humble|iron|jazzy} [options]

Options:
  --distro NAME      ROS 2 distro (required)
  --cases LIST       comma-separated subset of reader_first,writer_first,
                     writer_first_peers,cli,graph,rclcpp,rclcpp_renamed,
                     rclcpp_to_rclpy_renamed,rclpy_to_rclcpp_renamed,
                     rclcpp_float32_on_chatter,rclcpp_message_content,
                     rclcpp_to_rclpy_content,service,service_rclpy_to_rclcpp,
                     service_rclcpp_to_rclpy,service_counts,service_two_clients_a_first,
                     service_two_clients_b_first,cpp_take_refuses_short_body,
                     security_enforce,
                     security_permissive,domain_env,rust_log,take_sequence,
                     serialize_identity,sigint_listener,sigint_server,service_same_process_hdds,
                     service_same_container_hdds,
                     send_request_no_server_hdds, service_undeserializable_request_hdds
                     (graph_topics and graph_nodes are accepted for graph)
  --settle SECONDS   how long the first side runs alone (default 5)
  --window SECONDS   how long the second side runs (default 25)
  --min-samples N    samples needed to pass a pub/sub case (default 5)
  --evidence-dir DIR where per-case logs and result.json are written
                     (default: a temp dir, printed at the end)
  -h, --help         this text
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --distro) DISTRO="$2"; shift 2 ;;
        --cases) CASES="$2"; shift 2 ;;
        --settle) SETTLE="$2"; shift 2 ;;
        --window) WINDOW="$2"; shift 2 ;;
        --min-samples) MIN_SAMPLES="$2"; shift 2 ;;
        --evidence-dir) EVIDENCE_DIR="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done

[[ -n "$DISTRO" ]] || { echo "error: --distro is required" >&2; exit 2; }

# An unknown case name used to select nothing at all: RESULTS stayed empty,
# FAILED stayed 0 and the script exited 0 having measured NOTHING. In a gate
# whose header promises "never a silent pass", a typo in --cases was a green
# run. Refuse the name instead.
KNOWN_CASES=("${ALL_CASES[@]}" "${CASE_ALIASES[@]}")
IFS=',' read -r -a REQUESTED_CASES <<< "$CASES"
for requested in "${REQUESTED_CASES[@]}"; do
    requested=$(echo "$requested" | tr -d '[:space:]')
    [[ -n "$requested" ]] || continue
    found=no
    for known in "${KNOWN_CASES[@]}"; do
        [[ "$requested" == "$known" ]] && { found=yes; break; }
    done
    if [[ "$found" != yes ]]; then
        echo "error: unknown case '${requested}'. Known: ${KNOWN_CASES[*]}" >&2
        exit 2
    fi
done

IMAGE="hdds-ros2:${DISTRO}"
VOLUME="hdds-ros2-build-${DISTRO}"
NET="hdds-ros2-${DISTRO}-$$"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "SKIP: docker not available"
    exit "$SKIP_CODE"
fi
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "SKIP: image ${IMAGE} absent (tools/docker-ros2/build-image.sh --distro ${DISTRO})"
    exit "$SKIP_CODE"
fi
if ! docker volume inspect "$VOLUME" >/dev/null 2>&1; then
    echo "SKIP: build volume ${VOLUME} absent (run scripts/ros2/gate-ros2-build.sh --distro ${DISTRO} first)"
    exit "$SKIP_CODE"
fi

# Refuse to run on a build volume built from another tree, as the cross-RMW gate
# does (gate-ros2-xrmw.sh check_tree_identity). Without it a probe built from an
# older source ran here unnoticed (service_undeserializable_request_hdds).
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TREE_IDENTITY=$("$HERE/tree-identity.sh") || {
    echo "error: could not compute the tree identity (see above)" >&2
    exit 2
}
recorded=$(docker run --rm --network none -v "${VOLUME}:/build:ro" "$IMAGE" \
    cat /build/tree-identity 2>/dev/null) || recorded=""
if [[ "$recorded" != "$TREE_IDENTITY" ]]; then
    echo "refusing to run: build volume ${VOLUME} was built from [${recorded:-no identity recorded}], this tree is [${TREE_IDENTITY}]; rebuild with scripts/ros2/gate-ros2-build.sh --distro ${DISTRO}" >&2
    exit 2
fi

if [[ -z "$EVIDENCE_DIR" ]]; then
    EVIDENCE_DIR=$(mktemp -d -t hdds-ros2-gate-XXXXXX)
fi
mkdir -p "$EVIDENCE_DIR"
LOG_DIR="${EVIDENCE_DIR}/${DISTRO}"
mkdir -p "$LOG_DIR"

# The two containers below MUST share one domain to talk to each other, but
# the number itself must not be a literal: with a fixed domain, two gates for
# different distros running at once -- or this gate running alongside the
# TypeScript SDK suite or a Rust test suite on the same host -- would pick
# the same number. Leased instead, from the SAME kernel-arbitrated token table
# crates/hdds/src/test_support/domains.rs's Rust tests and the TypeScript
# SDK's tests use. See scripts/domain-lease.sh for the protocol. Acquired
# right before the cleanup trap is installed, so there is no window where a
# SKIP exit could leak a held lease.
# shellcheck source=../domain-lease.sh
source "${REPO_ROOT}/scripts/domain-lease.sh"
if ! hdds_domain_lease_acquire; then
    echo "SKIP: could not lease a DDS test domain (see stderr above)"
    exit "$SKIP_CODE"
fi
ROS_DOMAIN="$HDDS_LEASED_DOMAIN"

CONTAINERS=()
cleanup() {
    for c in "${CONTAINERS[@]:-}"; do
        [[ -n "$c" ]] && docker rm -f "$c" >/dev/null 2>&1
    done
    docker network rm "$NET" >/dev/null 2>&1
    hdds_domain_lease_release
}
trap cleanup EXIT

# A fixed /24 per run: the static-peer case has to be able to NAME the two
# addresses before the containers exist. The third octet is derived from the
# pid so two gates never pick the same subnet.
SUBNET_OCTET=$(( ($$ % 200) + 30 ))
SUBNET="172.31.${SUBNET_OCTET}.0/24"
IP_A="172.31.${SUBNET_OCTET}.10"
IP_B="172.31.${SUBNET_OCTET}.11"
IP_C="172.31.${SUBNET_OCTET}.12"
METATRAFFIC_PORT=$(( 7400 + 250 * ROS_DOMAIN + 10 ))   # RTPS: PB + DG*domain + d1 + PG*0

docker network rm "$NET" >/dev/null 2>&1
if ! docker network create --driver bridge --subnet "$SUBNET" "$NET" >/dev/null 2>&1; then
    echo "SKIP: could not create a private bridge on ${SUBNET} (address range already in use?)"
    exit "$SKIP_CODE"
fi

# start_side <container-name> <role> <seconds> <ip> [peer-ip]
# A peer-ip sets HDDS_DISCOVERY_PEERS, i.e. unicast SPDP instead of multicast.
start_side() {
    local name="$1" role="$2" secs="$3" ip="$4" peer="${5:-}"
    local peers_env=()
    [[ -n "$peer" ]] && peers_env=(-e "HDDS_DISCOVERY_PEERS=${peer}:${METATRAFFIC_PORT}")
    # CASE_EXTRA_ENV is how a case asks for a REGIME, not just a value: the
    # static-peer case sets HDDS_MULTICAST_DISABLE=1 through it, because
    # setting the peer list while the bridge still carries multicast proves
    # nothing - every peer would have been found anyway, which is why that case
    # passed at the base commit where the variable was inert.
    local extra_env=()
    if [[ -n "${CASE_EXTRA_ENV:-}" ]]; then
        # shellcheck disable=SC2206
        local kv=(${CASE_EXTRA_ENV})
        for entry in "${kv[@]}"; do extra_env+=(-e "$entry"); done
    fi
    CONTAINERS+=("$name")
    # No --rm: the container must survive its process so `docker logs` can
    # still read it. The EXIT trap removes every container it started.
    docker run -d --name "$name" --network "$NET" --ip "$ip" \
        -v "${REPO_ROOT}:/hdds:ro" \
        -v "${VOLUME}:/build:ro" \
        -e "ROS_DISTRO=${DISTRO}" \
        -e "ROS_DOMAIN_ID=${ROS_DOMAIN}" \
        -e "RMW_IMPLEMENTATION=rmw_hdds" \
        "${peers_env[@]}" \
        "${extra_env[@]}" \
        "$IMAGE" \
        bash /hdds/tools/docker-ros2/in-container/run-case.sh "$role" "$secs" >/dev/null
}

stop_side() {
    local name="$1"
    docker rm -f "$name" >/dev/null 2>&1 || true
}

RESULTS=()
FAILED=0

record() {
    local case_name="$1" verdict="$2" detail="$3"
    RESULTS+=("${case_name}|${verdict}|${detail}")
    printf '[gate-ros2-pubsub] %-13s %-4s %s\n' "$case_name" "$verdict" "$detail"
    [[ "$verdict" == "FAIL" ]] && FAILED=$((FAILED + 1))
    return 0
}

selected() {
    [[ ",${CASES}," == *",$1,"* ]] && return 0
    # graph_topics / graph_nodes are the names the results table and
    # result.json use; accept either as a request for the graph case.
    if [[ "$1" == graph ]]; then
        [[ ",${CASES}," == *",graph_topics,"* || ",${CASES}," == *",graph_nodes,"* ]]
        return
    fi
    return 1
}

# ---------------------------------------------------------------------------
# pair_run <name> <first-role> <second-role> [peers]
# Starts the two sides (the second one SETTLE seconds later), waits for the
# second side's window to end, and leaves the logs in ${LOG_DIR}/<name>-a.log
# (first side) and ${LOG_DIR}/<name>-b.log (second side). PAIR_B_EXIT is the
# second container's exit code: 137 is our own `timeout -s KILL`; any other
# value means the process ended on its own (ros2 run reports a child killed by
# SIGSEGV with a status of its own, not 139).
# ---------------------------------------------------------------------------
pair_run() {
    local name="$1" first_role="$2" second_role="$3" use_peers="${4:-no}"
    local first="hdds-${DISTRO}-${name}-a-$$" second="hdds-${DISTRO}-${name}-b-$$"
    local total=$((SETTLE + WINDOW + 10))
    local peer_a="" peer_b=""
    local saved_extra_env="${CASE_EXTRA_ENV:-}"
    if [[ "$use_peers" == "peers" ]]; then
        peer_a="$IP_B"; peer_b="$IP_A"
        CASE_EXTRA_ENV="${saved_extra_env} HDDS_MULTICAST_DISABLE=1"
    fi

    start_side "$first" "$first_role" "$total" "$IP_A" "$peer_a"
    sleep "$SETTLE"
    start_side "$second" "$second_role" "$WINDOW" "$IP_B" "$peer_b"
    CASE_EXTRA_ENV="$saved_extra_env"
    sleep $((WINDOW + 2))

    docker wait "$second" >/dev/null 2>&1 || true
    PAIR_B_EXIT=$(docker inspect -f '{{.State.ExitCode}}' "$second" 2>/dev/null || echo 255)
    docker logs "$first"  > "${LOG_DIR}/${name}-a.log" 2>&1 || true
    docker logs "$second" > "${LOG_DIR}/${name}-b.log" 2>&1 || true
    stop_side "$first"; stop_side "$second"
}

# The second side ran to the end of its window, i.e. it was stopped by our
# timeout and was not killed by anything else.
second_ran_window() {
    [[ "$PAIR_B_EXIT" == 137 || "$PAIR_B_EXIT" == 124 ]]
}

# ---------------------------------------------------------------------------
# A pub/sub case: <name> <first-role> <second-role> <grep pattern> <which side
# is measured: first|second> [peers]
# ---------------------------------------------------------------------------
pubsub_case() {
    local name="$1" first_role="$2" second_role="$3" pattern="$4" measured="$5"
    local use_peers="${6:-no}"
    pair_run "$name" "$first_role" "$second_role" "$use_peers"

    local measured_log="${LOG_DIR}/${name}-b.log"
    [[ "$measured" == "first" ]] && measured_log="${LOG_DIR}/${name}-a.log"

    local got
    got=$(grep -c -- "$pattern" "$measured_log" 2>/dev/null || true)
    got=${got:-0}
    if [[ "$got" -ge "$MIN_SAMPLES" ]]; then
        record "$name" PASS "${got} samples received (>= ${MIN_SAMPLES}) in ${WINDOW}s"
    else
        record "$name" FAIL "${got} samples received (< ${MIN_SAMPLES}) in ${WINDOW}s; see ${measured_log}"
    fi
}

# A value counts as a sample only when the publisher logged the same value. Both
# logs print %f; the comparison is numeric, after the same %.6f normalisation.
read -r -d '' FLOAT_MATCH_AWK <<'AWK' || true
FILENAME == ARGV[1] {
    if (index($0, "Publishing: ") > 0) {
        s = substr($0, index($0, "Publishing: ") + 12)
        sub(/^'/, "", s)
        sub(/'.*/, "", s)
        published[sprintf("%.6f", s + 0)] = 1
    }
    next
}
index($0, "temperature data: [") > 0 {
    s = substr($0, index($0, "temperature data: [") + 19)
    sub(/\].*/, "", s)
    received++
    if (sprintf("%.6f", s + 0) in published) {
        matched++
    }
}
END { print matched + 0, received + 0 }
AWK

# ---------------------------------------------------------------------------
# A content case: the publisher's fixed messages, compared field by field by the
# subscriber on the other side. Passes when every type reports CONTENT OK at
# least once and no type reports MISMATCH.
# content_case <name> <publisher-role> <subscriber-role>
# ---------------------------------------------------------------------------
content_case() {
    local name="$1" pub_role="$2" sub_role="$3"
    pair_run "$name" "$pub_role" "$sub_role"
    local log="${LOG_DIR}/${name}-b.log" type_name missing="" mismatched=""
    for type_name in JointState DiagnosticArray ParameterValue; do
        grep -q -- "CONTENT ${type_name} OK" "$log" || missing="${missing} ${type_name}"
        if grep -q -- "CONTENT ${type_name} MISMATCH" "$log"; then
            mismatched="${mismatched} ${type_name}"
        fi
    done
    if [[ -z "$missing" && -z "$mismatched" ]] && second_ran_window; then
        record "$name" PASS "all three types match field by field (subscriber ran its ${WINDOW}s window)"
    else
        record "$name" FAIL "no OK for:${missing:- none}; MISMATCH for:${mismatched:- none}; subscriber exit ${PAIR_B_EXIT}; see ${log}"
    fi
}

if selected reader_first; then
    # The reader is already up when the writer joins.
    pubsub_case reader_first listener_py talker_py "I heard" first
fi

if selected writer_first; then
    # The writer is already up when the reader joins - the late-joining reader.
    pubsub_case writer_first talker_py listener_py "I heard" second
fi

if selected writer_first_peers; then
    # Same ordering, unicast SPDP ONLY: HDDS_DISCOVERY_PEERS points each
    # container at the other's metatraffic unicast port AND
    # HDDS_MULTICAST_DISABLE=1 removes the multicast path, so the only way the
    # two sides can find each other is the peer list. With multicast left on,
    # this case passes whether or not the list reaches the participant.
    pubsub_case writer_first_peers talker_py listener_py "I heard" second peers
fi

if selected cli; then
    pubsub_case cli cli_echo cli_pub "data:" first
fi

if selected rclcpp; then
    # C++ publisher, Python subscriber: proves the rclcpp message path puts the
    # same CDR on the wire the rclpy path reads.
    pubsub_case rclcpp listener_py talker_cpp "I heard" first
fi

# The renamed cases move the demo talker and listener off /chatter. Both sides
# are remapped through GATE_TOPIC, the same variable the xrmw gate uses.
if selected rclcpp_renamed; then
    CASE_EXTRA_ENV="GATE_TOPIC=/gate_renamed"
    pubsub_case rclcpp_renamed talker_cpp listener_cpp "I heard" second
    CASE_EXTRA_ENV=""
fi

if selected rclcpp_to_rclpy_renamed; then
    CASE_EXTRA_ENV="GATE_TOPIC=/gate_renamed"
    pubsub_case rclcpp_to_rclpy_renamed talker_cpp listener_py "I heard" second
    CASE_EXTRA_ENV=""
fi

if selected rclpy_to_rclcpp_renamed; then
    CASE_EXTRA_ENV="GATE_TOPIC=/gate_renamed"
    pubsub_case rclpy_to_rclcpp_renamed talker_py listener_cpp "I heard" second
    CASE_EXTRA_ENV=""
fi

if selected rclcpp_float32_on_chatter; then
    # The C++ Float32 case that killed the C++ subscriber with SIGSEGV while the
    # topic was named chatter. Two things must hold: the subscriber survives its
    # window, and the values it prints are values the publisher logged. A line
    # that parses as a number but was never published is not a sample.
    pair_run rclcpp_float32_on_chatter content_filtering_publisher content_filtering_subscriber
    float_pub_log="${LOG_DIR}/rclcpp_float32_on_chatter-a.log"
    float_sub_log="${LOG_DIR}/rclcpp_float32_on_chatter-b.log"
    read -r float_matched float_received <<< "$(awk "$FLOAT_MATCH_AWK" "$float_pub_log" "$float_sub_log")"
    if second_ran_window && (( float_matched >= MIN_SAMPLES )); then
        record rclcpp_float32_on_chatter PASS "${float_matched} of ${float_received} received values were logged by the publisher (>= ${MIN_SAMPLES}); subscriber ran its ${WINDOW}s window"
    else
        record rclcpp_float32_on_chatter FAIL "${float_matched} of ${float_received} received values were logged by the publisher (need >= ${MIN_SAMPLES}); subscriber exit ${PAIR_B_EXIT} (137 = its window ended, anything else ended early); see ${float_sub_log}"
    fi
fi

if selected rclcpp_message_content; then
    content_case rclcpp_message_content content_pub_cpp content_sub_cpp
fi

if selected rclcpp_to_rclpy_content; then
    content_case rclcpp_to_rclpy_content content_pub_cpp content_sub_py
fi

if selected graph; then
    graph_first="hdds-${DISTRO}-graph-a-$$"
    graph_second="hdds-${DISTRO}-graph-b-$$"
    start_side "$graph_first" talker_py $((SETTLE + 30)) "$IP_A" "$IP_B"
    sleep "$SETTLE"
    start_side "$graph_second" graph_probe 25 "$IP_B" "$IP_A"
    sleep 27
    docker logs "$graph_second" > "${LOG_DIR}/graph-b.log" 2>&1 || true
    docker logs "$graph_first"  > "${LOG_DIR}/graph-a.log" 2>&1 || true
    stop_side "$graph_first"; stop_side "$graph_second"
    # Two separate claims, because they do not hold equally today.
    if grep -q '^/chatter$' "${LOG_DIR}/graph-b.log" \
       && grep -q 'std_msgs/msg/String' "${LOG_DIR}/graph-b.log"; then
        record graph_topics PASS "the remote /chatter topic and its type reached the other container's graph cache (SEDP crossed the bridge)"
    else
        record graph_topics FAIL "the remote /chatter topic or its type is missing from the graph cache; see ${LOG_DIR}/graph-b.log"
    fi
    if grep -q '^/talker$' "${LOG_DIR}/graph-b.log"; then
        record graph_nodes PASS "the remote /talker node is in \`ros2 node list\`"
    else
        record graph_nodes FAIL "\`ros2 node list\` does not show the remote /talker node: rmw_get_node_names reports local nodes only, remote participants never reach the node side of the graph cache; see ${LOG_DIR}/graph-b.log"
    fi
fi

if selected service; then
    svc_first="hdds-${DISTRO}-service-a-$$"
    svc_second="hdds-${DISTRO}-service-b-$$"
    start_side "$svc_first" service_server $((SETTLE + 40)) "$IP_A" "$IP_B"
    sleep "$SETTLE"
    start_side "$svc_second" service_call 35 "$IP_B" "$IP_A"
    sleep 37
    docker logs "$svc_second" > "${LOG_DIR}/service-b.log" 2>&1 || true
    docker logs "$svc_first"  > "${LOG_DIR}/service-a.log" 2>&1 || true
    stop_side "$svc_first"; stop_side "$svc_second"
    if grep -q 'sum=5' "${LOG_DIR}/service-b.log"; then
        record service PASS "add_two_ints(2,3) answered 5 across containers"
    else
        record service FAIL "no answer from add_two_ints across containers; see ${LOG_DIR}/service-b.log"
    fi
fi

# service_case <name> <server role> <client role> <grep pattern>
# The client's log must show the pattern: that is the answer 5 crossing the bridge.
service_case() {
    local name="$1" server_role="$2" client_role="$3" pattern="$4"
    local first="hdds-${DISTRO}-${name}-a-$$" second="hdds-${DISTRO}-${name}-b-$$"
    start_side "$first" "$server_role" $((SETTLE + 40)) "$IP_A" "$IP_B"
    sleep "$SETTLE"
    start_side "$second" "$client_role" 35 "$IP_B" "$IP_A"
    sleep 37
    docker logs "$second" > "${LOG_DIR}/${name}-b.log" 2>&1 || true
    docker logs "$first"  > "${LOG_DIR}/${name}-a.log" 2>&1 || true
    stop_side "$first"; stop_side "$second"
    if grep -q -- "$pattern" "${LOG_DIR}/${name}-b.log"; then
        record "$name" PASS "add_two_ints(2,3) answered 5 across containers (${server_role} -> ${client_role})"
    else
        record "$name" FAIL "no answer (/${pattern}/) from add_two_ints across containers; server ${server_role}, client ${client_role}; see ${LOG_DIR}/${name}-b.log"
    fi
}

if selected service_rclpy_to_rclcpp; then
    service_case service_rclpy_to_rclcpp service_server_cpp service_call 'sum=5'
fi

if selected service_rclcpp_to_rclpy; then
    service_case service_rclcpp_to_rclpy service_server service_client_cpp 'Result of add_two_ints: 5'
fi

# service_two_clients <name> <client-role>: the server is the hdds oracle
# (add_two_oracle_server) and the client role runs two clients in one process
# (two_clients_probe.cpp). The server log must show eight executions and the
# client log eight answers, each equal to the sum of its own arguments.
service_two_clients_case() {
    local name="$1" client_role="$2"
    pair_run "$name" add_two_oracle_server "$client_role"
    local server_log="${LOG_DIR}/${name}-a.log" client_log="${LOG_DIR}/${name}-b.log"
    local executions answered foreign wrong timeouts
    executions=$(grep -c '^ORACLE_EXEC ' "$server_log" || true)
    answered=$(grep -c 'verdict=OK' "$client_log" || true)
    foreign=$(grep -c 'verdict=WRONG_ANSWER_FOREIGN_SUM' "$client_log" || true)
    wrong=$(grep -c 'verdict=WRONG_ANSWER$' "$client_log" || true)
    timeouts=$(grep -c 'verdict=TIMEOUT' "$client_log" || true)
    if [[ "${answered:-0}" -eq 8 && "${foreign:-0}" -eq 0 && "${wrong:-0}" -eq 0 \
          && "${timeouts:-0}" -eq 0 && "${executions:-0}" -eq 8 ]]; then
        record "$name" PASS "8 of 8 answers are the sums of their own arguments, 8 executions on the server"
    else
        record "$name" FAIL "answers ${answered:-0} own, ${foreign:-0} foreign-sum, ${wrong:-0} wrong, ${timeouts:-0} timed out; server executions ${executions:-0} (need 8); see ${client_log} and ${server_log}"
    fi
}

if selected service_two_clients_a_first; then
    service_two_clients_case service_two_clients_a_first two_clients_a_first
fi

if selected service_two_clients_b_first; then
    service_two_clients_case service_two_clients_b_first two_clients_b_first
fi

# service_counts: the graph counts of one service, read by a third container
# while the server and an idle client come up. An observer that starts alone
# must see 0 servers and 0 clients; once both are up it must see 1 and 1
# (rclpy Node.count_services and Node.count_clients). Jazzy only: Humble's rmw
# API has no rmw_count_services or rmw_count_clients, so there is nothing to ask.
if selected service_counts; then
    if [[ "$DISTRO" != jazzy ]]; then
        echo "[gate-ros2-pubsub] service_counts not run on ${DISTRO}: its rmw API has no rmw_count_services/rmw_count_clients"
    else
        cnt_obs="hdds-${DISTRO}-counts-obs-$$"
        cnt_srv="hdds-${DISTRO}-counts-srv-$$"
        cnt_cli="hdds-${DISTRO}-counts-cli-$$"
        start_side "$cnt_obs" count_observe $((SETTLE + COUNT_WINDOW + 15)) "$IP_A" "$IP_B"
        sleep "$SETTLE"
        start_side "$cnt_srv" service_server $((COUNT_WINDOW + 15)) "$IP_B" "$IP_A"
        start_side "$cnt_cli" count_idle_client $((COUNT_WINDOW + 15)) "$IP_C" "$IP_A"
        sleep $((COUNT_WINDOW + 5))
        cnt_log="${LOG_DIR}/service_counts.log"
        docker logs "$cnt_obs" > "$cnt_log" 2>&1 || true
        docker logs "$cnt_srv" > "${LOG_DIR}/service_counts-server.log" 2>&1 || true
        docker logs "$cnt_cli" > "${LOG_DIR}/service_counts-client.log" 2>&1 || true
        stop_side "$cnt_obs"; stop_side "$cnt_srv"; stop_side "$cnt_cli"
        first=$(grep '^COUNT ' "$cnt_log" | head -n1 | sed -n 's/.*services=\([0-9]*\) clients=\([0-9]*\).*/\1 \2/p')
        last=$(grep '^COUNT ' "$cnt_log" | tail -n1 | sed -n 's/.*services=\([0-9]*\) clients=\([0-9]*\).*/\1 \2/p')
        samples=$(grep -c '^COUNT ' "$cnt_log" || true)
        if [[ "$first" == "0 0" && "$last" == "1 1" ]]; then
            record service_counts PASS "observer saw 0 servers and 0 clients alone, then 1 server and 1 client (services and clients, ${samples} samples)"
        else
            record service_counts FAIL "first sample services/clients '${first:-none}', last sample '${last:-none}' (${samples} samples, expected 0 0 then 1 1); see ${cnt_log}"
        fi
    fi
fi

# cpp_take_refuses_short_body: the subscriber (C++) is the first side, so it is listening before the
# publisher starts sending.
if selected cpp_take_refuses_short_body; then
    pair_run cpp_take_refuses_short_body short_body_sub short_body_pub
    short_body_log="${LOG_DIR}/cpp_take_refuses_short_body-a.log"
    short_body_done=$(grep -E 'SHORT_BODY_SUB_DONE' "$short_body_log" | tail -n 1)
    short_body_received=$(printf '%s\n' "$short_body_done" | sed -n 's/.*received=\([0-9]*\).*/\1/p')
    short_body_valid=$(printf '%s\n' "$short_body_done" | sed -n 's/.*valid=\([0-9]*\).*/\1/p')
    short_body_take_errors=$(grep -c 'unexpectedly failed: deserialization failed' "$short_body_log" || true)
    if [[ -n "$short_body_done" && -n "$short_body_received" && "$short_body_received" == "$short_body_valid" \
          && "${short_body_valid:-0}" -ge 6 && "${short_body_take_errors:-0}" -ge 1 ]]; then
        record cpp_take_refuses_short_body PASS "every delivered sample is a complete message (${short_body_valid}); ${short_body_take_errors} short sample(s) refused by the take"
    else
        record cpp_take_refuses_short_body FAIL "delivered ${short_body_received:-?} sample(s), ${short_body_valid:-?} complete, take refusals ${short_body_take_errors:-0}; done line: ${short_body_done:-none}; see ${short_body_log}"
    fi
fi

# ---------------------------------------------------------------------------
# Single-container cases. These need no peer: they measure what ONE node does
# with an environment, which is exactly the class of claim that had no gate at
# all before (a start-refusal, a resolved domain, a logger).
#
# solo_case <case-name> <role> <seconds> <env "K=V K=V"> <expect-exit ok|fail>
#           <grep pattern> <detail-on-pass>
# ---------------------------------------------------------------------------
solo_case() {
    local name="$1" role="$2" secs="$3" env_kv="$4" expect="$5" pattern="$6" detail="$7"
    local cname="hdds-${DISTRO}-${name}-$$"
    local saved_extra_env="${CASE_EXTRA_ENV:-}"
    CASE_EXTRA_ENV="${saved_extra_env} ${env_kv}"
    start_side "$cname" "$role" "$secs" "$IP_A" ""
    CASE_EXTRA_ENV="$saved_extra_env"
    # The container is started detached; wait for the process rather than
    # sleeping past it, so a refusal is measured the moment it happens.
    local rc
    rc=$(docker wait "$cname" 2>/dev/null || echo 255)
    docker logs "$cname" > "${LOG_DIR}/${name}.log" 2>&1 || true
    stop_side "$cname"

    local exit_ok=no
    if [[ "$expect" == ok && "$rc" == 0 ]]; then exit_ok=yes; fi
    # `timeout -s KILL` reports 137 for a node that ran its full window: that
    # is the normal end of a healthy long-running role.
    if [[ "$expect" == ok && ( "$rc" == 124 || "$rc" == 137 ) ]]; then exit_ok=yes; fi
    if [[ "$expect" == fail && "$rc" != 0 && "$rc" != 124 && "$rc" != 137 ]]; then exit_ok=yes; fi

    if [[ "$exit_ok" == yes ]] && grep -q -- "$pattern" "${LOG_DIR}/${name}.log"; then
        record "$name" PASS "$detail (exit ${rc})"
    else
        record "$name" FAIL "expected exit ${expect} and /${pattern}/ in the log; got exit ${rc}; see ${LOG_DIR}/${name}.log"
    fi
}

if selected security_enforce; then
    # rmw_hdds implements no ROS 2 security keystore. A node started with
    # ROS_SECURITY_STRATEGY=Enforce used to come up UNSECURED while believing
    # it was protected. It must refuse instead - and a start-refusal is the
    # highest-blast-radius behaviour on this branch, so it gets a case.
    solo_case security_enforce talker_py 25 \
        "ROS_SECURITY_ENABLE=true ROS_SECURITY_STRATEGY=Enforce ROS_SECURITY_KEYSTORE=/tmp/ks" \
        fail "refusing to start unsecured" \
        "ROS_SECURITY_STRATEGY=Enforce is refused instead of starting a node that is not secured"
fi

if selected security_permissive; then
    # Permissive is exactly the mode that says "start without security if you
    # have to". It must still start, and it must SAY it is unsecured.
    solo_case security_permissive talker_py 15 \
        "ROS_SECURITY_ENABLE=true ROS_SECURITY_STRATEGY=Permissive ROS_SECURITY_KEYSTORE=/tmp/ks" \
        ok "runs WITHOUT DDS-Security" \
        "ROS_SECURITY_STRATEGY=Permissive starts the node and says plainly that it is unsecured"
fi

if selected domain_env; then
    # HDDS_DOMAIN_ID was documented, parsed, unit-tested and applied to
    # nothing; ROS_DOMAIN_ID is CLEARED below (not just left at its leased
    # value), so a log line naming 88 can only come from HDDS_DOMAIN_ID being
    # honoured, never from whatever domain this run happened to lease.
    # ROS_DOMAIN_ID has to be CLEARED: rcl resolves it itself and passes an
    # explicit domain down, which is the caller's and must win. HDDS_DOMAIN_ID
    # acts where ROS_DOMAIN_ID acts - when rcl passed no domain of its own.
    # 88 itself is a literal by the same logic as domains.rs's
    # TEST_PINNED_DOMAINS: it is the value under test, not an arbitrary pick,
    # so it stays hardcoded here on purpose.
    solo_case domain_env talker_py 15 \
        "ROS_DOMAIN_ID= HDDS_DOMAIN_ID=88" \
        ok "RMW HDDS initialized (domain 88)" \
        "HDDS_DOMAIN_ID=88 reached the participant (base: domain 0, the variable was inert)"
fi

if selected take_sequence; then
    # rmw_take_sequence: a short read, and BOTH capacity refusals. Its only
    # proof used to be the symbol gate, which by build-rmw.sh's own comment
    # proves presence, not behaviour.
    #
    # Two containers, like every other data case: a publisher and a subscriber
    # on the SAME participant crash inside rcl_wait on this stack (the shm
    # shim in rmw_wait.c), which is a separate pre-existing defect named in
    # docs/deltas/ros2.md and not what this case is measuring.
    ts_first="hdds-${DISTRO}-take_sequence-a-$$"
    ts_second="hdds-${DISTRO}-take_sequence-b-$$"
    start_side "$ts_first" talker_py $((SETTLE + 45)) "$IP_A" ""
    sleep "$SETTLE"
    start_side "$ts_second" take_sequence 40 "$IP_B" ""
    sleep 42
    docker logs "$ts_second" > "${LOG_DIR}/take_sequence.log" 2>&1 || true
    docker logs "$ts_first"  > "${LOG_DIR}/take_sequence-a.log" 2>&1 || true
    stop_side "$ts_first"; stop_side "$ts_second"
    if grep -q "PROBE take_sequence done: 0 failure(s)" "${LOG_DIR}/take_sequence.log"; then
        record take_sequence PASS "$(grep -c '^PROBE .* PASS' "${LOG_DIR}/take_sequence.log") probe assertion(s) passed: short read, payloads, and BOTH capacity refusals"
    else
        record take_sequence FAIL "the take_sequence probe did not report a clean run; see ${LOG_DIR}/take_sequence.log"
    fi
fi

if selected serialize_identity; then
    # One process, no peer: the same three messages built as C structs and as
    # C++ structs, serialized through rmw_serialize, must give the same bytes.
    id_name="hdds-${DISTRO}-serialize_identity-$$"
    start_side "$id_name" serialize_identity 60 "$IP_A" ""
    docker wait "$id_name" >/dev/null 2>&1 || true
    docker logs "$id_name" > "${LOG_DIR}/serialize_identity.log" 2>&1 || true
    stop_side "$id_name"
    id_missing=""
    for type_name in JointState DiagnosticArray ParameterValue; do
        grep -q -- "IDENTITY ${type_name} OK" "${LOG_DIR}/serialize_identity.log" \
            || id_missing="${id_missing} ${type_name}"
    done
    if [[ -z "$id_missing" ]]; then
        record serialize_identity PASS "C and C++ type support serialize identical bytes for JointState, DiagnosticArray and ParameterValue"
    else
        id_first=$(grep -E '^IDENTITY [A-Za-z]+ (DIFF|ERROR)' "${LOG_DIR}/serialize_identity.log" | head -n 1)
        record serialize_identity FAIL "not identical (or not produced) for:${id_missing}; first probe line: ${id_first:-none}; see ${LOG_DIR}/serialize_identity.log"
    fi
fi

if selected sigint_listener; then
    # One container, no peer: a talker runs and stops first, then SIGINT goes to
    # the listener alone. The listener must exit with code 0 within 3 s.
    sl_name="hdds-${DISTRO}-sigint_listener-$$"
    start_side "$sl_name" sigint_listener 60 "$IP_A" ""
    timeout -k 5 90 docker wait "$sl_name" >/dev/null 2>&1 || true
    docker logs "$sl_name" > "${LOG_DIR}/sigint_listener.log" 2>&1 || true
    stop_side "$sl_name"
    sl_line=$(grep -E '^SIGINT-CASE listener (PASS|FAIL)' "${LOG_DIR}/sigint_listener.log" | head -n 1)
    if [[ "$sl_line" == "SIGINT-CASE listener PASS "* ]]; then
        record sigint_listener PASS "${sl_line#SIGINT-CASE listener PASS }"
    else
        record sigint_listener FAIL "${sl_line:-no SIGINT-CASE line}; see ${LOG_DIR}/sigint_listener.log"
    fi
fi

if selected sigint_server; then
    # One container, no peer: an add_two_ints client makes one call and exits,
    # then SIGINT goes to the idle server alone. The server must exit with code 0
    # within 3 s.
    ss_name="hdds-${DISTRO}-sigint_server-$$"
    start_side "$ss_name" sigint_server 60 "$IP_A" ""
    timeout -k 5 90 docker wait "$ss_name" >/dev/null 2>&1 || true
    docker logs "$ss_name" > "${LOG_DIR}/sigint_server.log" 2>&1 || true
    stop_side "$ss_name"
    ss_line=$(grep -E '^SIGINT-CASE server (PASS|FAIL)' "${LOG_DIR}/sigint_server.log" | head -n 1)
    if [[ "$ss_line" == "SIGINT-CASE server PASS "* ]]; then
        record sigint_server PASS "${ss_line#SIGINT-CASE server PASS }"
    else
        record sigint_server FAIL "${ss_line:-no SIGINT-CASE line}; see ${LOG_DIR}/sigint_server.log"
    fi
fi

# log_field <key> <probe line>: the value of key=value in one line.
log_field() { printf '%s\n' "$2" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -n 1; }

if selected service_same_process_hdds; then
    # One node holds the server and the client of one service. rmw_hdds only,
    # so there is no peer to compare with: the check is that the request ran
    # exactly once with its arguments, and that the answer is their sum.
    sp_name="hdds-${DISTRO}-service_same_process-$$"
    start_side "$sp_name" same_process_service 60 "$IP_A" ""
    timeout -k 5 90 docker wait "$sp_name" >/dev/null 2>&1 || true
    sp_log="${LOG_DIR}/service_same_process_hdds.log"
    docker logs "$sp_name" > "$sp_log" 2>&1 || true
    stop_side "$sp_name"
    sp_exec=$(grep -c '^ORACLE_EXEC ' "$sp_log" || true)
    if grep -q '^ORACLE_EXEC n=1 a=7 b=-3$' "$sp_log" \
       && grep -q 'args=7,-3 got=4 expect=4 verdict=OK$' "$sp_log" \
       && [[ "${sp_exec:-0}" -eq 1 ]]; then
        record service_same_process_hdds PASS "server ran once with (7,-3) and the client got 4 on one node (single container, no peer control applies)"
    else
        record service_same_process_hdds FAIL "server executions ${sp_exec:-0} (need 1 with a=7 b=-3), or no sum 4 in the client line; see ${sp_log}"
    fi
fi

if selected service_same_container_hdds; then
    # One container, no peer, transports at their defaults: the server and its
    # clients share a host, so this is the same-host path of a service. Every
    # call, from five separate rclcpp clients and from a run of rclpy calls,
    # must be answered.
    sc_name="hdds-${DISTRO}-service_same_container-$$"
    start_side "$sc_name" service_same_container 120 "$IP_A" ""
    timeout -k 5 150 docker wait "$sc_name" >/dev/null 2>&1 || true
    sc_log="${LOG_DIR}/service_same_container_hdds.log"
    docker logs "$sc_name" > "$sc_log" 2>&1 || true
    stop_side "$sc_name"
    sc_line=$(grep -E '^SAME-CONTAINER-CASE (PASS|FAIL)' "$sc_log" | head -n 1)
    if [[ "$sc_line" == "SAME-CONTAINER-CASE PASS "* ]]; then
        record service_same_container_hdds PASS "${sc_line#SAME-CONTAINER-CASE PASS }"
    else
        record service_same_container_hdds FAIL "${sc_line:-no SAME-CONTAINER-CASE line}; see ${sc_log}"
    fi
fi

if selected send_request_no_server_hdds; then
    # A send with no server anywhere must return at once: not wait for one to
    # appear, not fail for want of one. Single container, no peer control.
    ns_name="hdds-${DISTRO}-send_request_no_server-$$"
    start_side "$ns_name" no_server_send 60 "$IP_A" ""
    timeout -k 5 90 docker wait "$ns_name" >/dev/null 2>&1 || true
    ns_log="${LOG_DIR}/send_request_no_server_hdds.log"
    docker logs "$ns_name" > "$ns_log" 2>&1 || true
    stop_side "$ns_name"
    ns_line=$(grep -m 1 '^NO_SERVER_SEND ' "$ns_log" || true)
    ns_ok=$(log_field ok "$ns_line")
    ns_ms=$(log_field ms "$ns_line")
    if [[ "$ns_ok" == 1 && "$ns_ms" =~ ^[0-9]+$ ]] && (( ns_ms < 100 )); then
        record send_request_no_server_hdds PASS "send with no server returned RMW_RET_OK in ${ns_ms} ms (< 100 ms; single container, no peer control applies)"
    else
        record send_request_no_server_hdds FAIL "probe line: ${ns_line:-none} (need ok=1 and ms < 100); see ${ns_log}"
    fi
fi

# A request whose body cannot be decoded must be refused by the server, which
# goes on serving. The writer sends such requests under a valid identity while
# the oracle server runs; a real call is then made. The call must be answered
# and the oracle must have executed that one call only.
if selected service_undeserializable_request_hdds; then
    ur_server="hdds-${DISTRO}-undeser-server-$$"
    ur_writer="hdds-${DISTRO}-undeser-writer-$$"
    ur_call="hdds-${DISTRO}-undeser-call-$$"
    start_side "$ur_server" add_two_oracle_server 90 "$IP_A" ""
    sleep "$SETTLE"
    start_side "$ur_writer" undeserializable_writer 30 "$IP_B" ""
    sleep 6
    start_side "$ur_call" framing_call 30 "$IP_C" ""
    timeout -k 5 40 docker wait "$ur_call" >/dev/null 2>&1 || true
    ur_log="${LOG_DIR}/service_undeserializable_request_hdds.call.log"
    ur_srv="${LOG_DIR}/service_undeserializable_request_hdds.server.log"
    ur_wr="${LOG_DIR}/service_undeserializable_request_hdds.writer.log"
    docker logs "$ur_call" > "$ur_log" 2>&1 || true
    docker logs "$ur_server" > "$ur_srv" 2>&1 || true
    docker logs "$ur_writer" > "$ur_wr" 2>&1 || true
    stop_side "$ur_server"; stop_side "$ur_writer"; stop_side "$ur_call"
    ur_exec=$(grep -c '^ORACLE_EXEC ' "$ur_srv" || true)
    # The executor must not see an error for an undecodable sample: rclcpp
    # reports one as "unexpectedly failed", and the answer alone does not show
    # it. The samples must also have reached the take, or the case proves nothing.
    if grep -q 'sum=5' "$ur_log" \
       && grep -q '^ORACLE_EXEC n=1 a=2 b=3$' "$ur_srv" \
       && [[ "${ur_exec:-0}" -eq 1 ]] \
       && ! grep -q 'unexpectedly failed' "$ur_srv" \
       && grep -q 'deserializ' "$ur_srv" \
       && [[ "$(grep -c 'GARBAGE_SENT' "$ur_wr")" -gt 0 ]]; then
        record service_undeserializable_request_hdds PASS "undecodable requests were refused without an executor error; the server answered the real call (sum=5) and executed only that call (${ur_exec} execution)"
    else
        record service_undeserializable_request_hdds FAIL "executor error or server executions ${ur_exec:-0} (need exactly the one call a=2 b=3, no 'unexpectedly failed', and a refusal logged); see ${ur_log} and ${ur_srv}"
    fi
fi

if selected rust_log; then
    # RUST_LOG did nothing inside a ROS 2 process: no rmw entry point ever
    # brought env_logger up. An `hdds::` line in the container log is the
    # engine's own logger talking, not rcutils.
    solo_case rust_log talker_py 15 \
        "RUST_LOG=debug" \
        ok "hdds::" \
        "RUST_LOG reaches the engine from inside a ROS 2 node (an hdds:: line is in the log)"
fi

# ---------------------------------------------------------------------------
# result.json - what render-status.py and the release gate read
# ---------------------------------------------------------------------------
{
    printf '{\n'
    printf '  "distro": "%s",\n' "$DISTRO"
    printf '  "image": "%s",\n' "$IMAGE"
    printf '  "tree_sha": "%s",\n' "$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
    printf '  "ros_domain_id": %s,\n' "$ROS_DOMAIN"
    printf '  "subnet": "%s",\n' "$SUBNET"
    printf '  "min_samples": %s,\n' "$MIN_SAMPLES"
    printf '  "window_s": %s,\n' "$WINDOW"
    printf '  "date_utc": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    # The renderer cannot tell a clean sweep from a one-case run without
    # these: a `--cases reader_first` run that passes used to render
    # "Full support | 1/1 gate cases".
    printf '  "cases_expected": [%s],\n' "$(printf '"%s",' "${ALL_CASES[@]}" | sed 's/,$//')"
    printf '  "cases_requested": [%s],\n' "$(printf '"%s",' "${REQUESTED_CASES[@]}" | tr -d '[:space:]' | sed 's/,$//')"
    printf '  "cases": [\n'
    for i in "${!RESULTS[@]}"; do
        IFS='|' read -r n v d <<< "${RESULTS[$i]}"
        printf '    {"name": "%s", "verdict": "%s", "detail": "%s"}' "$n" "$v" "${d//\"/\\\"}"
        [[ $i -lt $(( ${#RESULTS[@]} - 1 )) ]] && printf ','
        printf '\n'
    done
    printf '  ],\n'
    printf '  "failed": %s\n' "$FAILED"
    printf '}\n'
} > "${LOG_DIR}/result.json" || {
    echo "[gate-ros2-pubsub] could not write ${LOG_DIR}/result.json" >&2
    exit 2
}

echo "[gate-ros2-pubsub] ${DISTRO}: $(( ${#RESULTS[@]} - FAILED ))/${#RESULTS[@]} cases passed"
echo "[gate-ros2-pubsub] evidence: ${LOG_DIR}"

# A run that measured nothing is not a pass. Unknown case names are already
# refused above, but a --cases list that selects no case at all (all aliases of
# a case that did not run, say) would still land here.
if [[ ${#RESULTS[@]} -eq 0 ]]; then
    echo "[gate-ros2-pubsub] no case ran: refusing to report a pass" >&2
    exit 2
fi

# The exit status is a verdict: 0 every case passed, 1 at least one FAIL. The
# count of failures is in the summary line and in result.json.
if [[ $FAILED -gt 0 ]]; then
    exit 1
fi
exit 0
