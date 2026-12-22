#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# One side of one gate case, inside a container. The host wrapper
# (scripts/ros2/gate-ros2-pubsub.sh) starts two of these on a private bridge.
#
# usage: run-case.sh <role> [seconds]
#   roles: talker_py listener_py talker_cpp listener_cpp
#          cli_pub cli_echo graph_probe take_sequence
#          service_server service_call param_get
#          service_server_cpp service_client_cpp short_body_pub short_body_sub
#          content_filtering_publisher content_filtering_subscriber
#          content_pub_cpp content_sub_cpp content_sub_py
#          serialize_identity
#          add_two_oracle_server two_clients_a_first two_clients_b_first
#          add_three_oracle_server add_three_client
#          same_process_service no_server_send
#          fanout_client_a fanout_client_b
#          empty_oracle_server empty_client
#          echo_blob_oracle_server echo_blob_client
#          service_stream_client
#          sigint_listener sigint_server (both sides run inside one container)
#          service_same_container (server and clients in one container, defaults)
set -uo pipefail

ROLE="${1:?role required}"
SECONDS_LIMIT="${2:-25}"
DISTRO="${ROS_DISTRO:?ROS_DISTRO not set}"
# A role that runs the hdds probe package runs binaries built from the probe
# sources; refuse unless the install was built from the sources in this tree
# (probe-provenance.sh). Exit 4: the case did not run, it is not a pass.
# shellcheck disable=SC1091
source /hdds/tools/docker-ros2/in-container/probe-provenance.sh
case "$ROLE" in
    serialize_identity|content_pub_cpp|content_sub_cpp|content_sub_py|short_body_pub|short_body_sub|\
    add_two_oracle_server|add_three_oracle_server|two_clients_a_first|two_clients_b_first|add_three_client|\
    same_process_service|no_server_send|fanout_client_a|fanout_client_b|empty_oracle_server|empty_client|\
    echo_blob_oracle_server|echo_blob_client|undeserializable_writer|service_stream_client|take_sequence)
        verify_probe_provenance || exit 4 ;;
esac

set +u
# shellcheck disable=SC1090
source "/opt/ros/${DISTRO}/setup.bash"
# shellcheck disable=SC1091
source /build/ws/install/setup.bash
set -u

export RMW_IMPLEMENTATION="${RMW_IMPLEMENTATION:-rmw_hdds}"

# rcl refuses to hand the middleware anything at all when ROS security is on
# and it cannot find an enclave directory, so the security cases would never
# reach rmw_init and would be measuring rcl instead. An empty keystore is
# enough for rcl: it resolves the enclave and passes the strategy down, and
# what rmw_hdds does with it is then the thing under test.
if [[ -n "${ROS_SECURITY_KEYSTORE:-}" ]]; then
    mkdir -p "${ROS_SECURITY_KEYSTORE}/enclaves"
fi

run() { timeout -s KILL "$SECONDS_LIMIT" "$@"; }

# GATE_TOPIC, when set, moves the demo pub/sub roles off /chatter by remapping
# the relative name "chatter". Unset, REMAP stays empty and the command line is
# the stock demo command.
REMAP=()
if [[ -n "${GATE_TOPIC:-}" ]]; then
    REMAP=(--ros-args -r "chatter:=${GATE_TOPIC}")
fi

case "$ROLE" in
    talker_py)      run ros2 run demo_nodes_py talker ${REMAP[@]+"${REMAP[@]}"} ;;
    listener_py)    run ros2 run demo_nodes_py listener ${REMAP[@]+"${REMAP[@]}"} ;;
    talker_cpp)     run ros2 run demo_nodes_cpp talker ${REMAP[@]+"${REMAP[@]}"} ;;
    listener_cpp)   run ros2 run demo_nodes_cpp listener ${REMAP[@]+"${REMAP[@]}"} ;;
    content_filtering_publisher)
        # The codec is chosen from the message type, not the topic name. This
        # Float32 on /chatter exercises a type other than String.
        run ros2 run demo_nodes_cpp content_filtering_publisher --ros-args -r temperature:=chatter ;;
    content_filtering_subscriber)
        run ros2 run demo_nodes_cpp content_filtering_subscriber --ros-args -r temperature:=chatter ;;
    content_pub_cpp)    run ros2 run hdds_ros2_probe message_content_publisher ;;
    content_sub_cpp)    run ros2 run hdds_ros2_probe message_content_subscriber ;;
    content_sub_py)     run ros2 run hdds_ros2_probe rclpy_content_subscriber.py ;;
    serialize_identity)
        run ros2 run hdds_ros2_probe serialize_identity_probe
        ;;
    sigint_listener)    bash /hdds/tools/docker-ros2/in-container/sigint-case.sh listener ;;
    sigint_server)      bash /hdds/tools/docker-ros2/in-container/sigint-case.sh server ;;
    service_same_container) bash /hdds/tools/docker-ros2/in-container/same-container-case.sh ;;
    cli_pub)        run ros2 topic pub -r 5 /gate_chatter std_msgs/msg/String '{data: "gate"}' ;;
    cli_echo)       run ros2 topic echo /gate_chatter std_msgs/msg/String ;;
    graph_probe)
        # The graph cache must carry the REMOTE node and topic, not just the
        # local ones: that is what proves SEDP crossed the bridge.
        #
        # --spin-time is what these commands give discovery before they answer.
        # The default is 1 second, which is shorter than an SPDP period (3 s),
        # so the default is a measurement of the CLI's patience, not of the
        # middleware.
        SPIN="${HDDS_GATE_SPIN_TIME:-10}"
        echo "--- ros2 node list"
        run ros2 node list --spin-time "$SPIN" || true
        echo "--- ros2 topic list"
        run ros2 topic list --spin-time "$SPIN" || true
        echo "--- ros2 topic info /chatter"
        run ros2 topic info /chatter || true
        ;;
    count_observe)  run python3 /hdds/tools/docker-ros2/in-container/count_probe.py observe ;;
    count_idle_client) run python3 /hdds/tools/docker-ros2/in-container/count_probe.py idle_client ;;
    service_server) run ros2 run demo_nodes_py add_two_ints_server ;;
    service_server_cpp) run ros2 run demo_nodes_cpp add_two_ints_server ;;
    service_client_cpp) run ros2 run demo_nodes_cpp add_two_ints_client ;;
    short_body_pub)  run ros2 run hdds_ros2_probe short_body_publisher ;;
    short_body_sub)  run ros2 run hdds_ros2_probe short_body_subscriber ;;
    service_call)
        run ros2 service call /add_two_ints example_interfaces/srv/AddTwoInts '{a: 2, b: 3}'
        ;;
    param_get)      run ros2 param get /talker use_sim_time ;;
    add_two_oracle_server) run ros2 run hdds_ros2_probe add_two_oracle_server ;;
    add_three_oracle_server) run ros2 run hdds_ros2_probe add_three_oracle_server ;;
    two_clients_a_first) run ros2 run hdds_ros2_probe two_clients_probe a_first ;;
    two_clients_b_first) run ros2 run hdds_ros2_probe two_clients_probe b_first ;;
    add_three_client) run ros2 run hdds_ros2_probe add_three_client ;;
    same_process_service) run ros2 run hdds_ros2_probe same_process_service ;;
    no_server_send) run ros2 run hdds_ros2_probe no_server_send ;;
    fanout_client_a) run ros2 run hdds_ros2_probe fanout_client a ;;
    fanout_client_b) run ros2 run hdds_ros2_probe fanout_client b ;;
    empty_oracle_server) run ros2 run hdds_ros2_probe empty_oracle_server ;;
    empty_client) run ros2 run hdds_ros2_probe empty_client ;;
    echo_blob_oracle_server) run ros2 run hdds_ros2_probe echo_blob_oracle_server ;;
    echo_blob_client) run ros2 run hdds_ros2_probe echo_blob_client ;;
    undeserializable_writer)
        # 14 s of undecodable requests every 300 ms, under a valid identity.
        run ros2 run hdds_ros2_probe undeserializable_request_writer 14 300 ;;
    framing_call) run ros2 service call /framing_add_two example_interfaces/srv/AddTwoInts '{a: 2, b: 3}' ;;
    service_stream_client) run ros2 run hdds_ros2_probe service_stream_client ;;
    take_sequence)
        # rmw_take_sequence has no stock caller: rclpy has no binding and
        # rclcpp's executors take one message at a time. The probe drives it
        # directly, so the entry point is measured and not just present.
        run ros2 run hdds_ros2_probe take_sequence_probe
        ;;
    *)
        echo "unknown role: $ROLE" >&2
        exit 2
        ;;
esac
