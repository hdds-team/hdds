#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# Same-container service case, inside one container. Called by run-case.sh with
# the ROS environment and the rmw_hdds install already sourced.
#
# An add_two_ints server and its clients all run in this ONE container, on one
# host, with every transport at its default (nothing is switched off or forced):
# the path under test is the one a user gets when a server and a client share a
# machine.
#
#   1. five rclcpp clients, one after the other (each its own process and
#      participant); each must exit 0 and print the sum 5
#   2. one rclpy client calling at a fixed rate for a few seconds
#      (`ros2 service call --rate`); it never sends a call before the previous
#      one is answered, so every answer must show the sum 5 and there must be
#      several of them
#   3. the server must still be running at the end
#
# The result is one line, SAME-CONTAINER-CASE PASS|FAIL <detail>; the exit
# status is 0 for PASS and 1 otherwise.
set -uo pipefail

CPP_CALLS=5
RATE_SECONDS=8
RATE_HZ=5
MIN_RATE_ANSWERS=10
CLIENT_LIMIT=20

PREFIX=$(ros2 pkg prefix demo_nodes_cpp)
SERVER="${PREFIX}/lib/demo_nodes_cpp/add_two_ints_server"
CLIENT="${PREFIX}/lib/demo_nodes_cpp/add_two_ints_client"
LOG_DIR=$(mktemp -d)

finish() {
    # $1 PASS|FAIL, $2 detail
    echo "SAME-CONTAINER-CASE $1 $2"
    [[ "$1" == PASS ]] && exit 0
    exit 1
}

"$SERVER" > "${LOG_DIR}/server.log" 2>&1 &
SERVER_PID=$!
sleep 2

answered=0
for i in $(seq 1 "$CPP_CALLS"); do
    timeout -s KILL "$CLIENT_LIMIT" "$CLIENT" > "${LOG_DIR}/client-${i}.log" 2>&1
    rc=$?
    if [[ "$rc" -eq 0 ]] && grep -q 'Result of add_two_ints: 5' "${LOG_DIR}/client-${i}.log"; then
        answered=$((answered + 1))
    else
        cat "${LOG_DIR}/client-${i}.log"
        kill -KILL "$SERVER_PID" 2>/dev/null
        finish FAIL "rclcpp client ${i} of ${CPP_CALLS} exited ${rc} without the sum 5 (answered ${answered} before it)"
    fi
done

timeout -s INT "$RATE_SECONDS" ros2 service call --rate "$RATE_HZ" /add_two_ints \
    example_interfaces/srv/AddTwoInts '{a: 2, b: 3}' > "${LOG_DIR}/rclpy-rate.log" 2>&1
rate_answers=$(grep -c 'sum=5' "${LOG_DIR}/rclpy-rate.log" || true)
rate_other=$(grep 'sum=' "${LOG_DIR}/rclpy-rate.log" | grep -vc 'sum=5' || true)

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "${LOG_DIR}/server.log"
    finish FAIL "the server is no longer running after ${answered} rclcpp calls and ${rate_answers} rclpy calls"
fi
kill -INT "$SERVER_PID" 2>/dev/null
wait "$SERVER_PID" 2>/dev/null

if [[ "${rate_other:-0}" -ne 0 ]]; then
    cat "${LOG_DIR}/rclpy-rate.log"
    finish FAIL "${rate_other} rclpy answer(s) with a sum other than 5"
fi
if [[ "${rate_answers:-0}" -lt "$MIN_RATE_ANSWERS" ]]; then
    cat "${LOG_DIR}/rclpy-rate.log"
    finish FAIL "only ${rate_answers:-0} rclpy answers in ${RATE_SECONDS} s at ${RATE_HZ} Hz (need ${MIN_RATE_ANSWERS})"
fi
finish PASS "${answered}/${CPP_CALLS} rclcpp calls and ${rate_answers} rclpy calls answered with the sum 5 in one container"
