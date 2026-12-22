#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# SIGINT shutdown case, inside a container, one side per role. Called by
# run-case.sh with the ROS environment and the rmw_hdds install already sourced.
#
#   listener  a talker runs and stops first; then SIGINT goes to the listener
#             alone. The listener must exit with code 0 within LIMIT seconds.
#   server    an add_two_ints client makes one call and exits; then SIGINT goes
#             to the idle server alone. The server must exit with code 0 within
#             LIMIT seconds.
#
# The binaries run directly, so the signal reaches the process itself and not a
# wrapper. The result is one line, SIGINT-CASE <role> PASS|FAIL ..., and the exit
# status is 0 for PASS and 1 otherwise.
#
# usage: sigint-case.sh <listener|server>
set -uo pipefail

ROLE="${1:?role required: listener or server}"
LIMIT=3
PREFIX=$(ros2 pkg prefix demo_nodes_cpp)
LISTENER="${PREFIX}/lib/demo_nodes_cpp/listener"
TALKER="${PREFIX}/lib/demo_nodes_cpp/talker"
SERVER="${PREFIX}/lib/demo_nodes_cpp/add_two_ints_server"
CLIENT="${PREFIX}/lib/demo_nodes_cpp/add_two_ints_client"

# Waits for pid $1 to exit, at most LIMIT seconds. Sets EXIT_CODE and ELAPSED_MS
# when it exits in time; returns 1 when it does not. The shell itself reaps the
# child, so this must not run in a command substitution.
await_exit() {
    local pid=$1 start now
    start=$(date +%s%N)
    while kill -0 "$pid" 2>/dev/null; do
        now=$(date +%s%N)
        if (( (now - start) / 1000000 >= LIMIT * 1000 )); then
            kill -KILL "$pid" 2>/dev/null
            wait "$pid" 2>/dev/null
            return 1
        fi
        sleep 0.05
    done
    now=$(date +%s%N)
    wait "$pid"
    EXIT_CODE=$?
    ELAPSED_MS=$(( (now - start) / 1000000 ))
    return 0
}

finish() {
    # $1 PASS|FAIL, $2 detail
    echo "SIGINT-CASE ${ROLE} $1 $2"
    [[ "$1" == PASS ]] && exit 0
    exit 1
}

case "$ROLE" in
    listener)
        "$LISTENER" > /tmp/sigint-listener.log 2>&1 & LP=$!
        sleep 2
        "$TALKER" > /tmp/sigint-talker.log 2>&1 & TP=$!
        sleep 4
        kill -INT "$TP"; wait "$TP"
        sleep 4
        kill -INT "$LP"
        if ! await_exit "$LP"; then
            finish FAIL "listener still running ${LIMIT}s after SIGINT with the talker gone (killed)"
        fi
        if [[ "$EXIT_CODE" -ne 0 ]]; then
            finish FAIL "listener exit=${EXIT_CODE} after ${ELAPSED_MS} ms (expected 0)"
        fi
        finish PASS "listener exit=0 after ${ELAPSED_MS} ms with the talker gone"
        ;;
    server)
        "$SERVER" > /tmp/sigint-server.log 2>&1 & SP=$!
        sleep 2
        "$CLIENT" > /tmp/sigint-client.log 2>&1 & CP=$!
        wait "$CP"
        sleep 2
        kill -INT "$SP"
        if ! await_exit "$SP"; then
            finish FAIL "server still running ${LIMIT}s after SIGINT with its client gone (killed)"
        fi
        if [[ "$EXIT_CODE" -ne 0 ]]; then
            finish FAIL "server exit=${EXIT_CODE} after ${ELAPSED_MS} ms (expected 0)"
        fi
        finish PASS "server exit=0 after ${ELAPSED_MS} ms with its client gone"
        ;;
    *)
        echo "sigint-case.sh: unknown role '${ROLE}'" >&2
        exit 2
        ;;
esac
