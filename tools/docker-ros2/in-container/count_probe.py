#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# Graph-count probe for the ROS 2 gate (rclpy, Jazzy).
#
#   observe       samples Node.count_services and Node.count_clients for
#                 SERVICE every half second for COUNT_WINDOW seconds, one line
#                 per sample: "COUNT t=<seconds> services=<n> clients=<m>".
#   idle_client   creates a client for SERVICE and keeps it alive for the window
#                 without sending any request.
import os
import sys
import time

import rclpy
from example_interfaces.srv import AddTwoInts
from rclpy.node import Node

SERVICE = "/add_two_ints"


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("observe", "idle_client"):
        print("usage: count_probe.py observe|idle_client", file=sys.stderr)
        return 2
    mode = sys.argv[1]
    window = float(os.environ.get("COUNT_WINDOW", "30"))

    rclpy.init()
    node = Node("count_" + mode)
    if mode == "idle_client":
        node.create_client(AddTwoInts, SERVICE)
        print("IDLE_CLIENT_UP", flush=True)
        end = time.monotonic() + window
        while time.monotonic() < end:
            rclpy.spin_once(node, timeout_sec=0.2)
    else:
        start = time.monotonic()
        while True:
            elapsed = time.monotonic() - start
            if elapsed > window:
                break
            services = node.count_services(SERVICE)
            clients = node.count_clients(SERVICE)
            print(f"COUNT t={elapsed:.1f} services={services} clients={clients}", flush=True)
            rclpy.spin_once(node, timeout_sec=0.5)
        # The graph view of the same service: proves the endpoints are visible
        # even when a count reads zero.
        names = node.get_service_names_and_types()
        print(f"SERVICE_NAMES {[(n, t) for n, t in names if n == SERVICE]}", flush=True)
        print("COUNT_DONE", flush=True)
    node.destroy_node()
    rclpy.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
