# ROS2 Integration

HDDS can be used as the underlying DDS middleware for ROS2 through the `rmw_hdds` package. `rmw_hdds` implements the `rmw` C API that `rcl` calls. The [Compatibility](#compatibility) section lists what has been tested and what is known not to work.

## Why Use HDDS with ROS2?

| Benefit | Description |
|---------|-------------|
| **Performance** | HDDS core figures are published in [Benchmarks](../guides/performance/benchmarks.md); the RMW-layer measurement is in [ROS 2 Performance](performance.md) |
| **Debugging** | Use hdds_viewer to debug ROS2 traffic |
| **Interop** | Publish/subscribe and service calls with nodes on `rmw_fastrtps_cpp` and `rmw_cyclonedds_cpp`, tested on Humble and Jazzy (see [Compatibility](#compatibility)) |

## Quick Start

### Installation

`rmw_hdds` is not distributed as a binary package. It is an `ament_cmake`
package in the HDDS source tree (`rmw_hdds/`), built with colcon; the CMake
build runs Cargo for the Rust libraries it links. See [rmw_hdds Installation](../ros2/rmw-hdds/installation.md)
for the prerequisites.

```bash
git clone https://github.com/hdds-team/hdds.git ~/hdds
mkdir -p ~/ros2_ws && cd ~/ros2_ws
source /opt/ros/$ROS_DISTRO/setup.bash
colcon build --packages-select rmw_hdds --base-paths ~/hdds/rmw_hdds \
    --cmake-args -DCMAKE_BUILD_TYPE=Release
source install/setup.bash

# Set HDDS as the middleware
export RMW_IMPLEMENTATION=rmw_hdds
```

### Verify Installation

```bash
# Check the active RMW implementation
ros2 doctor --report | grep middleware

# Run talker/listener with HDDS
ros2 run demo_nodes_cpp talker &
ros2 run demo_nodes_cpp listener
```

## Performance Measurement

A measurement of the RMW layer is published in [ROS 2 Performance](performance.md): ten
rounds of Apex.AI `performance_test`, with the runner shipped as
`rmw_hdds/scripts/bench_rmw.sh`. The HDDS core figures, which do not include the RMW
layer, are in [Benchmarks](../guides/performance/benchmarks.md), each with its regime.

## Migration Guides

Already using a different middleware? Follow our migration guides:

- [Migrate from FastDDS](../ros2/migration/from-fastdds.md)
- [Migrate from CycloneDDS](../ros2/migration/from-cyclonedds.md)

## Detailed Documentation

- [rmw_hdds Installation](../ros2/rmw-hdds/installation.md)
- [Configuration Options](../ros2/rmw-hdds/configuration.md)
- [Performance Tuning](../ros2/performance.md)
- [Debugging ROS2 Traffic](../ros2/debugging.md) - ML-powered traffic analysis

## Compatibility

`rmw_hdds` is built and tested for ROS 2 Humble and Jazzy by a per-distro gate
in a pinned container image (see
[tools/docker-ros2](../../tools/docker-ros2/README.md)). Iron: the gate script
accepts it, but no Iron run has been recorded, so Iron is not tested.

The gate builds the package against the tree, checks the exported `rmw_*`
symbols against the list `rmw_implementation` resolves for that distro, and
runs two kinds of test:

- **Single-RMW cases**: `rmw_hdds` on both sides, with `rclcpp` and `rclpy`
  nodes, mostly in separate containers. They cover publish/subscribe in both start
  orders, a renamed topic, message content sent by `rclcpp` and compared field by field by `rclcpp` and `rclpy` subscribers, the
  `ros2` command line, services (`rclcpp` and `rclpy`, in both directions),
  `HDDS_DOMAIN_ID`, `RUST_LOG`, the refusal of `ROS_SECURITY_STRATEGY=Enforce`
  and a clean exit on SIGINT.
- **Cross-RMW cases**: `rmw_hdds` against `rmw_fastrtps_cpp` and against
  `rmw_cyclonedds_cpp`, each node in its own container. They cover
  publish/subscribe, a renamed topic, `add_two_ints` with the server on either
  side, 64 KiB service requests and replies, one `rmw_hdds` server answering
  clients of both other middlewares, and (against `rmw_cyclonedds_cpp`) a
  client whose server starts late. `ros2 topic list` shows the remote topics on
  both sides.

Results of the last run for this release:

| Distro | Build and symbol check | Single-RMW cases | Cross-RMW cases |
|--------|------------------------|------------------|-----------------|
| Humble | built; 87 of 87 symbols | 30 of 31 passed | 38 of 42 passed |
| Jazzy | built; 94 of 94 symbols | 31 of 32 passed | 38 of 42 passed |
| Iron | not tested | not tested | not tested |

The cross-RMW count includes control cases, where both sides run the other
middleware. The failing cases are the `ros2 node list` checks, described below.

### Known Limitations

- **`ros2 node list` does not show nodes that run elsewhere.** It does not list
  a node that runs on `rmw_fastrtps_cpp` or `rmw_cyclonedds_cpp`, and it does
  not list a node that runs in another container when both sides use
  `rmw_hdds`: `rmw_get_node_names` reports local nodes only. `ros2 topic list`
  does show the remote topics.
- **No DDS Security.** `ROS_SECURITY_STRATEGY=Enforce` makes the node refuse to
  start; see [Configuration](rmw-hdds/configuration.md#security-settings).
- **Other limits** (message loans, discovery server, sequence numbers) are in
  [Limitations](../ros2-integration.md#7-limitations).
- Only the pairings and message types listed above were tested. Other
  combinations, other QoS settings and other message types may work but have
  no recorded result.
