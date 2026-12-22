# tools/docker-ros2 - pinned ROS 2 images for the rmw_hdds gate

`scripts/ros2/gate-ros2.sh` builds and tests the `rmw_hdds` ament package
against **this** tree, inside a per-distro container, for Humble, Iron and
Jazzy. This directory holds the image recipe and everything that runs inside
the container.

## Why an image at all

`rmw_hdds` is an `ament_cmake` package: building it needs a full ROS 2
installation, and testing it needs `rmw_implementation`, the demo nodes and the
`ros2` CLI. None of that is on this box outside a container. Before this gate
existed, nothing in the release process ever built the package - the only
evidence on record was one Humble bench batch from February 2026.

## Hermeticity

Everything that needs the network happens at IMAGE BUILD time: `apt`, `rustup`,
the `performance_test` checkout. At GATE time:

* the base image is pinned **by digest** (`build-image.sh`), not by tag - osrf
  rebuilds the `-desktop` tags and a tag-only `FROM` would silently change the
  toolchain under a gate that is supposed to be reproducible;
* containers run on a private bridge or `--network none`;
* the HDDS tree is bind-mounted **read only**, so a container build cannot
  write into the worktree (`git status` stays clean - that is one of the gate's
  own checks);
* `cargo` runs `--locked --offline` against a vendored source tree that
  `scripts/ros2/gate-ros2-build.sh --prepare` produced once;
* build artefacts live in a per-distro named docker volume, never in the tree.

No credentials, no cloud, no host multicast: `ROS_DOMAIN_ID` is 39 (HDDS's own
domain id) and the traffic stays on the run's own bridge.

## Files

| path | role |
|---|---|
| `Dockerfile` | one image per distro: pinned Rust, comparator middlewares, demo nodes, optional `performance_test` |
| `build-image.sh` | builds `hdds-ros2:<distro>` from the pinned base digest |
| `extract-required-symbols.sh` | refreshes `symbols/<distro>.txt` from `ros2/rmw_implementation` (needs network; run deliberately) |
| `symbols/<distro>.txt` | the rmw entry points `rmw_implementation` resolves on that distro - the symbol gate's reference |
| `in-container/build-rmw.sh` | cargo + colcon build, then the symbol set difference |
| `in-container/run-case.sh` | one side of one gate case (a role: demo node, CLI, probe) |
| `probe/` | gate-only ament package: the take_sequence, content and serialize probes, built into the gate workspace and never shipped |
| `in-container/bench.sh` | one `performance_test` round |
| `in-container/summarize.py` | rounds -> `summary.json` (min/median/max, `rounds_failed`) |
| `render-status.py` | gate JSON -> the per-distro status table |

## Why the symbol list and not "the talker works"

`rmw_implementation` resolves every entry point by name out of the loaded
middleware and stores a `nullptr` for the ones it cannot find; the failure only
surfaces when something calls that function. A passing talker therefore proves
nothing about the entry points that talker never touches. The gate compares the
**whole** committed list.

## Base image digests

| distro | tag at pin time | digest |
|---|---|---|
| humble | `osrf/ros:humble-desktop` | `sha256:b2b520a8b42d868ed498a8c062ae8d555d3fa671e698641d4a53558badb8fc0c` |
| iron | `osrf/ros:iron-desktop` | `sha256:c82d8b91b11291a2c86fad704534d15662ae1a8ad80a84346c54f756a48f5d40` |
| jazzy | `osrf/ros:jazzy-desktop` | `sha256:e1c05248ece3bc328386d0509a041a97a5de872a5606418118748875c539c66f` |

Iron is end-of-life upstream (last osrf image 2025-06-08). It is built and
gated here all the same; only the label differs.

## Usage

```sh
tools/docker-ros2/build-image.sh --distro humble        # once per distro
scripts/ros2/gate-ros2-build.sh --distro humble --prepare
scripts/ros2/gate-ros2.sh --distro humble
```

## Pub/sub gate: cases and exit status

`scripts/ros2/gate-ros2-pubsub.sh` runs the inter-process cases. Every case has
its own verdict, and the log of each side is kept under
`<evidence-dir>/<distro>/`.

| case | what it measures |
|---|---|
| `reader_first`, `writer_first`, `writer_first_peers` | rclpy talker and listener in both start orders, and with unicast-only discovery |
| `cli` | `ros2 topic pub` to `ros2 topic echo` |
| `graph_topics`, `graph_nodes` | the remote topic and node reach the other container's graph cache |
| `rclcpp` | demo C++ talker to rclpy listener, on `/chatter` |
| `rclcpp_renamed`, `rclcpp_to_rclpy_renamed`, `rclpy_to_rclcpp_renamed` | C++ and rclpy talkers and listeners on `/gate_renamed`. The topic name differs from `/chatter`, so these run the topic path under a second name |
| `rclcpp_float32_on_chatter` | demo content filtering publisher to subscriber, a Float32 on `/chatter`. The subscriber must run its whole window and print values the publisher logged |
| `rclcpp_message_content` | fixed `JointState`, `DiagnosticArray` and `ParameterValue` instances, sent by the C++ publisher and compared field by field by the C++ subscriber |
| `rclcpp_to_rclpy_content` | the same publisher, compared by an rclpy subscriber |
| `service` | `add_two_ints` across containers |
| `security_enforce`, `security_permissive`, `domain_env`, `rust_log` | what one node does with an environment setting |
| `take_sequence` | `rmw_take_sequence` driven directly by the probe |
| `serialize_identity` | one process, no peer: the same messages through the C and the C++ type support must serialize to identical bytes |

A content case passes when each of the three types prints `CONTENT <type> OK`
and none prints `CONTENT <type> MISMATCH`. The identity case passes when each
type prints `IDENTITY <type> OK`.

Exit status, a verdict and not a count: 0 every case passed; 1 at least one
case FAILED; 2 usage or internal error; 77 SKIP (docker, the image or the build
volume absent). The number of failed cases is in the summary line and in
`result.json` (`failed`).

## Cross-RMW gate: rmw_hdds against the other middlewares

`scripts/ros2/gate-ros2-xrmw.sh` runs `rmw_hdds` nodes against nodes of the
other ROS 2 middlewares that the image carries (`rmw_fastrtps_cpp`,
`rmw_cyclonedds_cpp`), in both directions. Each node is its own container on a
private bridge, under one leased domain. For each peer, twelve cases:

* `pubsub_P_to_P`: a control, both sides on the peer. It must pass; when it does
  not, the peer's cross cases are reported `ENV` (not attributable to rmw_hdds).
* `pubsub_P_to_hdds`, `pubsub_hdds_to_P`: talker on one side, listener on the other.
* `service_P_to_hdds`, `service_hdds_to_P`: `add_two_ints` server on one side,
  `ros2 service call` client on the other.
* `graph_nodes_P_sees_hdds`, `graph_nodes_hdds_sees_P`: `ros2 node list` on the
  observer shows the remote `/talker`.
* `graph_topics_P_sees_hdds`, `graph_topics_hdds_sees_P`: `ros2 topic list` on the
  observer shows the remote `/chatter` and no `/rq/` or `/rr/` entry. The remote
  side also runs a service, so those entries exist for the check to see.
* `pubsub_renamed_P_to_P` (control), `pubsub_renamed_P_to_hdds`,
  `pubsub_renamed_hdds_to_P`: the same talker and listener, with both sides
  remapped from `/chatter` to `/xrmw_renamed` (the `GATE_TOPIC` variable read by
  `in-container/run-case.sh`). `rmw_hdds` picks its codec from the message type, not from the topic name;
  the renamed cases exercise the topic path under another name. A cross case counts only
  when the control of the same variant passed.

For pub/sub and services the first name is the side that publishes or serves;
for graph cases it is the observer.

The build volume is written by the main gate's build stage, so run the main gate
for the distro once first (`scripts/ros2/gate-ros2.sh --distro jazzy --build-only`
is enough). Then replay the cross-RMW gate:

```sh
scripts/ros2/gate-ros2.sh --distro jazzy --build-only
scripts/ros2/gate-ros2-xrmw.sh --distro jazzy --evidence-dir evidence/ros2-xrmw-jazzy
scripts/ros2/gate-ros2-xrmw.sh --distro humble --peers rmw_fastrtps_cpp   # subset
```

It prints a `case | verdict | reason` table and writes, per distro, the per-case
logs, `xrmw-result.json` and `xrmw-table.txt` under `<evidence-dir>/<distro>/`.
The JSON is deliberately not named `result.json`: `render-status.py` reads that
name as the rmw_hdds support claim. Exit codes are verdicts, not counts: 0 every
case passed; 1 at least one FAIL; 2 usage or internal error; 3 no FAIL but at
least one ENV; 77 SKIP (image, volume or peer library absent). The counts are in
the RESULT line and in `xrmw-result.json`. Nothing is pulled or built and no
network is needed at run time.
