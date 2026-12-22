// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Serves /framing_empty (hdds_ros2_probe/srv/Empty). Every execution is logged
// before the answer; the window is longer than any client run so that late
// calls still reach a live oracle.

#include <chrono>
#include <cstdio>
#include <memory>
#include <thread>

#include <hdds_ros2_probe/srv/empty.hpp>
#include <rclcpp/rclcpp.hpp>

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("empty_oracle_server");
  int executions = 0;
  auto service = node->create_service<hdds_ros2_probe::srv::Empty>(
    "/framing_empty",
    [&executions](
      const std::shared_ptr<hdds_ros2_probe::srv::Empty::Request>,
      std::shared_ptr<hdds_ros2_probe::srv::Empty::Response>) {
      ++executions;
      std::printf("ORACLE_EXEC_EMPTY n=%d\n", executions);
      std::fflush(stdout);
    });
  (void)service;
  std::printf("ORACLE_UP service=/framing_empty\n");
  std::fflush(stdout);
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(90);
  while (std::chrono::steady_clock::now() < end) {
    rclcpp::spin_some(node);
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  std::printf("ORACLE_DONE executions=%d\n", executions);
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}
