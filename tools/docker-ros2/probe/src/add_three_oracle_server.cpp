// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Serves /framing_add_three (hdds_ros2_probe/srv/AddThreeInts). Logs every
// execution before computing the answer, as the two-argument server does.

#include <chrono>
#include <cstdio>
#include <memory>
#include <thread>

#include <hdds_ros2_probe/srv/add_three_ints.hpp>
#include <rclcpp/rclcpp.hpp>

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("add_three_oracle_server");
  int executions = 0;
  auto service = node->create_service<hdds_ros2_probe::srv::AddThreeInts>(
    "/framing_add_three",
    [&executions](
      const std::shared_ptr<hdds_ros2_probe::srv::AddThreeInts::Request> request,
      std::shared_ptr<hdds_ros2_probe::srv::AddThreeInts::Response> response) {
      ++executions;
      std::printf("ORACLE_EXEC n=%d a=%lld b=%lld c=%lld\n", executions,
        static_cast<long long>(request->a), static_cast<long long>(request->b),
        static_cast<long long>(request->c));
      std::fflush(stdout);
      response->sum = request->a + request->b + request->c;
    });
  (void)service;
  std::printf("ORACLE_UP service=/framing_add_three\n");
  std::fflush(stdout);
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
  while (std::chrono::steady_clock::now() < end) {
    rclcpp::spin_some(node);
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  std::printf("ORACLE_DONE executions=%d\n", executions);
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}
