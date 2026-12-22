// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Three calls to /framing_empty (hdds_ros2_probe/srv/Empty). Each call is
// reported; a call counts as answered when its reply arrives.

#include <chrono>
#include <cstdio>
#include <future>
#include <memory>

#include <hdds_ros2_probe/srv/empty.hpp>
#include <rclcpp/executors/single_threaded_executor.hpp>
#include <rclcpp/rclcpp.hpp>

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("empty_client");
  auto client = node->create_client<hdds_ros2_probe::srv::Empty>("/framing_empty");
  rclcpp::executors::SingleThreadedExecutor executor;
  executor.add_node(node);

  const bool up = client->wait_for_service(std::chrono::seconds(15));
  std::printf("SERVICE_UP %s\n", up ? "yes" : "no");
  std::fflush(stdout);
  const auto warm = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < warm) {
    executor.spin_some(std::chrono::milliseconds(5));
  }

  int answered = 0;
  int timed_out = 0;
  for (int call = 1; call <= 3; ++call) {
    auto request = std::make_shared<hdds_ros2_probe::srv::Empty::Request>();
    auto future = client->async_send_request(request);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
    while (future.future.wait_for(std::chrono::seconds(0)) != std::future_status::ready &&
      std::chrono::steady_clock::now() < deadline)
    {
      executor.spin_some(std::chrono::milliseconds(5));
    }
    if (future.future.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
      ++answered;
      std::printf("CALL_RESULT call=%d verdict=OK\n", call);
    } else {
      ++timed_out;
      std::printf("CALL_RESULT call=%d verdict=TIMEOUT\n", call);
    }
    std::fflush(stdout);
  }
  std::printf("EMPTY_CLIENT_DONE answered=%d timeout=%d\n", answered, timed_out);
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}
