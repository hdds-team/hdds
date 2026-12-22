// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Serves /framing_add_two (example_interfaces/srv/AddTwoInts). Every execution
// of the callback is logged BEFORE the answer is computed, so the log records
// the arguments the server ran with, whether or not the client got an answer.

#include <chrono>
#include <cstdio>
#include <memory>
#include <thread>

#include <example_interfaces/srv/add_two_ints.hpp>
#include <rclcpp/rclcpp.hpp>

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("add_two_oracle_server");
  int executions = 0;
  auto service = node->create_service<example_interfaces::srv::AddTwoInts>(
    "/framing_add_two",
    [&executions](
      const std::shared_ptr<example_interfaces::srv::AddTwoInts::Request> request,
      std::shared_ptr<example_interfaces::srv::AddTwoInts::Response> response) {
      ++executions;
      std::printf("ORACLE_EXEC n=%d a=%lld b=%lld\n", executions,
        static_cast<long long>(request->a), static_cast<long long>(request->b));
      std::fflush(stdout);
      response->sum = request->a + request->b;
    });
  (void)service;
  std::printf("ORACLE_UP service=/framing_add_two\n");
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
