// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// One node holds the server and the client of one service. The server logs
// every execution before it computes the answer, so the log shows how often
// the request ran and with which arguments.

#include <chrono>
#include <cstdio>
#include <future>
#include <memory>

#include <example_interfaces/srv/add_two_ints.hpp>
#include <rclcpp/executors/single_threaded_executor.hpp>
#include <rclcpp/rclcpp.hpp>

using AddTwoInts = example_interfaces::srv::AddTwoInts;

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("same_process_service");
  int executions = 0;
  auto service = node->create_service<AddTwoInts>(
    "/same_process_add_two",
    [&executions](
      const std::shared_ptr<AddTwoInts::Request> request,
      std::shared_ptr<AddTwoInts::Response> response) {
      ++executions;
      std::printf("ORACLE_EXEC n=%d a=%lld b=%lld\n", executions,
        static_cast<long long>(request->a), static_cast<long long>(request->b));
      std::fflush(stdout);
      response->sum = request->a + request->b;
    });
  (void)service;
  auto client = node->create_client<AddTwoInts>("/same_process_add_two");
  rclcpp::executors::SingleThreadedExecutor executor;
  executor.add_node(node);

  const bool up = client->wait_for_service(std::chrono::seconds(10));
  std::printf("SERVICE_UP %s\n", up ? "yes" : "no");
  std::fflush(stdout);

  auto request = std::make_shared<AddTwoInts::Request>();
  request->a = 7;
  request->b = -3;
  auto future = client->async_send_request(request);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
  while (future.future.wait_for(std::chrono::seconds(0)) != std::future_status::ready &&
    std::chrono::steady_clock::now() < deadline)
  {
    executor.spin_some(std::chrono::milliseconds(5));
  }
  if (future.future.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
    const long long got = future.future.get()->sum;
    std::printf("SAME_PROCESS_CALL args=7,-3 got=%lld expect=4 verdict=%s\n", got,
      got == 4 ? "OK" : "WRONG_ANSWER");
  } else {
    std::printf("SAME_PROCESS_CALL args=7,-3 got=none expect=4 verdict=TIMEOUT\n");
  }
  std::printf("SAME_PROCESS_DONE executions=%d\n", executions);
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}
