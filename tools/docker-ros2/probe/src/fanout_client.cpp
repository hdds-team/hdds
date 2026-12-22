// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// One client, one call to /framing_add_two, run in its own container so that
// two clients can run at once on different middlewares. "a" calls with
// (7,-3), "b" with (100,23).

#include <chrono>
#include <cstdio>
#include <future>
#include <memory>
#include <string>

#include <example_interfaces/srv/add_two_ints.hpp>
#include <rclcpp/executors/single_threaded_executor.hpp>
#include <rclcpp/rclcpp.hpp>

using AddTwoInts = example_interfaces::srv::AddTwoInts;

int main(int argc, char ** argv)
{
  const bool first = argc > 1 && std::string(argv[1]) == "a";
  const long long a = first ? 7 : 100;
  const long long b = first ? -3 : 23;
  const long long expect = a + b;

  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>(first ? "fanout_client_a" : "fanout_client_b");
  auto client = node->create_client<AddTwoInts>("/framing_add_two");
  rclcpp::executors::SingleThreadedExecutor executor;
  executor.add_node(node);

  const bool up = client->wait_for_service(std::chrono::seconds(15));
  std::printf("SERVICE_UP %s\n", up ? "yes" : "no");
  std::fflush(stdout);
  // The reply reader matches after the request writer; a request sent at once
  // can be answered before its reply reader is matched and the answer is lost.
  const auto warm = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < warm) {
    executor.spin_some(std::chrono::milliseconds(5));
  }

  auto request = std::make_shared<AddTwoInts::Request>();
  request->a = a;
  request->b = b;
  auto future = client->async_send_request(request);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
  while (future.future.wait_for(std::chrono::seconds(0)) != std::future_status::ready &&
    std::chrono::steady_clock::now() < deadline)
  {
    executor.spin_some(std::chrono::milliseconds(5));
  }
  if (future.future.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
    const long long got = future.future.get()->sum;
    std::printf("CALL_RESULT args=%lld,%lld got=%lld expect=%lld verdict=%s\n", a, b, got,
      expect, got == expect ? "OK" : "WRONG_ANSWER");
  } else {
    std::printf("CALL_RESULT args=%lld,%lld got=none expect=%lld verdict=TIMEOUT\n", a, b,
      expect);
  }
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}
