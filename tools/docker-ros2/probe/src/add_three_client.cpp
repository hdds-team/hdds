// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Calls /framing_add_three twice, with (7,-3,5) and (1,2,3), and reports each
// answer against the sum of its arguments.

#include <chrono>
#include <cstdio>
#include <memory>
#include <thread>

#include <hdds_ros2_probe/srv/add_three_ints.hpp>
#include <rclcpp/rclcpp.hpp>
#include <rclcpp/executors/single_threaded_executor.hpp>

using AddThreeInts = hdds_ros2_probe::srv::AddThreeInts;

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("add_three_client");
  auto client = node->create_client<AddThreeInts>("/framing_add_three");
  const long long calls[2][3] = {{7, -3, 5}, {1, 2, 3}};
  int ok = 0, wrong = 0, timeout = 0;
  const bool up = client->wait_for_service(std::chrono::seconds(15));
  std::printf("SERVICE_UP %s\n", up ? "yes" : "no");
  std::fflush(stdout);
  // The reply direction (server reply writer to this client's reply reader)
  // matches after the request direction: a first call sent at once can be
  // answered before its reply reader is matched, and the reply is lost.
  for (int tick = 0; tick < 30; ++tick) {
    rclcpp::spin_some(node);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  for (const auto & args : calls) {
    auto request = std::make_shared<AddThreeInts::Request>();
    request->a = args[0];
    request->b = args[1];
    request->c = args[2];
    const long long expect = args[0] + args[1] + args[2];
    auto future = client->async_send_request(request);
    // The reply is processed only while the node is spun: a plain wait on the
    // future would time out with the answer already on the wire.
    rclcpp::executors::SingleThreadedExecutor executor;
    executor.add_node(node);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
    while (future.future.wait_for(std::chrono::seconds(0)) != std::future_status::ready &&
      std::chrono::steady_clock::now() < deadline)
    {
      executor.spin_some(std::chrono::milliseconds(5));
    }
    if (future.future.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
      ++timeout;
      std::printf("CALL_RESULT args=%lld,%lld,%lld expect=%lld verdict=TIMEOUT\n",
        args[0], args[1], args[2], expect);
    } else {
      const long long got = future.future.get()->sum;
      const bool match = got == expect;
      match ? ++ok : ++wrong;
      std::printf("CALL_RESULT args=%lld,%lld,%lld got=%lld expect=%lld verdict=%s\n",
        args[0], args[1], args[2], got, expect, match ? "OK" : "WRONG_ANSWER");
    }
    std::fflush(stdout);
  }
  std::printf("ADD_THREE_DONE ok=%d wrong=%d timeout=%d\n", ok, wrong, timeout);
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}
