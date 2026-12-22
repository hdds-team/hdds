// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// One request to a service nobody serves. The send must return at once: it
// must neither wait for a server to appear nor fail for want of one.

#include <chrono>
#include <cstdio>
#include <exception>
#include <memory>
#include <string>

#include <example_interfaces/srv/add_two_ints.hpp>
#include <rclcpp/rclcpp.hpp>

using AddTwoInts = example_interfaces::srv::AddTwoInts;

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("no_server_send");
  auto client = node->create_client<AddTwoInts>("/no_server_add_two");
  auto request = std::make_shared<AddTwoInts::Request>();
  request->a = 7;
  request->b = -3;

  bool ok = true;
  std::string detail = "sent";
  const auto start = std::chrono::steady_clock::now();
  try {
    auto future = client->async_send_request(request);
    (void)future;
  } catch (const std::exception & e) {
    ok = false;
    detail = std::string("threw: ") + e.what();
  }
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
    std::chrono::steady_clock::now() - start);
  std::printf("NO_SERVER_SEND ok=%d ms=%lld detail=%s\n", ok ? 1 : 0,
    static_cast<long long>(elapsed.count()), detail.c_str());
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}
