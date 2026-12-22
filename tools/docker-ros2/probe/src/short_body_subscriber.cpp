// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Subscribes to shape_msgs/msg/SolidPrimitive and reports every delivered sample.
// A sample that is not a valid message of the current definition must never be
// delivered: the take fails and the callback is not run.

#include <chrono>
#include <cstdio>
#include <memory>
#include <thread>

#include <rclcpp/rclcpp.hpp>
#include <shape_msgs/msg/solid_primitive.hpp>

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("short_body_subscriber");
  int received = 0;
  int valid = 0;
  auto subscription = node->create_subscription<shape_msgs::msg::SolidPrimitive>(
    "/short_body", rclcpp::QoS(10),
    [&received, &valid](shape_msgs::msg::SolidPrimitive::SharedPtr msg) {
      ++received;
      const std::size_t dimensions = msg->dimensions.size();
      if (dimensions == 3) {
        ++valid;
      }
      std::printf("RECV type=%u dims=%zu first=%g\n", static_cast<unsigned>(msg->type),
        dimensions, dimensions > 0 ? msg->dimensions[0] : 0.0);
      std::fflush(stdout);
    });
  (void)subscription;
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(30);
  while (std::chrono::steady_clock::now() < end) {
    rclcpp::spin_some(node);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  std::printf("SHORT_BODY_SUB_DONE received=%d valid=%d\n", received, valid);
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}
