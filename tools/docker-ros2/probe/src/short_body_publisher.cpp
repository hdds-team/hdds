// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Publishes hand-built CDR bodies of shape_msgs/msg/SolidPrimitive through a
// generic publisher, so the bytes reach the wire without the walker. The first
// and last groups are complete messages of the current definition. The middle
// group is well formed for a definition WITHOUT the polygon member: it is short,
// the walker refuses it, and a subscriber must never deliver it.

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <thread>
#include <vector>

#include <rclcpp/rclcpp.hpp>
#include <rclcpp/generic_publisher.hpp>
#include <rclcpp/serialized_message.hpp>

namespace {

// CDR little-endian body: uint8 type = 1, float64[<=3] dimensions, then (when
// with_polygon) geometry_msgs/Polygon points with no elements.
std::vector<uint8_t> solid_body(bool with_polygon)
{
  std::vector<uint8_t> body;
  const double dimensions[3] = {1.0, 2.0, 3.0};
  body.push_back(1);
  while (body.size() % 4 != 0) { body.push_back(0); }
  const uint32_t count = 3;
  for (std::size_t i = 0; i < 4; ++i) { body.push_back(static_cast<uint8_t>(count >> (8 * i))); }
  while (body.size() % 8 != 0) { body.push_back(0); }
  for (double value : dimensions) {
    uint8_t raw[8];
    std::memcpy(raw, &value, 8);
    body.insert(body.end(), raw, raw + 8);
  }
  if (with_polygon) {
    while (body.size() % 4 != 0) { body.push_back(0); }
    for (std::size_t i = 0; i < 4; ++i) { body.push_back(0); }
  }
  return body;
}

void publish_body(
  rclcpp::GenericPublisher & pub, const char * tag, const std::vector<uint8_t> & body)
{
  rclcpp::SerializedMessage message(4 + body.size());
  auto & raw = message.get_rcl_serialized_message();
  raw.buffer[0] = 0x00;
  raw.buffer[1] = 0x01;
  raw.buffer[2] = 0x00;
  raw.buffer[3] = 0x00;
  std::memcpy(raw.buffer + 4, body.data(), body.size());
  raw.buffer_length = 4 + body.size();
  pub.publish(message);
  std::printf("SHORT_BODY_PUB %s\n", tag);
  std::fflush(stdout);
}

}  // namespace

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("short_body_publisher");
  auto pub = node->create_generic_publisher(
    "/short_body", "shape_msgs/msg/SolidPrimitive", rclcpp::QoS(10));

  const auto matched_by = std::chrono::steady_clock::now() + std::chrono::seconds(30);
  while (pub->get_subscription_count() == 0 && std::chrono::steady_clock::now() < matched_by) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  std::printf("SHORT_BODY_PUB matched=%zu\n", pub->get_subscription_count());
  std::fflush(stdout);
  if (pub->get_subscription_count() == 0) {
    rclcpp::shutdown();
    return 14;
  }

  const auto complete = solid_body(true);
  const auto short_body = solid_body(false);
  for (int i = 0; i < 3; ++i) { publish_body(*pub, "complete", complete); std::this_thread::sleep_for(std::chrono::milliseconds(300)); }
  for (int i = 0; i < 3; ++i) { publish_body(*pub, "short", short_body); std::this_thread::sleep_for(std::chrono::milliseconds(300)); }
  for (int i = 0; i < 3; ++i) { publish_body(*pub, "complete-after", complete); std::this_thread::sleep_for(std::chrono::milliseconds(300)); }
  std::this_thread::sleep_for(std::chrono::seconds(4));
  std::printf("SHORT_BODY_PUB done\n");
  rclcpp::shutdown();
  return 0;
}
