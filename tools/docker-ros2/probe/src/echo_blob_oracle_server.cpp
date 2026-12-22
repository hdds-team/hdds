// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Serves /framing_blob (hdds_ros2_probe/srv/EchoBlob). The execution is logged
// with the length and checksum of the payload it runs with, before the answer;
// the answer carries the payload back.

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <thread>

#include <hdds_probe/blob_checksum.hpp>
#include <hdds_ros2_probe/srv/echo_blob.hpp>
#include <rclcpp/rclcpp.hpp>

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("echo_blob_oracle_server");
  int executions = 0;
  auto service = node->create_service<hdds_ros2_probe::srv::EchoBlob>(
    "/framing_blob",
    [&executions](
      const std::shared_ptr<hdds_ros2_probe::srv::EchoBlob::Request> request,
      std::shared_ptr<hdds_ros2_probe::srv::EchoBlob::Response> response) {
      ++executions;
      const std::uint64_t sum = hdds_probe::fnv1a64(request->payload);
      std::printf("ORACLE_EXEC len=%zu checksum=%016llx\n", request->payload.size(),
        static_cast<unsigned long long>(sum));
      std::fflush(stdout);
      response->length = static_cast<std::uint32_t>(request->payload.size());
      response->checksum = sum;
      response->payload = request->payload;
    });
  (void)service;
  std::printf("ORACLE_UP service=/framing_blob\n");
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
