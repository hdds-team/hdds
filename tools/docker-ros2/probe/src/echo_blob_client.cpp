// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// One call to /framing_blob with a 64 KB payload, far above the 8192-byte
// unfragmented limit. The server sends the payload back, so the reply is 64 KB
// too. The answer's length, checksum and payload are compared with what was
// sent. A refused send is reported as ERROR.

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <future>
#include <memory>
#include <string>

#include <hdds_probe/blob_checksum.hpp>
#include <hdds_ros2_probe/srv/echo_blob.hpp>
#include <rclcpp/executors/single_threaded_executor.hpp>
#include <rclcpp/rclcpp.hpp>

namespace {
constexpr std::size_t kPayloadSize = 64 * 1024;
}  // namespace

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("echo_blob_client");
  auto client = node->create_client<hdds_ros2_probe::srv::EchoBlob>("/framing_blob");
  rclcpp::executors::SingleThreadedExecutor executor;
  executor.add_node(node);

  const std::string payload = hdds_probe::blob_payload(kPayloadSize);
  const std::uint64_t sent_sum = hdds_probe::fnv1a64(payload);

  const bool up = client->wait_for_service(std::chrono::seconds(15));
  std::printf("SERVICE_UP %s\n", up ? "yes" : "no");
  std::fflush(stdout);
  const auto warm = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < warm) {
    executor.spin_some(std::chrono::milliseconds(5));
  }

  std::string verdict = "TIMEOUT";
  std::uint32_t got_len = 0;
  std::uint64_t got_sum = 0;
  try {
    auto request = std::make_shared<hdds_ros2_probe::srv::EchoBlob::Request>();
    request->payload = payload;
    auto future = client->async_send_request(request);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (future.future.wait_for(std::chrono::seconds(0)) != std::future_status::ready &&
      std::chrono::steady_clock::now() < deadline)
    {
      executor.spin_some(std::chrono::milliseconds(5));
    }
    if (future.future.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
      auto response = future.future.get();
      got_len = response->length;
      got_sum = response->checksum;
      verdict = (got_len == payload.size() && got_sum == sent_sum &&
        response->payload == payload) ? "OK" : "MISMATCH";
    }
  } catch (const std::exception & e) {
    verdict = "ERROR";
    std::printf("CALL_ERROR %s\n", e.what());
  }
  std::printf("CALL_RESULT blob sent_len=%zu sent_checksum=%016llx got_len=%u got_checksum=%016llx verdict=%s\n",
    payload.size(), static_cast<unsigned long long>(sent_sum), got_len,
    static_cast<unsigned long long>(got_sum), verdict.c_str());
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}
