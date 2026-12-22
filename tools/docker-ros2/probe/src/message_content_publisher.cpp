// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com
//
// Publishes the fixed instances from hdds_probe/fixtures.hpp, ten times a
// second, on three non-default topics. Runs until its process is stopped.

#include <chrono>
#include <memory>

#include <rclcpp/rclcpp.hpp>

#include "hdds_probe/fixtures.hpp"

using namespace std::chrono_literals;

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("message_content_publisher");

  auto joint_pub = node->create_publisher<sensor_msgs::msg::JointState>(
    hdds_probe::kJointStateTopic, 10);
  auto diag_pub = node->create_publisher<diagnostic_msgs::msg::DiagnosticArray>(
    hdds_probe::kDiagnosticsTopic, 10);
  auto param_pub = node->create_publisher<rcl_interfaces::msg::ParameterValue>(
    hdds_probe::kParameterValueTopic, 10);

  auto timer = node->create_wall_timer(100ms, [joint_pub, diag_pub, param_pub]() {
        joint_pub->publish(hdds_probe::joint_state_fixture());
        diag_pub->publish(hdds_probe::diagnostic_array_fixture());
        param_pub->publish(hdds_probe::parameter_value_fixture());
      });

  rclcpp::spin(node);
  rclcpp::shutdown();
  return 0;
}
