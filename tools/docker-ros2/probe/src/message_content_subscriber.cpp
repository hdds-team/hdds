// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com
//
// Compares every field of what message_content_publisher sends with the fixed
// instances in hdds_probe/fixtures.hpp. Per type it prints
//   CONTENT <type> OK                      on the first matching message
//   CONTENT <type> MISMATCH <field path>   on every message that differs
// and runs until its process is stopped.

#include <cstdio>
#include <memory>
#include <string>

#include <rclcpp/rclcpp.hpp>

#include "hdds_probe/fixtures.hpp"

namespace
{

struct Verdict
{
  const char * type;
  bool reported_ok = false;

  void record(const std::string & diff)
  {
    if (diff.empty()) {
      if (!reported_ok) {
        std::printf("CONTENT %s OK\n", type);
        reported_ok = true;
      }
    } else {
      std::printf("CONTENT %s MISMATCH %s\n", type, diff.c_str());
    }
    std::fflush(stdout);
  }
};

}  // namespace

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("message_content_subscriber");

  Verdict joint{"JointState"};
  Verdict diag{"DiagnosticArray"};
  Verdict param{"ParameterValue"};

  auto joint_sub = node->create_subscription<sensor_msgs::msg::JointState>(
    hdds_probe::kJointStateTopic, 10,
    [&joint](const sensor_msgs::msg::JointState::SharedPtr msg) {
      joint.record(hdds_probe::diff_joint_state(*msg, hdds_probe::joint_state_fixture()));
    });
  auto diag_sub = node->create_subscription<diagnostic_msgs::msg::DiagnosticArray>(
    hdds_probe::kDiagnosticsTopic, 10,
    [&diag](const diagnostic_msgs::msg::DiagnosticArray::SharedPtr msg) {
      diag.record(hdds_probe::diff_diagnostic_array(*msg, hdds_probe::diagnostic_array_fixture()));
    });
  auto param_sub = node->create_subscription<rcl_interfaces::msg::ParameterValue>(
    hdds_probe::kParameterValueTopic, 10,
    [&param](const rcl_interfaces::msg::ParameterValue::SharedPtr msg) {
      param.record(hdds_probe::diff_parameter_value(*msg, hdds_probe::parameter_value_fixture()));
    });

  rclcpp::spin(node);
  rclcpp::shutdown();
  return 0;
}
