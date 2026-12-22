// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com
//
// Fixed message instances shared by the content probes. The rclpy subscriber
// (src/rclpy_content_subscriber.py) carries the same values by hand: keep the
// two in step.

#ifndef HDDS_PROBE__FIXTURES_HPP_
#define HDDS_PROBE__FIXTURES_HPP_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <diagnostic_msgs/msg/diagnostic_array.hpp>
#include <rcl_interfaces/msg/parameter_value.hpp>
#include <sensor_msgs/msg/joint_state.hpp>

namespace hdds_probe
{

inline constexpr const char * kJointStateTopic = "/gate_content/joint_state";
inline constexpr const char * kDiagnosticsTopic = "/gate_content/diagnostics";
inline constexpr const char * kParameterValueTopic = "/gate_content/parameter_value";

inline constexpr std::int32_t kStampSec = 1700000000;
inline constexpr std::uint32_t kStampNanosec = 123456789u;

inline sensor_msgs::msg::JointState joint_state_fixture()
{
  sensor_msgs::msg::JointState m;
  m.header.stamp.sec = kStampSec;
  m.header.stamp.nanosec = kStampNanosec;
  m.header.frame_id = "base_link";
  m.name = {"shoulder_pan", "elbow", "wrist_roll"};
  m.position = {0.5, -1.25, 0.003};
  m.velocity = {0.0, 1.0e10, -2.5};
  // effort stays empty on purpose: an empty sequence is its own case.
  return m;
}

inline diagnostic_msgs::msg::DiagnosticArray diagnostic_array_fixture()
{
  diagnostic_msgs::msg::DiagnosticArray m;
  m.header.stamp.sec = kStampSec + 1;
  m.header.stamp.nanosec = 42u;
  m.header.frame_id = "";

  diagnostic_msgs::msg::DiagnosticStatus s0;
  s0.level = 0;
  s0.name = "motor_driver";
  s0.message = "nominal";
  s0.hardware_id = "hw-0042";
  diagnostic_msgs::msg::KeyValue kv;
  kv.key = "temperature";
  kv.value = "41.5";
  s0.values.push_back(kv);
  kv.key = "voltage";
  kv.value = "24.1";
  s0.values.push_back(kv);

  diagnostic_msgs::msg::DiagnosticStatus s1;
  s1.level = 2;
  s1.name = "encoder";
  s1.message = "CRC mismatch";
  s1.hardware_id = "";
  kv.key = "error_code";
  kv.value = "0x1f";
  s1.values.push_back(kv);

  m.status = {s0, s1};
  return m;
}

inline rcl_interfaces::msg::ParameterValue parameter_value_fixture()
{
  rcl_interfaces::msg::ParameterValue m;
  m.type = 7;
  m.bool_value = true;
  m.integer_value = -9000000000LL;
  m.double_value = 2.5;
  m.string_value = "scalar text";
  m.byte_array_value = {0x00, 0x7f, 0xff};
  m.bool_array_value = {true, false, true};
  m.integer_array_value = {0, -1, 1234567890123LL};
  m.double_array_value = {0.0, -0.5, 3.141592653589793};
  m.string_array_value = {"", "alpha", "with space"};
  return m;
}

// The diff_* functions return an empty string when the two messages are equal,
// and otherwise the path of the first field that differs.

inline std::string diff_joint_state(
  const sensor_msgs::msg::JointState & got,
  const sensor_msgs::msg::JointState & want)
{
  if (got.header.stamp.sec != want.header.stamp.sec) {return "header.stamp.sec";}
  if (got.header.stamp.nanosec != want.header.stamp.nanosec) {return "header.stamp.nanosec";}
  if (got.header.frame_id != want.header.frame_id) {return "header.frame_id";}
  if (got.name != want.name) {return "name";}
  if (got.position != want.position) {return "position";}
  if (got.velocity != want.velocity) {return "velocity";}
  if (got.effort != want.effort) {return "effort";}
  return "";
}

inline std::string diff_diagnostic_array(
  const diagnostic_msgs::msg::DiagnosticArray & got,
  const diagnostic_msgs::msg::DiagnosticArray & want)
{
  if (got.header.stamp.sec != want.header.stamp.sec) {return "header.stamp.sec";}
  if (got.header.stamp.nanosec != want.header.stamp.nanosec) {return "header.stamp.nanosec";}
  if (got.header.frame_id != want.header.frame_id) {return "header.frame_id";}
  if (got.status.size() != want.status.size()) {return "status (length)";}
  for (std::size_t i = 0; i < want.status.size(); ++i) {
    const auto & g = got.status[i];
    const auto & w = want.status[i];
    const std::string p = "status[" + std::to_string(i) + "].";
    if (g.level != w.level) {return p + "level";}
    if (g.name != w.name) {return p + "name";}
    if (g.message != w.message) {return p + "message";}
    if (g.hardware_id != w.hardware_id) {return p + "hardware_id";}
    if (g.values.size() != w.values.size()) {return p + "values (length)";}
    for (std::size_t j = 0; j < w.values.size(); ++j) {
      const std::string q = p + "values[" + std::to_string(j) + "].";
      if (g.values[j].key != w.values[j].key) {return q + "key";}
      if (g.values[j].value != w.values[j].value) {return q + "value";}
    }
  }
  return "";
}

inline std::string diff_parameter_value(
  const rcl_interfaces::msg::ParameterValue & got,
  const rcl_interfaces::msg::ParameterValue & want)
{
  if (got.type != want.type) {return "type";}
  if (got.bool_value != want.bool_value) {return "bool_value";}
  if (got.integer_value != want.integer_value) {return "integer_value";}
  if (got.double_value != want.double_value) {return "double_value";}
  if (got.string_value != want.string_value) {return "string_value";}
  if (got.byte_array_value != want.byte_array_value) {return "byte_array_value";}
  if (got.bool_array_value != want.bool_array_value) {return "bool_array_value";}
  if (got.integer_array_value != want.integer_array_value) {return "integer_array_value";}
  if (got.double_array_value != want.double_array_value) {return "double_array_value";}
  if (got.string_array_value != want.string_array_value) {return "string_array_value";}
  return "";
}

}  // namespace hdds_probe

#endif  // HDDS_PROBE__FIXTURES_HPP_
