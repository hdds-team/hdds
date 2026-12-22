// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com
//
// Serializes the same three messages through rmw_serialize twice: once from
// C structs bound to the rosidl_typesupport_c handle, once from C++ structs
// bound to the rosidl_typesupport_cpp handle, and compares the bytes. No peer,
// one process.
//
// Prints, per type, one of
//   IDENTITY <type> OK
//   IDENTITY <type> DIFF at byte <n>
//   IDENTITY <type> ERROR <rmw return code>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <rcutils/allocator.h>
#include <rmw/rmw.h>
#include <rmw/serialized_message.h>
#include <rosidl_runtime_c/primitives_sequence_functions.h>
#include <rosidl_runtime_c/string_functions.h>
#include <rosidl_runtime_cpp/message_type_support_decl.hpp>

#include <diagnostic_msgs/msg/diagnostic_array.h>
#include <diagnostic_msgs/msg/diagnostic_status.h>
#include <diagnostic_msgs/msg/key_value.h>
#include <diagnostic_msgs/msg/diagnostic_array.hpp>
#include <rcl_interfaces/msg/parameter_value.h>
#include <rcl_interfaces/msg/parameter_value.hpp>
#include <sensor_msgs/msg/joint_state.h>
#include <sensor_msgs/msg/joint_state.hpp>

#include "hdds_probe/fixtures.hpp"

namespace
{

// A serializer may leave alignment padding unwritten: the bytes under it keep
// whatever the buffer held before, so the output is zeroed first to make the
// comparison depend on the encoding alone.
constexpr std::size_t kBufferBytes = 4096;

bool assign_string(rosidl_runtime_c__String * dst, const std::string & src)
{
  return rosidl_runtime_c__String__assign(dst, src.c_str());
}

bool assign_strings(rosidl_runtime_c__String__Sequence * dst, const std::vector<std::string> & src)
{
  if (!rosidl_runtime_c__String__Sequence__init(dst, src.size())) {return false;}
  for (std::size_t i = 0; i < src.size(); ++i) {
    if (!assign_string(&dst->data[i], src[i])) {return false;}
  }
  return true;
}

bool assign_doubles(rosidl_runtime_c__double__Sequence * dst, const std::vector<double> & src)
{
  if (!rosidl_runtime_c__double__Sequence__init(dst, src.size())) {return false;}
  for (std::size_t i = 0; i < src.size(); ++i) {dst->data[i] = src[i];}
  return true;
}

bool build_c_joint_state(sensor_msgs__msg__JointState * dst, const sensor_msgs::msg::JointState & src)
{
  if (!sensor_msgs__msg__JointState__init(dst)) {return false;}
  dst->header.stamp.sec = src.header.stamp.sec;
  dst->header.stamp.nanosec = src.header.stamp.nanosec;
  if (!assign_string(&dst->header.frame_id, src.header.frame_id)) {return false;}
  if (!assign_strings(&dst->name, src.name)) {return false;}
  if (!assign_doubles(&dst->position, src.position)) {return false;}
  if (!assign_doubles(&dst->velocity, src.velocity)) {return false;}
  return assign_doubles(&dst->effort, src.effort);
}

bool build_c_diagnostic_array(
  diagnostic_msgs__msg__DiagnosticArray * dst,
  const diagnostic_msgs::msg::DiagnosticArray & src)
{
  if (!diagnostic_msgs__msg__DiagnosticArray__init(dst)) {return false;}
  dst->header.stamp.sec = src.header.stamp.sec;
  dst->header.stamp.nanosec = src.header.stamp.nanosec;
  if (!assign_string(&dst->header.frame_id, src.header.frame_id)) {return false;}
  if (!diagnostic_msgs__msg__DiagnosticStatus__Sequence__init(&dst->status, src.status.size())) {
    return false;
  }
  for (std::size_t i = 0; i < src.status.size(); ++i) {
    const auto & s = src.status[i];
    auto * d = &dst->status.data[i];
    d->level = s.level;
    if (!assign_string(&d->name, s.name)) {return false;}
    if (!assign_string(&d->message, s.message)) {return false;}
    if (!assign_string(&d->hardware_id, s.hardware_id)) {return false;}
    if (!diagnostic_msgs__msg__KeyValue__Sequence__init(&d->values, s.values.size())) {
      return false;
    }
    for (std::size_t j = 0; j < s.values.size(); ++j) {
      if (!assign_string(&d->values.data[j].key, s.values[j].key)) {return false;}
      if (!assign_string(&d->values.data[j].value, s.values[j].value)) {return false;}
    }
  }
  return true;
}

bool build_c_parameter_value(
  rcl_interfaces__msg__ParameterValue * dst,
  const rcl_interfaces::msg::ParameterValue & src)
{
  if (!rcl_interfaces__msg__ParameterValue__init(dst)) {return false;}
  dst->type = src.type;
  dst->bool_value = src.bool_value;
  dst->integer_value = src.integer_value;
  dst->double_value = src.double_value;
  if (!assign_string(&dst->string_value, src.string_value)) {return false;}
  if (!rosidl_runtime_c__octet__Sequence__init(&dst->byte_array_value, src.byte_array_value.size())) {
    return false;
  }
  for (std::size_t i = 0; i < src.byte_array_value.size(); ++i) {
    dst->byte_array_value.data[i] = src.byte_array_value[i];
  }
  if (!rosidl_runtime_c__boolean__Sequence__init(&dst->bool_array_value, src.bool_array_value.size())) {
    return false;
  }
  for (std::size_t i = 0; i < src.bool_array_value.size(); ++i) {
    dst->bool_array_value.data[i] = src.bool_array_value[i];
  }
  if (!rosidl_runtime_c__int64__Sequence__init(
      &dst->integer_array_value, src.integer_array_value.size()))
  {
    return false;
  }
  for (std::size_t i = 0; i < src.integer_array_value.size(); ++i) {
    dst->integer_array_value.data[i] = src.integer_array_value[i];
  }
  if (!assign_doubles(&dst->double_array_value, src.double_array_value)) {return false;}
  return assign_strings(&dst->string_array_value, src.string_array_value);
}

// Returns 0 when the two encodings are identical, 1 otherwise.
int compare_identity(
  const char * type,
  const rosidl_message_type_support_t * c_ts, const void * c_msg,
  const rosidl_message_type_support_t * cpp_ts, const void * cpp_msg)
{
  rcutils_allocator_t allocator = rcutils_get_default_allocator();
  rmw_serialized_message_t c_buf = rmw_get_zero_initialized_serialized_message();
  rmw_serialized_message_t cpp_buf = rmw_get_zero_initialized_serialized_message();
  rmw_ret_t ret = rmw_serialized_message_init(&c_buf, kBufferBytes, &allocator);
  if (ret != RMW_RET_OK) {
    std::printf("IDENTITY %s ERROR %d\n", type, static_cast<int>(ret));
    return 1;
  }
  ret = rmw_serialized_message_init(&cpp_buf, kBufferBytes, &allocator);
  if (ret != RMW_RET_OK) {
    std::printf("IDENTITY %s ERROR %d\n", type, static_cast<int>(ret));
    rmw_serialized_message_fini(&c_buf);
    return 1;
  }
  std::memset(c_buf.buffer, 0, c_buf.buffer_capacity);
  std::memset(cpp_buf.buffer, 0, cpp_buf.buffer_capacity);

  int result = 0;
  ret = rmw_serialize(c_msg, c_ts, &c_buf);
  if (ret != RMW_RET_OK) {
    std::printf("IDENTITY %s ERROR %d\n", type, static_cast<int>(ret));
    result = 1;
  } else {
    ret = rmw_serialize(cpp_msg, cpp_ts, &cpp_buf);
    if (ret != RMW_RET_OK) {
      std::printf("IDENTITY %s ERROR %d\n", type, static_cast<int>(ret));
      result = 1;
    } else {
      const std::size_t n_c = c_buf.buffer_length;
      const std::size_t n_cpp = cpp_buf.buffer_length;
      const std::size_t common = n_c < n_cpp ? n_c : n_cpp;
      std::size_t first = common;
      for (std::size_t i = 0; i < common; ++i) {
        if (c_buf.buffer[i] != cpp_buf.buffer[i]) {
          first = i;
          break;
        }
      }
      if (first == common && n_c == n_cpp) {
        std::printf("IDENTITY %s OK\n", type);
      } else {
        std::printf(
          "IDENTITY %s DIFF at byte %zu (C %zu bytes, C++ %zu bytes)\n",
          type, first, n_c, n_cpp);
        result = 1;
      }
    }
  }

  rmw_serialized_message_fini(&c_buf);
  rmw_serialized_message_fini(&cpp_buf);
  return result;
}

}  // namespace

int main()
{
  int failures = 0;

  {
    const auto src = hdds_probe::joint_state_fixture();
    sensor_msgs__msg__JointState c_msg;
    if (!build_c_joint_state(&c_msg, src)) {
      std::printf("IDENTITY JointState ERROR build\n");
      ++failures;
    } else {
      failures += compare_identity(
        "JointState",
        ROSIDL_GET_MSG_TYPE_SUPPORT(sensor_msgs, msg, JointState), &c_msg,
        rosidl_typesupport_cpp::get_message_type_support_handle<sensor_msgs::msg::JointState>(),
        &src);
      sensor_msgs__msg__JointState__fini(&c_msg);
    }
  }

  {
    const auto src = hdds_probe::diagnostic_array_fixture();
    diagnostic_msgs__msg__DiagnosticArray c_msg;
    if (!build_c_diagnostic_array(&c_msg, src)) {
      std::printf("IDENTITY DiagnosticArray ERROR build\n");
      ++failures;
    } else {
      failures += compare_identity(
        "DiagnosticArray",
        ROSIDL_GET_MSG_TYPE_SUPPORT(diagnostic_msgs, msg, DiagnosticArray), &c_msg,
        rosidl_typesupport_cpp::get_message_type_support_handle<diagnostic_msgs::msg::DiagnosticArray>(),
        &src);
      diagnostic_msgs__msg__DiagnosticArray__fini(&c_msg);
    }
  }

  {
    const auto src = hdds_probe::parameter_value_fixture();
    rcl_interfaces__msg__ParameterValue c_msg;
    if (!build_c_parameter_value(&c_msg, src)) {
      std::printf("IDENTITY ParameterValue ERROR build\n");
      ++failures;
    } else {
      failures += compare_identity(
        "ParameterValue",
        ROSIDL_GET_MSG_TYPE_SUPPORT(rcl_interfaces, msg, ParameterValue), &c_msg,
        rosidl_typesupport_cpp::get_message_type_support_handle<rcl_interfaces::msg::ParameterValue>(),
        &src);
      rcl_interfaces__msg__ParameterValue__fini(&c_msg);
    }
  }

  std::printf("IDENTITY done: %d failure(s)\n", failures);
  return failures == 0 ? 0 : 1;
}
