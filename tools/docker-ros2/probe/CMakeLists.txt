# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# Gate-only probe package. It is NOT part of rmw_hdds and is never installed
# next to it: build-rmw.sh builds it into the gate's own workspace so a case
# can drive rmw entry points that no stock ROS 2 node ever calls.
cmake_minimum_required(VERSION 3.16)
project(hdds_ros2_probe C CXX)

if(NOT CMAKE_C_STANDARD)
  set(CMAKE_C_STANDARD 99)
endif()
if(NOT CMAKE_CXX_STANDARD)
  set(CMAKE_CXX_STANDARD 17)
endif()
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-Wall -Wextra -Wpedantic)
endif()

find_package(ament_cmake REQUIRED)
find_package(diagnostic_msgs REQUIRED)
find_package(rcl REQUIRED)
find_package(rclcpp REQUIRED)
find_package(rcl_interfaces REQUIRED)
find_package(rcutils REQUIRED)
find_package(rmw REQUIRED)
find_package(rosidl_runtime_c REQUIRED)
find_package(rosidl_runtime_cpp REQUIRED)
find_package(rosidl_typesupport_c REQUIRED)
find_package(rosidl_typesupport_cpp REQUIRED)
find_package(sensor_msgs REQUIRED)
find_package(shape_msgs REQUIRED)
find_package(std_msgs REQUIRED)
find_package(example_interfaces REQUIRED)
find_package(rosidl_default_generators REQUIRED)

rosidl_generate_interfaces(${PROJECT_NAME}
  "srv/AddThreeInts.srv"
  "srv/EchoBlob.srv"
  "srv/Empty.srv"
)
rosidl_get_typesupport_target(framing_ts ${PROJECT_NAME} rosidl_typesupport_cpp)

set(HDDS_PROBE_CPP_DEPS
  rclcpp rcl rmw rcutils rosidl_runtime_c rosidl_runtime_cpp rosidl_typesupport_cpp
  diagnostic_msgs rcl_interfaces sensor_msgs shape_msgs std_msgs)

add_executable(take_sequence_probe src/take_sequence_probe.c)
target_link_options(take_sequence_probe PRIVATE -rdynamic)
ament_target_dependencies(take_sequence_probe rcl rmw rcutils rosidl_runtime_c std_msgs)

add_executable(serialize_identity_probe src/serialize_identity_probe.cpp)
target_include_directories(serialize_identity_probe PRIVATE include)
ament_target_dependencies(serialize_identity_probe ${HDDS_PROBE_CPP_DEPS})

add_executable(message_content_publisher src/message_content_publisher.cpp)
target_include_directories(message_content_publisher PRIVATE include)
ament_target_dependencies(message_content_publisher ${HDDS_PROBE_CPP_DEPS})

add_executable(message_content_subscriber src/message_content_subscriber.cpp)
target_include_directories(message_content_subscriber PRIVATE include)
ament_target_dependencies(message_content_subscriber ${HDDS_PROBE_CPP_DEPS})

add_executable(short_body_publisher src/short_body_publisher.cpp)
target_include_directories(short_body_publisher PRIVATE include)
ament_target_dependencies(short_body_publisher ${HDDS_PROBE_CPP_DEPS})

add_executable(short_body_subscriber src/short_body_subscriber.cpp)
target_include_directories(short_body_subscriber PRIVATE include)
ament_target_dependencies(short_body_subscriber ${HDDS_PROBE_CPP_DEPS})

# Service probes for the framing gate cases. Each oracle server logs every
# execution before it computes the answer.
add_executable(add_two_oracle_server src/add_two_oracle_server.cpp)
ament_target_dependencies(add_two_oracle_server rclcpp example_interfaces)

add_executable(two_clients_probe src/two_clients_probe.cpp)
ament_target_dependencies(two_clients_probe rclcpp example_interfaces)

add_executable(add_three_oracle_server src/add_three_oracle_server.cpp)
ament_target_dependencies(add_three_oracle_server rclcpp)
target_link_libraries(add_three_oracle_server ${framing_ts})

add_executable(add_three_client src/add_three_client.cpp)
ament_target_dependencies(add_three_client rclcpp)
target_link_libraries(add_three_client ${framing_ts})

add_executable(same_process_service src/same_process_service.cpp)
ament_target_dependencies(same_process_service rclcpp example_interfaces)

add_executable(no_server_send src/no_server_send.cpp)
ament_target_dependencies(no_server_send rclcpp example_interfaces)

add_executable(fanout_client src/fanout_client.cpp)
ament_target_dependencies(fanout_client rclcpp example_interfaces)

add_executable(service_stream_client src/service_stream_client.cpp)
ament_target_dependencies(service_stream_client rclcpp example_interfaces)

add_executable(empty_oracle_server src/empty_oracle_server.cpp)
ament_target_dependencies(empty_oracle_server rclcpp)
target_link_libraries(empty_oracle_server ${framing_ts})

add_executable(empty_client src/empty_client.cpp)
ament_target_dependencies(empty_client rclcpp)
target_link_libraries(empty_client ${framing_ts})

add_executable(echo_blob_oracle_server src/echo_blob_oracle_server.cpp)
target_include_directories(echo_blob_oracle_server PRIVATE include)
ament_target_dependencies(echo_blob_oracle_server rclcpp)
target_link_libraries(echo_blob_oracle_server ${framing_ts})

add_executable(echo_blob_client src/echo_blob_client.cpp)

# Raw service writer: a request body that cannot be decoded, under a valid identity.
# It loads the hdds library by path, so it needs dl and no hdds link.
add_executable(undeserializable_request_writer src/undeserializable_request_writer.c)
target_link_libraries(undeserializable_request_writer ${CMAKE_DL_LIBS})
target_include_directories(echo_blob_client PRIVATE include)
ament_target_dependencies(echo_blob_client rclcpp)
target_link_libraries(echo_blob_client ${framing_ts})

install(
  TARGETS take_sequence_probe serialize_identity_probe
          message_content_publisher message_content_subscriber
          short_body_publisher short_body_subscriber
          add_two_oracle_server two_clients_probe
          add_three_oracle_server add_three_client
          same_process_service no_server_send fanout_client service_stream_client
          empty_oracle_server empty_client
          echo_blob_oracle_server echo_blob_client
          undeserializable_request_writer
  DESTINATION lib/${PROJECT_NAME})
install(
  PROGRAMS src/rclpy_content_subscriber.py
  DESTINATION lib/${PROJECT_NAME})

ament_package()
