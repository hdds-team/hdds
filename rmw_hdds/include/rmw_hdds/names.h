// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

#ifndef RMW_HDDS__NAMES_H_
#define RMW_HDDS__NAMES_H_

// Mapping between ROS 2 graph names and DDS topic names.
//
// A ROS 2 topic "/chatter" travels on DDS as "rt/chatter". A service
// "/add_two_ints" travels as "rq/add_two_intsRequest" (request) and
// "rr/add_two_intsReply" (reply). A DDS name without one of those prefixes has
// no ROS meaning and is not listed by ROS graph queries.
//
// This header has no dependency on the ROS 2 headers: the functions take the
// output buffer or the allocator function explicitly, so the mapping can be
// built and tested on its own.

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum rmw_hdds_name_role
{
  RMW_HDDS_NAME_ROLE_TOPIC = 0,
  RMW_HDDS_NAME_ROLE_SERVICE_REQUEST,
  RMW_HDDS_NAME_ROLE_SERVICE_REPLY,
} rmw_hdds_name_role_t;

typedef enum rmw_hdds_name_status
{
  // The name was mapped (or demangled) into the output.
  RMW_HDDS_NAME_OK = 0,
  // The ROS name is NULL, empty, the bare root "/", or (without the avoid
  // flag) does not start with '/'.
  RMW_HDDS_NAME_INVALID,
  // The DDS name has no ROS meaning. Graph queries leave it out.
  RMW_HDDS_NAME_NOT_ROS,
  // The output buffer is too small. The size needed, NUL included, is
  // returned in *needed when that pointer is not NULL.
  RMW_HDDS_NAME_TOO_LONG,
  // The allocator returned NULL (allocating forms only).
  RMW_HDDS_NAME_NO_MEMORY,
} rmw_hdds_name_status_t;

// ROS name -> DDS name, written into out (NUL-terminated, out_size counts the
// NUL). With avoid_ros_namespace_conventions set, the prefix is not added and
// the name is passed through; a service keeps its Request or Reply suffix.
rmw_hdds_name_status_t
rmw_hdds_dds_name_from_ros(
  rmw_hdds_name_role_t role,
  const char * ros_name,
  bool avoid_ros_namespace_conventions,
  char * out,
  size_t out_size,
  size_t * needed);

// DDS name -> ROS name and role, written into out (NUL-terminated). The
// returned role is meaningful only when the status is RMW_HDDS_NAME_OK.
rmw_hdds_name_status_t
rmw_hdds_ros_name_from_dds(
  const char * dds_name,
  rmw_hdds_name_role_t * role,
  char * out,
  size_t out_size,
  size_t * needed);

typedef void * (* rmw_hdds_allocate_fn)(size_t size, void * state);

// Allocating forms. The string is obtained from allocate(size, state) and the
// caller releases it with the matching deallocate. On failure the result is
// NULL and *status (when not NULL) says why.
char *
rmw_hdds_alloc_dds_name(
  rmw_hdds_name_role_t role,
  const char * ros_name,
  bool avoid_ros_namespace_conventions,
  rmw_hdds_allocate_fn allocate,
  void * state,
  rmw_hdds_name_status_t * status);

char *
rmw_hdds_alloc_ros_name(
  const char * dds_name,
  rmw_hdds_name_role_t * role,
  rmw_hdds_allocate_fn allocate,
  void * state,
  rmw_hdds_name_status_t * status);

#ifdef __cplusplus
}
#endif

#endif  // RMW_HDDS__NAMES_H_
