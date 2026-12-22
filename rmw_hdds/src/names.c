// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

#include "rmw_hdds/names.h"

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

// Writes the concatenation of up to three pieces into out and reports the
// size needed (NUL included). Returns OK or TOO_LONG.
static rmw_hdds_name_status_t
emit3(
  const char * a, size_t a_len,
  const char * b, size_t b_len,
  const char * c, size_t c_len,
  char * out, size_t out_size, size_t * needed)
{
  const size_t total = a_len + b_len + c_len + 1;
  if (needed != NULL) {
    *needed = total;
  }
  if (out == NULL || out_size < total) {
    return RMW_HDDS_NAME_TOO_LONG;
  }
  if (a_len > 0) {
    memcpy(out, a, a_len);
  }
  if (b_len > 0) {
    memcpy(out + a_len, b, b_len);
  }
  if (c_len > 0) {
    memcpy(out + a_len + b_len, c, c_len);
  }
  out[total - 1] = '\0';
  return RMW_HDDS_NAME_OK;
}

static bool
has_prefix(const char * s, size_t len, const char * prefix, size_t prefix_len)
{
  return len >= prefix_len && memcmp(s, prefix, prefix_len) == 0;
}

static bool
has_suffix(const char * s, size_t len, const char * suffix, size_t suffix_len)
{
  return len >= suffix_len && memcmp(s + len - suffix_len, suffix, suffix_len) == 0;
}

rmw_hdds_name_status_t
rmw_hdds_dds_name_from_ros(
  rmw_hdds_name_role_t role,
  const char * ros_name,
  bool avoid_ros_namespace_conventions,
  char * out,
  size_t out_size,
  size_t * needed)
{
  if (ros_name == NULL || ros_name[0] == '\0') {
    return RMW_HDDS_NAME_INVALID;
  }
  const size_t len = strlen(ros_name);
  if (!avoid_ros_namespace_conventions && (ros_name[0] != '/' || len < 2)) {
    return RMW_HDDS_NAME_INVALID;
  }

  const char * prefix = "";
  const char * suffix = "";
  switch (role) {
    case RMW_HDDS_NAME_ROLE_TOPIC:
      prefix = avoid_ros_namespace_conventions ? "" : "rt";
      break;
    case RMW_HDDS_NAME_ROLE_SERVICE_REQUEST:
      prefix = avoid_ros_namespace_conventions ? "" : "rq";
      suffix = "Request";
      break;
    case RMW_HDDS_NAME_ROLE_SERVICE_REPLY:
      prefix = avoid_ros_namespace_conventions ? "" : "rr";
      suffix = "Reply";
      break;
    default:
      return RMW_HDDS_NAME_INVALID;
  }
  return emit3(prefix, strlen(prefix), ros_name, len, suffix, strlen(suffix),
           out, out_size, needed);
}

rmw_hdds_name_status_t
rmw_hdds_ros_name_from_dds(
  const char * dds_name,
  rmw_hdds_name_role_t * role,
  char * out,
  size_t out_size,
  size_t * needed)
{
  if (dds_name == NULL) {
    return RMW_HDDS_NAME_NOT_ROS;
  }
  const size_t len = strlen(dds_name);
  rmw_hdds_name_role_t found;
  size_t suffix_len = 0;
  const char * suffix = "";

  if (has_prefix(dds_name, len, "rt/", 3)) {
    found = RMW_HDDS_NAME_ROLE_TOPIC;
  } else if (has_prefix(dds_name, len, "rq/", 3)) {
    found = RMW_HDDS_NAME_ROLE_SERVICE_REQUEST;
    suffix = "Request";
  } else if (has_prefix(dds_name, len, "rr/", 3)) {
    found = RMW_HDDS_NAME_ROLE_SERVICE_REPLY;
    suffix = "Reply";
  } else {
    return RMW_HDDS_NAME_NOT_ROS;
  }
  suffix_len = strlen(suffix);

  // Body = everything after the "xx" prefix (keeps the leading '/'), minus the
  // service suffix. It must hold at least one character after the '/'.
  if (len < 3 + suffix_len) {
    return RMW_HDDS_NAME_NOT_ROS;
  }
  if (suffix_len > 0 && !has_suffix(dds_name, len, suffix, suffix_len)) {
    return RMW_HDDS_NAME_NOT_ROS;
  }
  const size_t body_len = len - 2 - suffix_len;
  if (body_len < 2) {
    return RMW_HDDS_NAME_NOT_ROS;
  }

  if (role != NULL) {
    *role = found;
  }
  return emit3(dds_name + 2, body_len, "", 0, "", 0, out, out_size, needed);
}

char *
rmw_hdds_alloc_dds_name(
  rmw_hdds_name_role_t role,
  const char * ros_name,
  bool avoid_ros_namespace_conventions,
  rmw_hdds_allocate_fn allocate,
  void * state,
  rmw_hdds_name_status_t * status)
{
  size_t needed = 0;
  rmw_hdds_name_status_t st = rmw_hdds_dds_name_from_ros(
    role, ros_name, avoid_ros_namespace_conventions, NULL, 0, &needed);
  char * result = NULL;
  if (st == RMW_HDDS_NAME_TOO_LONG) {
    result = allocate != NULL ? (char *)allocate(needed, state) : NULL;
    if (result == NULL) {
      st = RMW_HDDS_NAME_NO_MEMORY;
    } else {
      st = rmw_hdds_dds_name_from_ros(
        role, ros_name, avoid_ros_namespace_conventions, result, needed, NULL);
    }
  }
  if (status != NULL) {
    *status = st;
  }
  return st == RMW_HDDS_NAME_OK ? result : NULL;
}

char *
rmw_hdds_alloc_ros_name(
  const char * dds_name,
  rmw_hdds_name_role_t * role,
  rmw_hdds_allocate_fn allocate,
  void * state,
  rmw_hdds_name_status_t * status)
{
  size_t needed = 0;
  rmw_hdds_name_status_t st = rmw_hdds_ros_name_from_dds(dds_name, role, NULL, 0, &needed);
  char * result = NULL;
  if (st == RMW_HDDS_NAME_TOO_LONG) {
    result = allocate != NULL ? (char *)allocate(needed, state) : NULL;
    if (result == NULL) {
      st = RMW_HDDS_NAME_NO_MEMORY;
    } else {
      st = rmw_hdds_ros_name_from_dds(dds_name, role, result, needed, NULL);
    }
  }
  if (status != NULL) {
    *status = st;
  }
  return st == RMW_HDDS_NAME_OK ? result : NULL;
}
