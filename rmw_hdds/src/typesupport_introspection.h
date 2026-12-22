// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

#ifndef RMW_HDDS__TYPESUPPORT_INTROSPECTION_H_
#define RMW_HDDS__TYPESUPPORT_INTROSPECTION_H_

#include <stdbool.h>
#include <string.h>

#include <rcutils/allocator.h>
#include <rcutils/error_handling.h>
#include <rosidl_typesupport_introspection_c/message_introspection.h>
#include <rosidl_runtime_c/message_type_support_struct.h>
#include <rosidl_typesupport_introspection_c/identifier.h>

#include "hdds.h"  // NOLINT(build/include_subdir)

// The RIHS hash accessor exists on the distributions that ship rosidl_runtime_c/type_hash.h
// (Iron and later). Earlier distributions have no hash field in the handle, so the
// guard is decided by the headers this package is compiled against.
#if __has_include(<rosidl_runtime_c/type_hash.h>)
#include <rosidl_runtime_c/type_hash.h>
#define RMW_HDDS_HAS_TYPE_HASH 1
#if ROSIDL_TYPE_HASH_SIZE != 32
#error "rosidl type hash size must match the 32-byte hash the HDDS walker expects"
#endif
#endif

// Identifier of the C++ introspection type support. The C identifier macro exists
// only for C; the C++ dispatcher is queried with this string.
static const char * const rmw_hdds_introspection_cpp_identifier =
  "rosidl_typesupport_introspection_cpp";

// True when an identifier string names the C++ introspection flavour.
static inline bool
rmw_hdds_is_cpp_identifier(const char * identifier)
{
  return identifier != NULL && strcmp(identifier, rmw_hdds_introspection_cpp_identifier) == 0;
}

// True when an introspection handle is the C++ flavour.
static inline bool
rmw_hdds_is_cpp_introspection(const rosidl_message_type_support_t * introspection_ts)
{
  return introspection_ts != NULL && rmw_hdds_is_cpp_identifier(introspection_ts->typesupport_identifier);
}

// Resolves the introspection handle of a type support: the C one, else the C++ one.
// Returns NULL when the type support has neither. The error state left by a failed
// lookup is cleared; the caller decides what to report.
static inline const rosidl_message_type_support_t *
rmw_hdds_introspection_typesupport(const rosidl_message_type_support_t * type_support)
{
  if (type_support == NULL) {
    return NULL;
  }
  const rosidl_message_type_support_t * handle =
    get_message_typesupport_handle(type_support, rosidl_typesupport_introspection_c__identifier);
  if (handle == NULL && rcutils_error_is_set()) {
    rcutils_reset_error();
  }
  if (handle != NULL) {
    return handle;
  }
  handle = get_message_typesupport_handle(type_support, rmw_hdds_introspection_cpp_identifier);
  if (handle == NULL && rcutils_error_is_set()) {
    rcutils_reset_error();
  }
  return handle;
}

/* Type name "package/msg/Name" of a message, from its introspection members. The
 * namespace arrives as "package__msg" from the C generator and as "package::msg" from
 * the C++ one; both separators become '/'. The caller frees the result with the same
 * allocator. Returns NULL when the members carry no name. */
static inline char *
rmw_hdds_type_name_from_members(
  const rosidl_typesupport_introspection_c__MessageMembers * members,
  rcutils_allocator_t allocator)
{
  if (members == NULL || members->message_name_ == NULL) {
    return NULL;
  }

  const char * namespace_str = members->message_namespace_;
  const char * name_str = members->message_name_;
  size_t namespace_len = namespace_str != NULL ? strlen(namespace_str) : 0u;
  size_t name_len = strlen(name_str);

  size_t buffer_len = namespace_len + (namespace_len > 0u ? 1u : 0u) + name_len + 1u;
  char * buffer = (char *)allocator.allocate(buffer_len, allocator.state);
  if (buffer == NULL) {
    return NULL;
  }

  size_t out_idx = 0u;
  if (namespace_len > 0u) {
    for (size_t idx = 0u; idx < namespace_len; ) {
      bool double_separator = (idx + 1u) < namespace_len &&
        ((namespace_str[idx] == '_' && namespace_str[idx + 1u] == '_') ||
        (namespace_str[idx] == ':' && namespace_str[idx + 1u] == ':'));
      if (double_separator) {
        buffer[out_idx++] = '/';
        idx += 2u;
      } else {
        buffer[out_idx++] = namespace_str[idx++];
      }
    }

    if (out_idx == 0u || buffer[out_idx - 1u] != '/') {
      buffer[out_idx++] = '/';
    }
  }

  memcpy(buffer + out_idx, name_str, name_len);
  out_idx += name_len;
  buffer[out_idx] = '\0';

  return buffer;
}

// Copies the RIHS hash of an introspection handle into *storage and returns a pointer to
// it, or NULL when the distribution exposes no hash for this handle.
static inline const HddsRosTypeHash *
rmw_hdds_type_hash_arg(
  const rosidl_message_type_support_t * introspection_ts,
  HddsRosTypeHash * storage)
{
#ifdef RMW_HDDS_HAS_TYPE_HASH
  if (introspection_ts == NULL || introspection_ts->get_type_hash_func == NULL) {
    return NULL;
  }
  const rosidl_type_hash_t * hash = introspection_ts->get_type_hash_func(introspection_ts);
  if (hash == NULL) {
    return NULL;
  }
  storage->VERSION = hash->version;
  memcpy(storage->VALUE, hash->value, sizeof(storage->VALUE));
  return storage;
#else
  (void)introspection_ts;
  (void)storage;
  return NULL;
#endif
}

#endif  // RMW_HDDS__TYPESUPPORT_INTROSPECTION_H_
