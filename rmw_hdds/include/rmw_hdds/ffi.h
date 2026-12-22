#ifndef RMW_HDDS__FFI_H_
#define RMW_HDDS__FFI_H_
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hdds.h"  // NOLINT(build/include_subdir)
#include "rmw_hdds/types.h"

#ifdef __cplusplus
extern "C" {
#endif

rmw_hdds_error_t rmw_hdds_context_create(
    const char* name,
    struct rmw_hdds_context_t** out_context);

/// Domain the environment picks when rcl passed no explicit domain:
/// HDDS_DOMAIN_ID, else ROS_DOMAIN_ID, else 0. Returns false, with the reason
/// on stderr, when a variable is not a domain id in 0..232.
bool rmw_hdds_env_domain_id(uint32_t* out_domain);

/// Create a context on an explicit DDS domain.  rmw_init resolves the ROS
/// domain (init_options.domain_id, filled by rcl from ROS_DOMAIN_ID) before
/// the middleware is reached and passes it here; rmw_hdds_context_create is
/// kept and behaves as domain 0.
rmw_hdds_error_t rmw_hdds_context_create_with_domain(
    const char* name,
    uint32_t domain_id,
    struct rmw_hdds_context_t** out_context);

/// DDS domain the context's participant joined (UINT32_MAX for a NULL
/// context, so the answer is never confused with domain 0).
uint32_t rmw_hdds_context_domain_id(
    struct rmw_hdds_context_t* context);

void rmw_hdds_context_destroy(struct rmw_hdds_context_t* context);

rmw_hdds_error_t rmw_hdds_context_graph_guard_key(
    struct rmw_hdds_context_t* context,
    uint64_t* out_key);

rmw_hdds_error_t rmw_hdds_context_guid_prefix(
    struct rmw_hdds_context_t* context,
    uint8_t* out_prefix);

rmw_hdds_error_t rmw_hdds_context_set_guard(
    struct rmw_hdds_context_t* context,
    bool active);

/* Clears the graph guard trigger and returns the value it held, in one atomic
 * exchange. */
rmw_hdds_error_t rmw_hdds_context_take_graph_guard(
    struct rmw_hdds_context_t* context,
    bool* out_raised);

rmw_hdds_error_t rmw_hdds_context_graph_guard_condition(
    struct rmw_hdds_context_t* context,
    const struct HddsGuardCondition** out_guard);

/* Reports every ready reader attached to the CONTEXT, up to max_readers.
 * max_readers is the size of the caller's buffer, not a filter: a wait set
 * holds a subset of the context's readers, so a caller that needs an exact
 * answer for its own readers must use rmw_hdds_context_wait_readers_subset. */
rmw_hdds_error_t rmw_hdds_context_wait_readers(
    struct rmw_hdds_context_t* context,
    int64_t timeout_ns,
    struct HddsDataReader** out_readers,
    size_t max_readers,
    size_t* out_len,
    bool* out_guard_triggered);

/* Waits on the context and reports which of the CALLER'S OWN readers became
 * ready: out_ready[i] is set for every readers[i] that has data. NULL entries
 * in readers are never ready. out_ready_count and out_guard_triggered are
 * optional. readers and out_ready may be NULL only when readers_len is 0. */
rmw_hdds_error_t rmw_hdds_context_wait_readers_subset(
    struct rmw_hdds_context_t* context,
    int64_t timeout_ns,
    struct HddsDataReader* const* readers,
    size_t readers_len,
    bool* out_ready,
    size_t* out_ready_count,
    bool* out_guard_triggered);

/* Context helpers the C adapter must NOT reach past.
 *
 * rmw_hdds_context_t holds a POINTER to the hdds-c context, so casting a
 * rmw_hdds_context_t* to HddsRmwContext* and calling hdds_rmw_context_* with
 * it is off by one indirection - undefined behaviour that survived by luck
 * until a plain rcl node segfaulted inside rmw_wait. Call these instead. */
rmw_hdds_error_t rmw_hdds_context_attach_guard_condition(
    struct rmw_hdds_context_t* context,
    const struct HddsGuardCondition* guard,
    uint64_t* out_key);

rmw_hdds_error_t rmw_hdds_context_detach_condition(
    struct rmw_hdds_context_t* context,
    uint64_t key);

rmw_hdds_error_t rmw_hdds_context_create_reader(
    struct rmw_hdds_context_t* context,
    const char* topic_name,
    struct HddsDataReader** out_reader);

rmw_hdds_error_t rmw_hdds_context_create_reader_with_qos(
    struct rmw_hdds_context_t* context,
    const char* topic_name,
    const struct HddsQoS* qos,
    struct HddsDataReader** out_reader);

rmw_hdds_error_t rmw_hdds_context_destroy_reader(
    struct rmw_hdds_context_t* context,
    struct HddsDataReader* reader);

rmw_hdds_error_t rmw_hdds_context_attach_reader(
    struct rmw_hdds_context_t* context,
    struct HddsDataReader* reader,
    uint64_t* out_key);

rmw_hdds_error_t rmw_hdds_context_detach_reader(
    struct rmw_hdds_context_t* context,
    struct HddsDataReader* reader);

rmw_hdds_error_t rmw_hdds_context_create_writer(
    struct rmw_hdds_context_t* context,
    const char* topic_name,
    struct HddsDataWriter** out_writer);

rmw_hdds_error_t rmw_hdds_context_create_writer_with_qos(
    struct rmw_hdds_context_t* context,
    const char* topic_name,
    const struct HddsQoS* qos,
    struct HddsDataWriter** out_writer);

/* Service request and reply endpoints: their samples are service frames. */
rmw_hdds_error_t rmw_hdds_context_create_service_writer_with_qos(
    struct rmw_hdds_context_t* context,
    const char* topic_name,
    const struct HddsQoS* qos,
    struct HddsDataWriter** out_writer);

rmw_hdds_error_t rmw_hdds_context_create_service_reader_with_qos(
    struct rmw_hdds_context_t* context,
    const char* topic_name,
    const struct HddsQoS* qos,
    struct HddsDataReader** out_reader);

rmw_hdds_error_t rmw_hdds_context_destroy_writer(
    struct rmw_hdds_context_t* context,
    struct HddsDataWriter* writer);

typedef void (*rmw_hdds_topic_visitor_t)(
  const char* topic_name,
  const char* type_name,
  uint32_t writer_count,
  uint32_t reader_count,
  void* user_data);

typedef void (*rmw_hdds_node_visitor_t)(
    const char* node_name,
    const char* node_namespace,
    void* user_data);

typedef void (*rmw_hdds_node_enclave_visitor_t)(
    const char* node_name,
    const char* node_namespace,
    const char* node_enclave,
    void* user_data);

typedef void (*rmw_hdds_endpoint_visitor_t)(
    const char* topic_name,
    const char* type_name,
    const uint8_t* endpoint_gid,
    const rmw_hdds_qos_profile_t* qos_profile,
    void* user_data);

typedef void (*rmw_hdds_locator_visitor_t)(
    const char* address,
    uint16_t port,
    void* user_data);

rmw_hdds_error_t rmw_hdds_context_for_each_topic(
    struct rmw_hdds_context_t* context,
    rmw_hdds_topic_visitor_t visitor,
    void* user_data,
    uint64_t* out_version);

rmw_hdds_error_t rmw_hdds_context_for_each_user_locator(
    struct rmw_hdds_context_t* context,
    rmw_hdds_locator_visitor_t visitor,
    void* user_data,
    size_t* out_count);

rmw_hdds_error_t rmw_hdds_context_bind_topic_type(
    struct rmw_hdds_context_t* context,
    const char* topic_name,
    const rosidl_message_type_support_t* type_support);

rmw_hdds_error_t rmw_hdds_context_bind_topic_type_with_hash(
    struct rmw_hdds_context_t* context,
    const char* topic_name,
    const rosidl_message_type_support_t* type_support,
    const HddsRosTypeHash* type_hash);

rmw_hdds_error_t rmw_hdds_context_register_node(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace,
    const char* node_enclave);

rmw_hdds_error_t rmw_hdds_context_unregister_node(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace);

rmw_hdds_error_t rmw_hdds_context_register_publisher_endpoint(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace,
    const char* topic_name,
    const rosidl_message_type_support_t* type_support,
    const uint8_t* endpoint_gid,
    const rmw_hdds_qos_profile_t* qos_profile);

rmw_hdds_error_t rmw_hdds_context_register_publisher_endpoint_with_hash(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace,
    const char* topic_name,
    const rosidl_message_type_support_t* type_support,
    const HddsRosTypeHash* type_hash,
    const uint8_t* endpoint_gid,
    const rmw_hdds_qos_profile_t* qos_profile);

rmw_hdds_error_t rmw_hdds_context_unregister_publisher_endpoint(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace,
    const char* topic_name,
    const uint8_t* endpoint_gid);

rmw_hdds_error_t rmw_hdds_context_register_subscription_endpoint(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace,
    const char* topic_name,
    const rosidl_message_type_support_t* type_support,
    const uint8_t* endpoint_gid,
    const rmw_hdds_qos_profile_t* qos_profile);

rmw_hdds_error_t rmw_hdds_context_register_subscription_endpoint_with_hash(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace,
    const char* topic_name,
    const rosidl_message_type_support_t* type_support,
    const HddsRosTypeHash* type_hash,
    const uint8_t* endpoint_gid,
    const rmw_hdds_qos_profile_t* qos_profile);

rmw_hdds_error_t rmw_hdds_context_unregister_subscription_endpoint(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace,
    const char* topic_name,
    const uint8_t* endpoint_gid);

rmw_hdds_error_t rmw_hdds_context_for_each_node(
    struct rmw_hdds_context_t* context,
    rmw_hdds_node_visitor_t visitor,
    void* user_data,
    uint64_t* out_version,
    size_t* out_count);

rmw_hdds_error_t rmw_hdds_context_for_each_node_with_enclave(
    struct rmw_hdds_context_t* context,
    rmw_hdds_node_enclave_visitor_t visitor,
    void* user_data,
    uint64_t* out_version,
    size_t* out_count);

rmw_hdds_error_t rmw_hdds_context_for_each_publisher_endpoint(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace,
    rmw_hdds_endpoint_visitor_t visitor,
    void* user_data,
    uint64_t* out_version,
    size_t* out_count);

rmw_hdds_error_t rmw_hdds_context_for_each_subscription_endpoint(
    struct rmw_hdds_context_t* context,
    const char* node_name,
    const char* node_namespace,
    rmw_hdds_endpoint_visitor_t visitor,
    void* user_data,
    uint64_t* out_version,
    size_t* out_count);

rmw_hdds_error_t rmw_hdds_context_publish(
    struct rmw_hdds_context_t* context,
    struct HddsDataWriter* writer,
    const rosidl_message_type_support_t* type_support,
    const void* ros_message);

// ============================================
// Dynamic type support for generic subscriptions
// ============================================
// NOTE: hdds_rmw_has_type_descriptor() and hdds_rmw_deserialize_dynamic()
// are declared in hdds.h (cbindgen-generated) - do not redeclare here.
// Use HddsError return type from hdds.h, not rmw_hdds_error_t.

rmw_hdds_error_t rmw_hdds_context_wait_subscriptions(
    struct rmw_hdds_context_t* context,
    int64_t timeout_ns,
    struct HddsDataReader* const* subscriptions,
    size_t subscriptions_len,
    size_t* out_indices,
    size_t max_indices,
    size_t* out_len,
    bool* out_guard_triggered);

rmw_hdds_error_t rmw_hdds_waitset_create(
    struct rmw_hdds_context_t* context,
    struct rmw_hdds_waitset_t** out_waitset);

void rmw_hdds_waitset_destroy(struct rmw_hdds_waitset_t* waitset);

rmw_hdds_error_t rmw_hdds_waitset_attach_reader(
    struct rmw_hdds_waitset_t* waitset,
    struct HddsDataReader* reader);

rmw_hdds_error_t rmw_hdds_waitset_detach_reader(
    struct rmw_hdds_waitset_t* waitset,
    struct HddsDataReader* reader);

rmw_hdds_error_t rmw_hdds_waitset_attach_guard_condition(
    struct rmw_hdds_waitset_t* waitset,
    const struct HddsGuardCondition* guard,
    uint64_t* out_key);

rmw_hdds_error_t rmw_hdds_waitset_detach_condition(
    struct rmw_hdds_waitset_t* waitset,
    uint64_t key);

rmw_hdds_error_t rmw_hdds_waitset_wait(
    struct rmw_hdds_waitset_t* waitset,
    int64_t timeout_ns,
    struct HddsDataReader** out_readers,
    size_t max_readers,
    size_t* out_len,
    bool* out_guard_triggered);

/* Like rmw_hdds_waitset_wait, and also reports which attached guards fired, in
 * out_guard_keys (room for max_guard_keys). The context graph guard is a guard
 * like any other: a wait set watches and reports it, here and through
 * out_guard_triggered, only when it was attached to it. A guard that fired
 * beyond the room is not reported and keeps its trigger. */
rmw_hdds_error_t rmw_hdds_waitset_wait_guards(
    struct rmw_hdds_waitset_t* waitset,
    int64_t timeout_ns,
    struct HddsDataReader** out_readers,
    size_t max_readers,
    size_t* out_len,
    bool* out_guard_triggered,
    uint64_t* out_guard_keys,
    size_t max_guard_keys,
    size_t* out_guard_len);

rmw_hdds_error_t rmw_hdds_waitset_wait_indices(
    struct rmw_hdds_waitset_t* waitset,
    struct HddsDataReader* const* subscriptions,
    size_t subscriptions_len,
    size_t* out_indices,
    size_t max_indices,
    size_t* out_len,
    int64_t timeout_ns,
    bool* out_guard_triggered);

void rmw_hdds_guard_condition_release(const struct HddsGuardCondition* guard);

rmw_hdds_error_t rmw_hdds_wait(
    struct rmw_hdds_waitset_t* waitset,
    int64_t timeout_ns,
    struct HddsDataReader* const* subscriptions,
    size_t subscriptions_len,
    size_t* out_indices,
    size_t max_indices,
    size_t* out_len,
    bool* out_guard_triggered);

#ifdef __cplusplus
}
#endif

#endif  // RMW_HDDS__FFI_H_
