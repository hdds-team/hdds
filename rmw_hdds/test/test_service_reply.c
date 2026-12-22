// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

/* A service reply far larger than one datagram, through the rmw ABI only: the
 * client sends a request with rmw_send_request, the server takes it with
 * rmw_take_request and answers with rmw_send_response, the client takes the
 * answer with rmw_take_response. The 64 KiB payload is compared byte for
 * byte, and the reply carries the request's sequence number. Server and
 * client are two nodes of one context, so the reply travels the local leg. */

#include <execinfo.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <rcl_interfaces/msg/parameter_type.h>
#include <rcl_interfaces/msg/parameter_value.h>
#include <rcl_interfaces/srv/detail/get_parameters__functions.h>
#include <rcl_interfaces/srv/detail/get_parameters__rosidl_typesupport_introspection_c.h>
#include <rcutils/allocator.h>
#include <rcutils/strdup.h>
#include <rmw/init.h>
#include <rmw/init_options.h>
#include <rmw/error_handling.h>
#include <rmw/qos_profiles.h>
#include <rmw/rmw.h>
#include <rmw/types.h>
#include <rosidl_runtime_c/primitives_sequence_functions.h>
#include <rosidl_runtime_c/string_functions.h>

#define CHECK(cond, message)                                                  \
  do {                                                                        \
    if (!(cond)) {                                                            \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (message));     \
      failures++;                                                             \
    }                                                                         \
  } while (0)

static int failures = 0;

/* The teardown of a finished test has nobody left to report to. */
static void ignore_result(rmw_ret_t ret)
{
  (void)ret;
}

#define WATCHDOG_SECONDS 120
#define REPLY_BYTES 65536u

static void on_fault(int sig)
{
  void * frames[32];
  int depth = backtrace(frames, 32);
  backtrace_symbols_fd(frames, depth, STDERR_FILENO);
  signal(sig, SIG_DFL);
  raise(sig);
}

static void on_watchdog(int sig)
{
  (void)sig;
  static const char message[] = "FAIL: the test did not finish\n";
  ssize_t written = write(STDERR_FILENO, message, sizeof(message) - 1);
  (void)written;
  _exit(2);
}

static void sleep_ms(long ms)
{
  struct timespec delay = {ms / 1000, (ms % 1000) * 1000000L};
  nanosleep(&delay, NULL);
}

static uint8_t pattern_byte(size_t index)
{
  return (uint8_t)((index * 131u + 7u) & 0xFFu);
}

static const rosidl_service_type_support_t * service_type_support(void)
{
  return ROSIDL_TYPESUPPORT_INTERFACE__SERVICE_SYMBOL_NAME(
    rosidl_typesupport_introspection_c, rcl_interfaces, srv, GetParameters)();
}

/* Waits on one service or client until the entry stays in the array. */
static bool wait_ready_service(rmw_wait_set_t * ws, rmw_service_t * service, int64_t seconds)
{
  void * entries[1] = {service->data};
  rmw_services_t services = {1, entries};
  const rmw_time_t timeout = {(uint64_t)seconds, 0};
  if (rmw_wait(NULL, NULL, &services, NULL, NULL, ws, &timeout) != RMW_RET_OK) {
    return false;
  }
  return entries[0] != NULL;
}

static bool wait_ready_client(rmw_wait_set_t * ws, rmw_client_t * client, int64_t seconds)
{
  void * entries[1] = {client->data};
  rmw_clients_t clients = {1, entries};
  const rmw_time_t timeout = {(uint64_t)seconds, 0};
  if (rmw_wait(NULL, NULL, NULL, &clients, NULL, ws, &timeout) != RMW_RET_OK) {
    return false;
  }
  return entries[0] != NULL;
}

int main(void)
{
  signal(SIGSEGV, on_fault);
  signal(SIGALRM, on_watchdog);
  alarm(WATCHDOG_SECONDS);

  rcutils_allocator_t allocator = rcutils_get_default_allocator();
  rmw_init_options_t options = rmw_get_zero_initialized_init_options();
  rmw_context_t context = rmw_get_zero_initialized_context();
  if (rmw_init_options_init(&options, allocator) != RMW_RET_OK) {
    fprintf(stderr, "FAIL: init options\n");
    return 1;
  }
  options.domain_id = 150u + ((size_t)getpid() % 60u);
  options.enclave = rcutils_strdup("/", allocator);
  if (rmw_init(&options, &context) != RMW_RET_OK) {
    fprintf(stderr, "FAIL: rmw_init\n");
    return 1;
  }

  rmw_node_t * server_node = rmw_create_node(&context, "reply_server", "/");
  rmw_node_t * client_node = rmw_create_node(&context, "reply_client", "/");
  rmw_wait_set_t * server_ws = rmw_create_wait_set(&context, 0);
  rmw_wait_set_t * client_ws = rmw_create_wait_set(&context, 0);
  if (server_node == NULL || client_node == NULL || server_ws == NULL || client_ws == NULL) {
    fprintf(stderr, "FAIL: nodes or wait sets\n");
    return 1;
  }

  const rosidl_service_type_support_t * type_support = service_type_support();
  rmw_service_t * server = rmw_create_service(
    server_node, type_support, "/s4b_big_reply", &rmw_qos_profile_services_default);
  rmw_client_t * client = rmw_create_client(
    client_node, type_support, "/s4b_big_reply", &rmw_qos_profile_services_default);
  if (server == NULL || client == NULL) {
    fprintf(
      stderr, "FAIL: service or client creation (server %p, client %p): %s\n",
      (void *)server, (void *)client, rmw_get_error_string().str);
    return 1;
  }

  bool available = false;
  for (int i = 0; i < 200 && !available; ++i) {
    if (rmw_service_server_is_available(client_node, client, &available) != RMW_RET_OK) {
      break;
    }
    if (!available) {
      sleep_ms(50);
    }
  }
  CHECK(available, "the client sees the server");

  /* Request: one parameter name. */
  rcl_interfaces__srv__GetParameters_Request request;
  CHECK(rcl_interfaces__srv__GetParameters_Request__init(&request), "request init");
  CHECK(rosidl_runtime_c__String__Sequence__init(&request.names, 1), "request names init");
  CHECK(rosidl_runtime_c__String__assign(&request.names.data[0], "blob"), "request name");

  int64_t sequence = 0;
  CHECK(rmw_send_request(client, &request, &sequence) == RMW_RET_OK, "rmw_send_request");

  /* Server side: take the request, answer with 64 KiB. */
  CHECK(wait_ready_service(server_ws, server, 10), "the server wakes on the request");
  rcl_interfaces__srv__GetParameters_Request taken_request;
  CHECK(rcl_interfaces__srv__GetParameters_Request__init(&taken_request), "taken request init");
  rmw_service_info_t request_info;
  memset(&request_info, 0, sizeof(request_info));
  bool taken = false;
  CHECK(
    rmw_take_request(server, &request_info, &taken_request, &taken) == RMW_RET_OK && taken,
    "rmw_take_request returns the request");
  CHECK(
    taken_request.names.size == 1 &&
    strcmp(taken_request.names.data[0].data, "blob") == 0,
    "the request body arrives intact");
  CHECK(
    request_info.request_id.sequence_number == sequence,
    "the request carries the sequence number the client was given");

  rcl_interfaces__srv__GetParameters_Response reply;
  CHECK(rcl_interfaces__srv__GetParameters_Response__init(&reply), "reply init");
  CHECK(rcl_interfaces__msg__ParameterValue__Sequence__init(&reply.values, 1), "reply values init");
  CHECK(
    rosidl_runtime_c__octet__Sequence__init(&reply.values.data[0].byte_array_value, REPLY_BYTES),
    "reply blob init");
  reply.values.data[0].type = rcl_interfaces__msg__ParameterType__PARAMETER_BYTE_ARRAY;
  for (size_t i = 0; i < REPLY_BYTES; ++i) {
    reply.values.data[0].byte_array_value.data[i] = pattern_byte(i);
  }
  CHECK(
    rmw_send_response(server, &request_info.request_id, &reply) == RMW_RET_OK,
    "rmw_send_response of 64 KiB");

  /* Client side: take the reply and compare it byte for byte. */
  CHECK(wait_ready_client(client_ws, client, 20), "the client wakes on the reply");
  rcl_interfaces__srv__GetParameters_Response answer;
  CHECK(rcl_interfaces__srv__GetParameters_Response__init(&answer), "answer init");
  rmw_service_info_t answer_info;
  memset(&answer_info, 0, sizeof(answer_info));
  taken = false;
  CHECK(
    rmw_take_response(client, &answer_info, &answer, &taken) == RMW_RET_OK && taken,
    "rmw_take_response returns the reply");
  CHECK(
    answer_info.request_id.sequence_number == sequence,
    "the reply carries the request's sequence number");
  CHECK(answer.values.size == 1, "the reply holds one value");
  if (answer.values.size == 1) {
    const rosidl_runtime_c__octet__Sequence * blob = &answer.values.data[0].byte_array_value;
    CHECK(blob->size == REPLY_BYTES, "the reply blob has the 64 KiB length");
    if (blob->size == REPLY_BYTES) {
      size_t first_difference = REPLY_BYTES;
      for (size_t i = 0; i < REPLY_BYTES; ++i) {
        if (blob->data[i] != pattern_byte(i)) {
          first_difference = i;
          break;
        }
      }
      if (first_difference != REPLY_BYTES) {
        fprintf(stderr, "first differing byte at offset %zu\n", first_difference);
      }
      CHECK(first_difference == REPLY_BYTES, "the 64 KiB reply matches byte for byte");
    }
  }

  rcl_interfaces__srv__GetParameters_Response__fini(&answer);
  rcl_interfaces__srv__GetParameters_Response__fini(&reply);
  rcl_interfaces__srv__GetParameters_Request__fini(&taken_request);
  rcl_interfaces__srv__GetParameters_Request__fini(&request);

  ignore_result(rmw_destroy_client(client_node, client));
  ignore_result(rmw_destroy_service(server_node, server));
  ignore_result(rmw_destroy_wait_set(client_ws));
  ignore_result(rmw_destroy_wait_set(server_ws));
  ignore_result(rmw_destroy_node(client_node));
  ignore_result(rmw_destroy_node(server_node));
  ignore_result(rmw_shutdown(&context));
  ignore_result(rmw_context_fini(&context));
  ignore_result(rmw_init_options_fini(&options));

  if (failures == 0) {
    printf("service reply pin: all checks passed\n");
    return 0;
  }
  fprintf(stderr, "service reply pin: %d check(s) failed\n", failures);
  return 1;
}
