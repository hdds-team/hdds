// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

/* A deserializer that reports HDDS_UNSUPPORTED for one sample must not end the
 * take: a walker reports it for a value beyond its bound, which any remote peer
 * can send, and the caller's spin would end with the error. The failing sample
 * is dropped and the next one is returned.
 *
 * The deserializer entry points are defined here and forward to the library's,
 * except for the first sample under test, which reports HDDS_UNSUPPORTED the
 * way a walker does for an out-of-bound value. */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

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
#include <rosidl_runtime_c/string_functions.h>
#include <rosidl_runtime_c/primitives_sequence_functions.h>

#define HDDS_UNSUPPORTED_STATUS 41
#define WATCHDOG_SECONDS 60

#define CHECK(cond, message)                                                  \
  do {                                                                        \
    if (!(cond)) {                                                            \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (message));     \
      failures++;                                                             \
    }                                                                         \
  } while (0)

static int failures = 0;
/* Number of deserialize calls still to fail with HDDS_UNSUPPORTED. */
static atomic_int fail_calls;
static atomic_int deserialize_calls;

/* The status a walker gives for one sample, and the half-filled message it may
 * leave behind. */
static int fail_this_sample(void * ros_message)
{
  atomic_fetch_add(&deserialize_calls, 1);
  if (atomic_load(&fail_calls) <= 0) {
    return 0;
  }
  atomic_fetch_sub(&fail_calls, 1);
  rcl_interfaces__srv__GetParameters_Request * partial = ros_message;
  (void)rosidl_runtime_c__String__Sequence__init(&partial->names, 3);
  return HDDS_UNSUPPORTED_STATUS;
}

/* A type registered for dynamic decoding takes the second entry point, any
 * other the first: both are forwarded to the library's. */
int hdds_rmw_deserialize_ros_message(
  const void * type_support, const uint8_t * data, size_t len, void * ros_message)
{
  static int (* real)(const void *, const uint8_t *, size_t, void *);
  if (real == NULL) {
    void * symbol = dlsym(RTLD_NEXT, "hdds_rmw_deserialize_ros_message");
    memcpy(&real, &symbol, sizeof(real));
    if (real == NULL) {
      fprintf(stderr, "FAIL: the library's deserializer was not found\n");
      _exit(2);
    }
  }
  const int failure = fail_this_sample(ros_message);
  return failure != 0 ? failure : real(type_support, data, len, ros_message);
}

int hdds_rmw_deserialize_dynamic(
  const char * type_name, const uint8_t * data, uintptr_t len, void * ros_message)
{
  static int (* real)(const char *, const uint8_t *, uintptr_t, void *);
  if (real == NULL) {
    void * symbol = dlsym(RTLD_NEXT, "hdds_rmw_deserialize_dynamic");
    memcpy(&real, &symbol, sizeof(real));
    if (real == NULL) {
      fprintf(stderr, "FAIL: the library's dynamic deserializer was not found\n");
      _exit(2);
    }
  }
  const int failure = fail_this_sample(ros_message);
  return failure != 0 ? failure : real(type_name, data, len, ros_message);
}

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

static void ignore_result(rmw_ret_t ret)
{
  (void)ret;
}

static void sleep_ms(long ms)
{
  struct timespec delay = {ms / 1000, (ms % 1000) * 1000000L};
  nanosleep(&delay, NULL);
}

static const rosidl_service_type_support_t * service_type_support(void)
{
  return ROSIDL_TYPESUPPORT_INTERFACE__SERVICE_SYMBOL_NAME(
    rosidl_typesupport_introspection_c, rcl_interfaces, srv, GetParameters)();
}

static int64_t send_named_request(rmw_client_t * client, const char * name)
{
  rcl_interfaces__srv__GetParameters_Request request;
  CHECK(rcl_interfaces__srv__GetParameters_Request__init(&request), "request init");
  CHECK(rosidl_runtime_c__String__Sequence__init(&request.names, 1), "request names init");
  CHECK(rosidl_runtime_c__String__assign(&request.names.data[0], name), "request name");
  int64_t sequence = 0;
  CHECK(rmw_send_request(client, &request, &sequence) == RMW_RET_OK, "rmw_send_request");
  rcl_interfaces__srv__GetParameters_Request__fini(&request);
  return sequence;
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

  rmw_node_t * server_node = rmw_create_node(&context, "unsupported_server", "/");
  rmw_node_t * client_node = rmw_create_node(&context, "unsupported_client", "/");
  if (server_node == NULL || client_node == NULL) {
    fprintf(stderr, "FAIL: nodes\n");
    return 1;
  }
  const rosidl_service_type_support_t * type_support = service_type_support();
  rmw_service_t * server = rmw_create_service(
    server_node, type_support, "/unsupported_take", &rmw_qos_profile_services_default);
  rmw_client_t * client = rmw_create_client(
    client_node, type_support, "/unsupported_take", &rmw_qos_profile_services_default);
  if (server == NULL || client == NULL) {
    fprintf(stderr, "FAIL: service or client creation: %s\n", rmw_get_error_string().str);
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

  const int64_t first = send_named_request(client, "first");
  const int64_t second = send_named_request(client, "second");
  CHECK(first != second, "the two requests have their own sequence numbers");
  sleep_ms(500);

  /* The deserializer reports HDDS_UNSUPPORTED for the first request. */
  atomic_store(&fail_calls, 1);
  rcl_interfaces__srv__GetParameters_Request taken_request;
  CHECK(rcl_interfaces__srv__GetParameters_Request__init(&taken_request), "taken request init");
  rmw_service_info_t info;
  memset(&info, 0, sizeof(info));
  bool taken = false;
  const rmw_ret_t ret = rmw_take_request(server, &info, &taken_request, &taken);
  CHECK(
    ret == RMW_RET_OK,
    "rmw_take_request does not fail because one sample did not deserialize");
  CHECK(atomic_load(&deserialize_calls) >= 1, "the deserializer under test was reached");
  CHECK(taken, "the next request is returned");
  CHECK(
    taken_request.names.size == 1 && strcmp(taken_request.names.data[0].data, "second") == 0,
    "the request returned is the second one, in a clean message");
  CHECK(
    info.request_id.sequence_number == second,
    "the request carries the second request's sequence number");
  rcl_interfaces__srv__GetParameters_Request__fini(&taken_request);

  ignore_result(rmw_destroy_client(client_node, client));
  ignore_result(rmw_destroy_service(server_node, server));
  ignore_result(rmw_destroy_node(client_node));
  ignore_result(rmw_destroy_node(server_node));
  ignore_result(rmw_shutdown(&context));
  ignore_result(rmw_context_fini(&context));
  ignore_result(rmw_init_options_fini(&options));

  if (failures == 0) {
    printf("service take unsupported pin: all checks passed\n");
    return 0;
  }
  fprintf(stderr, "service take unsupported pin: %d check(s) failed\n", failures);
  return 1;
}
