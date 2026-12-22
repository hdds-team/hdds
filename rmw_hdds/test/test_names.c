// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Unit tests for the ROS <-> DDS name mapping. Prints each failing case and
// returns the number of failures.

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rmw_hdds/names.h"

static int g_failures = 0;

static const char *
role_str(rmw_hdds_name_role_t r)
{
  switch (r) {
    case RMW_HDDS_NAME_ROLE_TOPIC: return "TOPIC";
    case RMW_HDDS_NAME_ROLE_SERVICE_REQUEST: return "REQUEST";
    case RMW_HDDS_NAME_ROLE_SERVICE_REPLY: return "REPLY";
    default: return "?";
  }
}

static const char *
status_str(rmw_hdds_name_status_t s)
{
  switch (s) {
    case RMW_HDDS_NAME_OK: return "OK";
    case RMW_HDDS_NAME_INVALID: return "INVALID";
    case RMW_HDDS_NAME_NOT_ROS: return "NOT_ROS";
    case RMW_HDDS_NAME_TOO_LONG: return "TOO_LONG";
    case RMW_HDDS_NAME_NO_MEMORY: return "NO_MEMORY";
    default: return "?";
  }
}

static const char *
show(const char * s)
{
  return s != NULL ? s : "(null)";
}

typedef struct
{
  const char * ros;
  rmw_hdds_name_role_t role;
  bool avoid;
  const char * dds;
} mangle_case_t;

static void
check_mangle(const mangle_case_t * c)
{
  char buf[128];
  size_t needed = 0;
  rmw_hdds_name_status_t st =
    rmw_hdds_dds_name_from_ros(c->role, c->ros, c->avoid, buf, sizeof(buf), &needed);
  if (st != RMW_HDDS_NAME_OK || strcmp(buf, c->dds) != 0) {
    printf("FAIL mangle(%s, %s, avoid=%d): got %s \"%s\", want \"%s\"\n",
      role_str(c->role), show(c->ros), (int)c->avoid, status_str(st),
      st == RMW_HDDS_NAME_OK ? buf : "", c->dds);
    g_failures++;
  }
}

static void
check_invalid(const char * ros, rmw_hdds_name_role_t role)
{
  char buf[128];
  rmw_hdds_name_status_t st =
    rmw_hdds_dds_name_from_ros(role, ros, false, buf, sizeof(buf), NULL);
  if (st != RMW_HDDS_NAME_INVALID) {
    printf("FAIL reject(%s, %s, avoid=0): got %s, want INVALID\n",
      role_str(role), show(ros), status_str(st));
    g_failures++;
  }
}

static void
check_demangle(const char * dds, rmw_hdds_name_role_t want_role, const char * want_ros)
{
  char buf[128];
  rmw_hdds_name_role_t role = RMW_HDDS_NAME_ROLE_TOPIC;
  rmw_hdds_name_status_t st = rmw_hdds_ros_name_from_dds(dds, &role, buf, sizeof(buf), NULL);
  if (st != RMW_HDDS_NAME_OK || role != want_role || strcmp(buf, want_ros) != 0) {
    printf("FAIL demangle(%s): got %s %s \"%s\", want OK %s \"%s\"\n",
      show(dds), status_str(st), role_str(role), st == RMW_HDDS_NAME_OK ? buf : "",
      role_str(want_role), want_ros);
    g_failures++;
  }
}

static void
check_not_ros(const char * dds)
{
  char buf[128];
  rmw_hdds_name_role_t role = RMW_HDDS_NAME_ROLE_TOPIC;
  rmw_hdds_name_status_t st = rmw_hdds_ros_name_from_dds(dds, &role, buf, sizeof(buf), NULL);
  if (st != RMW_HDDS_NAME_NOT_ROS) {
    printf("FAIL demangle(%s): got %s, want NOT_ROS\n", show(dds), status_str(st));
    g_failures++;
  }
}

static void *
test_alloc(size_t size, void * state)
{
  (void)state;
  return malloc(size);
}

static void *
failing_alloc(size_t size, void * state)
{
  (void)size;
  (void)state;
  return NULL;
}

int
main(void)
{
  static const mangle_case_t mangle_cases[] = {
    {"/chatter", RMW_HDDS_NAME_ROLE_TOPIC, false, "rt/chatter"},
    {"/xrmw_renamed", RMW_HDDS_NAME_ROLE_TOPIC, false, "rt/xrmw_renamed"},
    {"/a/b", RMW_HDDS_NAME_ROLE_TOPIC, false, "rt/a/b"},
    {"/add_two_ints", RMW_HDDS_NAME_ROLE_SERVICE_REQUEST, false, "rq/add_two_intsRequest"},
    {"/add_two_ints", RMW_HDDS_NAME_ROLE_SERVICE_REPLY, false, "rr/add_two_intsReply"},
    {"/ns/add_two_ints", RMW_HDDS_NAME_ROLE_SERVICE_REQUEST, false,
      "rq/ns/add_two_intsRequest"},
    {"/chatter", RMW_HDDS_NAME_ROLE_TOPIC, true, "/chatter"},
    {"/add_two_ints", RMW_HDDS_NAME_ROLE_SERVICE_REQUEST, true, "/add_two_intsRequest"},
    {"/add_two_ints", RMW_HDDS_NAME_ROLE_SERVICE_REPLY, true, "/add_two_intsReply"},
    {"chatter", RMW_HDDS_NAME_ROLE_TOPIC, true, "chatter"},
  };
  const size_t n_mangle = sizeof(mangle_cases) / sizeof(mangle_cases[0]);
  for (size_t i = 0; i < n_mangle; i++) {
    check_mangle(&mangle_cases[i]);
  }

  static const char * const bad[] = {"chatter", "", NULL, "/"};
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    check_invalid(bad[i], RMW_HDDS_NAME_ROLE_TOPIC);
    check_invalid(bad[i], RMW_HDDS_NAME_ROLE_SERVICE_REQUEST);
    check_invalid(bad[i], RMW_HDDS_NAME_ROLE_SERVICE_REPLY);
  }
  // With the avoid flag only NULL and the empty string are invalid.
  {
    char buf[16];
    if (rmw_hdds_dds_name_from_ros(RMW_HDDS_NAME_ROLE_TOPIC, NULL, true, buf, sizeof(buf),
      NULL) != RMW_HDDS_NAME_INVALID ||
      rmw_hdds_dds_name_from_ros(RMW_HDDS_NAME_ROLE_TOPIC, "", true, buf, sizeof(buf),
      NULL) != RMW_HDDS_NAME_INVALID)
    {
      printf("FAIL avoid=1 with NULL or empty name must be INVALID\n");
      g_failures++;
    }
  }

  check_demangle("rt/chatter", RMW_HDDS_NAME_ROLE_TOPIC, "/chatter");
  check_demangle("rq/add_two_intsRequest", RMW_HDDS_NAME_ROLE_SERVICE_REQUEST,
    "/add_two_ints");
  check_demangle("rr/add_two_intsReply", RMW_HDDS_NAME_ROLE_SERVICE_REPLY, "/add_two_ints");
  check_demangle("rq/ns/add_two_intsRequest", RMW_HDDS_NAME_ROLE_SERVICE_REQUEST,
    "/ns/add_two_ints");

  static const char * const not_ros[] = {
    "telemetry", "/rt/x", "rq/add_two_ints", "rt/", "rq/Request", "rq/", "rt_chatter", NULL,
    "rr/add_two_ints", "rr/Reply", "rq/add_two_intsReply", "rr/add_two_intsRequest", "", "rt",
  };
  for (size_t i = 0; i < sizeof(not_ros) / sizeof(not_ros[0]); i++) {
    check_not_ros(not_ros[i]);
  }

  // Round trip for every avoid=false case.
  for (size_t i = 0; i < n_mangle; i++) {
    if (mangle_cases[i].avoid) {
      continue;
    }
    char dds[128];
    char ros[128];
    rmw_hdds_name_role_t role = RMW_HDDS_NAME_ROLE_TOPIC;
    rmw_hdds_name_status_t st = rmw_hdds_dds_name_from_ros(
      mangle_cases[i].role, mangle_cases[i].ros, false, dds, sizeof(dds), NULL);
    if (st == RMW_HDDS_NAME_OK) {
      st = rmw_hdds_ros_name_from_dds(dds, &role, ros, sizeof(ros), NULL);
    }
    if (st != RMW_HDDS_NAME_OK || role != mangle_cases[i].role ||
      strcmp(ros, mangle_cases[i].ros) != 0)
    {
      printf("FAIL round trip (%s, %s): got %s %s \"%s\"\n",
        role_str(mangle_cases[i].role), mangle_cases[i].ros, status_str(st),
        role_str(role), st == RMW_HDDS_NAME_OK ? ros : "");
      g_failures++;
    }
  }

  // Names produced with the avoid flag are not reversed.
  {
    char dds[128];
    char ros[128];
    rmw_hdds_name_role_t role = RMW_HDDS_NAME_ROLE_TOPIC;
    rmw_hdds_name_status_t st = rmw_hdds_dds_name_from_ros(
      RMW_HDDS_NAME_ROLE_TOPIC, "/chatter", true, dds, sizeof(dds), NULL);
    if (st != RMW_HDDS_NAME_OK ||
      rmw_hdds_ros_name_from_dds(dds, &role, ros, sizeof(ros), NULL) !=
      RMW_HDDS_NAME_NOT_ROS)
    {
      printf("FAIL avoid name \"%s\" must demangle to NOT_ROS\n", dds);
      g_failures++;
    }
  }

  // Buffer too small.
  {
    char small[4];
    size_t needed = 0;
    rmw_hdds_name_status_t st = rmw_hdds_dds_name_from_ros(
      RMW_HDDS_NAME_ROLE_TOPIC, "/chatter", false, small, sizeof(small), &needed);
    if (st != RMW_HDDS_NAME_TOO_LONG || needed != 11) {
      printf("FAIL mangle into 4 bytes: got %s needed=%zu, want TOO_LONG 11\n",
        status_str(st), needed);
      g_failures++;
    }
    char tiny[3];
    rmw_hdds_name_role_t role;
    needed = 0;
    st = rmw_hdds_ros_name_from_dds("rt/chatter", &role, tiny, sizeof(tiny), &needed);
    if (st != RMW_HDDS_NAME_TOO_LONG || needed != 9) {
      printf("FAIL demangle into 3 bytes: got %s needed=%zu, want TOO_LONG 9\n",
        status_str(st), needed);
      g_failures++;
    }
    // Exact fit works and needed matches the length plus the NUL.
    char exact[11];
    st = rmw_hdds_dds_name_from_ros(
      RMW_HDDS_NAME_ROLE_TOPIC, "/chatter", false, exact, sizeof(exact), &needed);
    if (st != RMW_HDDS_NAME_OK || needed != 11 || strcmp(exact, "rt/chatter") != 0) {
      printf("FAIL mangle into exact buffer: got %s\n", status_str(st));
      g_failures++;
    }
  }

  // Allocating forms.
  {
    rmw_hdds_name_status_t st = RMW_HDDS_NAME_INVALID;
    char * dds = rmw_hdds_alloc_dds_name(
      RMW_HDDS_NAME_ROLE_SERVICE_REPLY, "/add_two_ints", false, test_alloc, NULL, &st);
    if (dds == NULL || st != RMW_HDDS_NAME_OK || strcmp(dds, "rr/add_two_intsReply") != 0) {
      printf("FAIL alloc_dds_name: got %s \"%s\"\n", status_str(st), show(dds));
      g_failures++;
    }
    free(dds);

    st = RMW_HDDS_NAME_OK;
    dds = rmw_hdds_alloc_dds_name(
      RMW_HDDS_NAME_ROLE_TOPIC, "chatter", false, test_alloc, NULL, &st);
    if (dds != NULL || st != RMW_HDDS_NAME_INVALID) {
      printf("FAIL alloc_dds_name(\"chatter\"): got %s \"%s\", want NULL INVALID\n",
        status_str(st), show(dds));
      g_failures++;
    }
    free(dds);

    st = RMW_HDDS_NAME_OK;
    dds = rmw_hdds_alloc_dds_name(
      RMW_HDDS_NAME_ROLE_TOPIC, "/chatter", false, failing_alloc, NULL, &st);
    if (dds != NULL || st != RMW_HDDS_NAME_NO_MEMORY) {
      printf("FAIL alloc_dds_name with failing allocator: got %s \"%s\"\n",
        status_str(st), show(dds));
      g_failures++;
    }
    free(dds);

    dds = rmw_hdds_alloc_dds_name(
      RMW_HDDS_NAME_ROLE_TOPIC, "/chatter", false, test_alloc, NULL, NULL);
    if (dds == NULL || strcmp(dds, "rt/chatter") != 0) {
      printf("FAIL alloc_dds_name without status: \"%s\"\n", show(dds));
      g_failures++;
    }
    free(dds);

    rmw_hdds_name_role_t role = RMW_HDDS_NAME_ROLE_TOPIC;
    st = RMW_HDDS_NAME_INVALID;
    char * ros = rmw_hdds_alloc_ros_name(
      "rq/ns/add_two_intsRequest", &role, test_alloc, NULL, &st);
    if (ros == NULL || st != RMW_HDDS_NAME_OK ||
      role != RMW_HDDS_NAME_ROLE_SERVICE_REQUEST || strcmp(ros, "/ns/add_two_ints") != 0)
    {
      printf("FAIL alloc_ros_name: got %s %s \"%s\"\n",
        status_str(st), role_str(role), show(ros));
      g_failures++;
    }
    free(ros);

    st = RMW_HDDS_NAME_OK;
    ros = rmw_hdds_alloc_ros_name("telemetry", &role, test_alloc, NULL, &st);
    if (ros != NULL || st != RMW_HDDS_NAME_NOT_ROS) {
      printf("FAIL alloc_ros_name(\"telemetry\"): got %s \"%s\"\n",
        status_str(st), show(ros));
      g_failures++;
    }
    free(ros);

    st = RMW_HDDS_NAME_OK;
    ros = rmw_hdds_alloc_ros_name("rt/chatter", &role, failing_alloc, NULL, &st);
    if (ros != NULL || st != RMW_HDDS_NAME_NO_MEMORY) {
      printf("FAIL alloc_ros_name with failing allocator: got %s \"%s\"\n",
        status_str(st), show(ros));
      g_failures++;
    }
    free(ros);
  }

  return g_failures;
}
