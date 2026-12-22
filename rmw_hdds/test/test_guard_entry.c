// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

/* The real rmw_wait, with guard condition entries shaped the way rcl passes
 * them (the data pointer of each rmw guard condition): a user guard and the
 * node graph guard.
 *
 *  - a woken entry stays in the array, every other entry is NULL;
 *  - the graph guard is an ordinary guard: reported when listed and woken,
 *    neither woken by nor consumed by a wait that does not list it;
 *  - a guard listed twice is consumed once, a guard that was not woken is not
 *    consumed;
 *  - a wait without timeout wakes on a raise from another thread (an external
 *    alarm bounds the whole test, so a lost wake fails instead of hanging).
 *
 * hdds_guard_condition_take_trigger is defined here and forwards to the
 * library's: every consume done by rmw_wait goes through it and is counted. */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <pthread.h>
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

#include <rcutils/allocator.h>
#include <rcutils/strdup.h>
#include <rmw/init.h>
#include <rmw/init_options.h>
#include <rmw/rmw.h>
#include <rmw/types.h>

#include "hdds.h"  // NOLINT(build/include_subdir)
#include "rmw_hdds/guard_entry.h"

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

/* Bounds the whole test from outside the code under test. */
#define WATCHDOG_SECONDS 90
/* The raise happens this long after the wait starts. */
static const long RAISE_AFTER_NS = 200L * 1000L * 1000L;
/* A wake well inside this is the property under test. */
static const double MAX_WAKE_SECONDS = 1.5;
/* A wait that must not wake early runs this long. */
static const long QUIET_WAIT_NS = 400L * 1000L * 1000L;

static atomic_int take_calls;

bool hdds_guard_condition_take_trigger(const struct HddsGuardCondition * guard)
{
  static bool (* real)(const struct HddsGuardCondition *);
  if (real == NULL) {
    void * symbol = dlsym(RTLD_NEXT, "hdds_guard_condition_take_trigger");
    memcpy(&real, &symbol, sizeof(real));
    if (real == NULL) {
      fprintf(stderr, "FAIL: the library's take_trigger was not found\n");
      _exit(2);
    }
  }
  atomic_fetch_add(&take_calls, 1);
  return real(guard);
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
  static const char message[] = "FAIL: the test did not finish: a wait never woke\n";
  ssize_t written = write(STDERR_FILENO, message, sizeof(message) - 1);
  (void)written;
  _exit(2);
}

static double seconds_since(const struct timespec * start)
{
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (double)(now.tv_sec - start->tv_sec) +
         (double)(now.tv_nsec - start->tv_nsec) / 1e9;
}

struct raise_args
{
  const struct HddsGuardCondition * guard;
};

static void * raise_after_delay(void * arg)
{
  struct raise_args * args = (struct raise_args *)arg;
  struct timespec delay = {0, RAISE_AFTER_NS};
  nanosleep(&delay, NULL);
  hdds_guard_condition_set_trigger(args->guard, true);
  return NULL;
}

struct fixture
{
  rmw_init_options_t options;
  rmw_context_t context;
  rmw_node_t * node;
  rmw_wait_set_t * wait_set;
  rmw_guard_condition_t * user;
  rmw_guard_condition_t * other;
  const rmw_guard_condition_t * graph;
  const struct HddsGuardCondition * user_native;
  const struct HddsGuardCondition * other_native;
  const struct HddsGuardCondition * graph_native;
};

static bool fixture_open(struct fixture * f)
{
  rcutils_allocator_t allocator = rcutils_get_default_allocator();
  f->options = rmw_get_zero_initialized_init_options();
  f->context = rmw_get_zero_initialized_context();
  if (rmw_init_options_init(&f->options, allocator) != RMW_RET_OK) {
    return false;
  }
  f->options.domain_id = 150u + ((size_t)getpid() % 60u);
  f->options.enclave = rcutils_strdup("/", allocator);
  if (rmw_init(&f->options, &f->context) != RMW_RET_OK) {
    return false;
  }
  f->node = rmw_create_node(&f->context, "guard_entry_pin", "/");
  f->wait_set = rmw_create_wait_set(&f->context, 0);
  f->user = rmw_create_guard_condition(&f->context);
  f->other = rmw_create_guard_condition(&f->context);
  if (f->node == NULL || f->wait_set == NULL || f->user == NULL || f->other == NULL) {
    return false;
  }
  f->graph = rmw_node_get_graph_guard_condition(f->node);
  if (f->graph == NULL) {
    return false;
  }
  f->user_native = rmw_hdds_guard_handle_from_entry(f->user->data);
  f->other_native = rmw_hdds_guard_handle_from_entry(f->other->data);
  f->graph_native = rmw_hdds_guard_handle_from_entry(f->graph->data);
  return f->user_native != NULL && f->other_native != NULL && f->graph_native != NULL;
}

/* Clears every trigger a previous step may have left. */
static void quiet(struct fixture * f)
{
  (void)hdds_guard_condition_take_trigger(f->user_native);
  (void)hdds_guard_condition_take_trigger(f->other_native);
  (void)hdds_guard_condition_take_trigger(f->graph_native);
}

static void fixture_close(struct fixture * f)
{
  ignore_result(rmw_destroy_wait_set(f->wait_set));
  ignore_result(rmw_destroy_guard_condition(f->user));
  ignore_result(rmw_destroy_guard_condition(f->other));
  ignore_result(rmw_destroy_node(f->node));
  ignore_result(rmw_shutdown(&f->context));
  ignore_result(rmw_context_fini(&f->context));
  ignore_result(rmw_init_options_fini(&f->options));
}

/* One rmw_wait over the given guard entries; returns the wait's duration. */
static double wait_guards(
  struct fixture * f, void ** entries, size_t count, const rmw_time_t * timeout,
  rmw_ret_t * result)
{
  rmw_guard_conditions_t guards = {count, entries};
  struct timespec start;
  clock_gettime(CLOCK_MONOTONIC, &start);
  *result = rmw_wait(NULL, &guards, NULL, NULL, NULL, f->wait_set, timeout);
  return seconds_since(&start);
}

static void case_only_the_user_guard_is_raised(struct fixture * f)
{
  quiet(f);
  void * entries[2] = {f->user->data, f->graph->data};
  CHECK(rmw_trigger_guard_condition(f->user) == RMW_RET_OK, "user raised: the trigger is set");
  const rmw_time_t timeout = {2, 0};
  rmw_ret_t result;
  atomic_store(&take_calls, 0);
  (void)wait_guards(f, entries, 2, &timeout, &result);
  CHECK(result == RMW_RET_OK, "user raised: the wait returns OK");
  CHECK(entries[0] == f->user->data, "user raised: the user entry is kept");
  CHECK(entries[1] == NULL, "user raised: the idle graph entry is NULL");
  CHECK(atomic_load(&take_calls) == 1, "user raised: one consume, for the woken guard only");
  CHECK(!hdds_guard_condition_get_trigger(f->user_native), "user raised: the trigger is consumed");
}

static void case_only_the_graph_guard_is_raised_without_timeout(struct fixture * f)
{
  quiet(f);
  void * entries[2] = {f->user->data, f->graph->data};
  struct raise_args raise = {f->graph_native};
  pthread_t raiser;
  CHECK(pthread_create(&raiser, NULL, raise_after_delay, &raise) == 0, "raiser started");
  rmw_ret_t result;
  atomic_store(&take_calls, 0);
  double elapsed = wait_guards(f, entries, 2, NULL, &result);
  pthread_join(raiser, NULL);
  CHECK(result == RMW_RET_OK, "graph raised: the wait returns OK");
  CHECK(elapsed < MAX_WAKE_SECONDS, "graph raised: the untimed wait wakes on the raise");
  CHECK(entries[1] == f->graph->data, "graph raised: the graph entry is kept");
  CHECK(entries[0] == NULL, "graph raised: the idle user entry is NULL");
  CHECK(atomic_load(&take_calls) == 1, "graph raised: one consume");
  CHECK(
    !hdds_guard_condition_get_trigger(f->graph_native),
    "graph raised: the reported trigger is consumed");
}

static void case_both_guards_are_raised(struct fixture * f)
{
  quiet(f);
  void * entries[2] = {f->user->data, f->graph->data};
  hdds_guard_condition_set_trigger(f->user_native, true);
  hdds_guard_condition_set_trigger(f->graph_native, true);
  const rmw_time_t timeout = {2, 0};
  rmw_ret_t result;
  atomic_store(&take_calls, 0);
  (void)wait_guards(f, entries, 2, &timeout, &result);
  CHECK(entries[0] == f->user->data, "both raised: the user entry is kept");
  CHECK(entries[1] == f->graph->data, "both raised: the graph entry is kept");
  CHECK(atomic_load(&take_calls) == 2, "both raised: one consume per distinct guard");
}

static void case_an_unlisted_graph_guard_is_not_attached_nor_consumed(struct fixture * f)
{
  quiet(f);
  void * entries[1] = {f->user->data};
  hdds_guard_condition_set_trigger(f->graph_native, true);
  const rmw_time_t timeout = {0, QUIET_WAIT_NS};
  rmw_ret_t result;
  atomic_store(&take_calls, 0);
  double elapsed = wait_guards(f, entries, 1, &timeout, &result);
  CHECK(entries[0] == NULL, "graph unlisted: the idle user entry is NULL");
  CHECK(
    elapsed >= (double)QUIET_WAIT_NS / 1e9 * 0.8,
    "graph unlisted: a graph event does not end a wait that did not list the graph guard");
  CHECK(atomic_load(&take_calls) == 0, "graph unlisted: nothing is consumed");
  CHECK(
    hdds_guard_condition_get_trigger(f->graph_native),
    "graph unlisted: the graph trigger is left for the wait that lists it");

  /* The wait that does list it still sees the raise. */
  void * listed[1] = {f->graph->data};
  const rmw_time_t two_seconds = {2, 0};
  (void)wait_guards(f, listed, 1, &two_seconds, &result);
  CHECK(listed[0] == f->graph->data, "graph unlisted: a later wait that lists it reports it");
}

static void case_a_guard_listed_twice_is_consumed_once(struct fixture * f)
{
  quiet(f);
  void * twice[2] = {f->user->data, f->user->data};
  hdds_guard_condition_set_trigger(f->user_native, true);
  const rmw_time_t timeout = {2, 0};
  rmw_ret_t result;
  atomic_store(&take_calls, 0);
  (void)wait_guards(f, twice, 2, &timeout, &result);
  CHECK(result == RMW_RET_OK, "user twice: the wait returns OK");
  CHECK(twice[0] == f->user->data && twice[1] == f->user->data, "user twice: both entries kept");
  CHECK(atomic_load(&take_calls) == 1, "user twice: one consume for one distinct guard");

  quiet(f);
  void * graph_twice[2] = {f->graph->data, f->graph->data};
  hdds_guard_condition_set_trigger(f->graph_native, true);
  atomic_store(&take_calls, 0);
  (void)wait_guards(f, graph_twice, 2, &timeout, &result);
  CHECK(
    graph_twice[0] == f->graph->data && graph_twice[1] == f->graph->data,
    "graph twice: both entries kept");
  CHECK(atomic_load(&take_calls) == 1, "graph twice: one consume for one distinct guard");
}

static void case_a_guard_that_was_not_woken_is_not_consumed(struct fixture * f)
{
  quiet(f);
  void * entries[2] = {f->user->data, f->other->data};
  hdds_guard_condition_set_trigger(f->user_native, true);
  const rmw_time_t timeout = {2, 0};
  rmw_ret_t result;
  atomic_store(&take_calls, 0);
  (void)wait_guards(f, entries, 2, &timeout, &result);
  CHECK(entries[0] == f->user->data, "one of two: the woken entry is kept");
  CHECK(entries[1] == NULL, "one of two: the idle entry is NULL");
  CHECK(atomic_load(&take_calls) == 1, "one of two: only the woken guard is consumed");
}

int main(void)
{
  signal(SIGSEGV, on_fault);
  signal(SIGALRM, on_watchdog);
  alarm(WATCHDOG_SECONDS);

  struct fixture f;
  if (!fixture_open(&f)) {
    fprintf(stderr, "FAIL: could not set up the rmw context and guards\n");
    return 1;
  }

  case_only_the_user_guard_is_raised(&f);
  case_only_the_graph_guard_is_raised_without_timeout(&f);
  case_both_guards_are_raised(&f);
  case_an_unlisted_graph_guard_is_not_attached_nor_consumed(&f);
  case_a_guard_listed_twice_is_consumed_once(&f);
  case_a_guard_that_was_not_woken_is_not_consumed(&f);

  fixture_close(&f);

  if (failures == 0) {
    printf("guard entry pin: all checks passed\n");
    return 0;
  }
  fprintf(stderr, "guard entry pin: %d check(s) failed\n", failures);
  return 1;
}
