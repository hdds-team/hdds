// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

#ifndef RMW_HDDS__CPP_RUNTIME_H_
#define RMW_HDDS__CPP_RUNTIME_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Registers the C++ container table with the walker. Called once from rmw_init;
// repeated calls are harmless.
void rmw_hdds_cpp_runtime_register(void);

// Runs the init_function of a C++ message on `message`. Returns false when the
// constructor threw; the caller then releases the storage and reports an error.
bool rmw_hdds_cpp_object_init(void (*init_function)(void *, int32_t), void * message, int32_t init_kind);

// Runs the fini_function (destructor) of a C++ message. Returns false when it threw.
bool rmw_hdds_cpp_object_fini(void (*fini_function)(void *), void * message);

#ifdef __cplusplus
}
#endif

#endif  // RMW_HDDS__CPP_RUNTIME_H_
