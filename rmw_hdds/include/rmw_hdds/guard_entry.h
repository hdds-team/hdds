// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

#ifndef RMW_HDDS__GUARD_ENTRY_H_
#define RMW_HDDS__GUARD_ENTRY_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct HddsGuardCondition;

/* The implementation of an rmw guard condition. rmw_create_guard_condition
 * stores a pointer to this struct in rmw_guard_condition_t.data. */
typedef struct rmw_hdds_guard_condition_impl {
    uint32_t magic;
    const struct HddsGuardCondition* handle;
} rmw_hdds_guard_condition_impl_t;

#define RMW_HDDS_GUARD_MAGIC 0x48444453u

/* Native handle of a guard condition entry of rmw_wait. The middleware layer
 * stores rmw_guard_condition_t.data in the wait set, not the
 * rmw_guard_condition_t itself, so the entry is the implementation struct.
 * Any pointer that is not one of those yields NULL. */
static inline const struct HddsGuardCondition*
rmw_hdds_guard_handle_from_entry(const void* entry)
{
    if (entry == NULL) {
        return NULL;
    }
    const rmw_hdds_guard_condition_impl_t* impl =
        (const rmw_hdds_guard_condition_impl_t*)entry;
    if (impl->magic != RMW_HDDS_GUARD_MAGIC) {
        return NULL;
    }
    return impl->handle;
}

#ifdef __cplusplus
}
#endif

#endif  // RMW_HDDS__GUARD_ENTRY_H_
