// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// C++ side of the walker's table. Every entry that can allocate or throw is a
// trampoline that catches everything and reports failure as false, so no C++
// exception ever reaches the Rust walker or the C callers.

#include <cstddef>
#include <cstdint>
#include <string>

#include "rmw_hdds/cpp_runtime.h"

#include "hdds.h"  // NOLINT(build/include_subdir)

namespace {

bool sequence_resize(const void * resize, void * field, size_t size) noexcept
{
  try {
    reinterpret_cast<void (*)(void *, size_t)>(const_cast<void *>(resize))(field, size);
    return true;
  } catch (...) {
    return false;
  }
}

bool member_assign(const void * assign, void * field, size_t index, const void * value) noexcept
{
  try {
    reinterpret_cast<void (*)(void *, size_t, const void *)>(const_cast<void *>(assign))(
      field, index, value);
    return true;
  } catch (...) {
    return false;
  }
}

bool member_fetch(const void * fetch, const void * field, size_t index, void * value) noexcept
{
  try {
    reinterpret_cast<void (*)(const void *, size_t, void *)>(const_cast<void *>(fetch))(
      field, index, value);
    return true;
  } catch (...) {
    return false;
  }
}

bool string_read(const void * string, const char ** data, size_t * len) noexcept
{
  try {
    const auto * s = static_cast<const std::string *>(string);
    *data = s->data();
    *len = s->size();
    return true;
  } catch (...) {
    return false;
  }
}

bool string_assign(void * string, const char * data, size_t len) noexcept
{
  try {
    static_cast<std::string *>(string)->assign(data, len);
    return true;
  } catch (...) {
    return false;
  }
}

bool u16string_read(const void * string, const uint16_t ** data, size_t * len) noexcept
{
  try {
    const auto * s = static_cast<const std::u16string *>(string);
    *data = reinterpret_cast<const uint16_t *>(s->data());
    *len = s->size();
    return true;
  } catch (...) {
    return false;
  }
}

bool u16string_assign(void * string, const uint16_t * data, size_t len) noexcept
{
  try {
    static_cast<std::u16string *>(string)->assign(reinterpret_cast<const char16_t *>(data), len);
    return true;
  } catch (...) {
    return false;
  }
}

// Positional initialisation in the declaration order of HddsRmwCppRuntime.
const HddsRmwCppRuntime kTable = {
  HDDS_RMW_CPP_RUNTIME_ABI_VERSION,
  sequence_resize,
  member_assign,
  member_fetch,
  string_read,
  string_assign,
  u16string_read,
  u16string_assign,
};

// The table is also registered when the library is loaded, so a process that calls
// rmw_serialize without creating a context can walk C++ messages. rmw_init registers
// it again; registration is idempotent.
struct RegisterAtLoad
{
  RegisterAtLoad() { (void)hdds_rmw_cpp_runtime_register(&kTable); }
};
const RegisterAtLoad kRegisterAtLoad;

}  // namespace

extern "C" {

void rmw_hdds_cpp_runtime_register(void)
{
  // A different table already stored is impossible within this library: the
  // only table is kTable. The status is therefore not inspected.
  (void)hdds_rmw_cpp_runtime_register(&kTable);
}

bool rmw_hdds_cpp_object_init(void (*init_function)(void *, int32_t), void * message, int32_t init_kind)
{
  try {
    init_function(message, init_kind);
    return true;
  } catch (...) {
    return false;
  }
}

bool rmw_hdds_cpp_object_fini(void (*fini_function)(void *), void * message)
{
  try {
    fini_function(message);
    return true;
  } catch (...) {
    return false;
  }
}

}  // extern "C"
