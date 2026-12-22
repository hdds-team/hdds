// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// The payload both ends of the large-request cases build, and the checksum
// both ends compute. Client and oracle must agree on it byte for byte.

#ifndef HDDS_PROBE_BLOB_CHECKSUM_HPP_
#define HDDS_PROBE_BLOB_CHECKSUM_HPP_

#include <cstddef>
#include <cstdint>
#include <string>

namespace hdds_probe
{

// FNV-1a, 64 bit.
inline std::uint64_t fnv1a64(const std::string & bytes)
{
  std::uint64_t hash = 14695981039346656037ULL;
  for (const unsigned char c : bytes) {
    hash ^= c;
    hash *= 1099511628211ULL;
  }
  return hash;
}

// 'a' to 'z', repeating: printable, so a log line can show it, and not a
// pattern a truncated or shifted copy would match by accident.
inline std::string blob_payload(std::size_t size)
{
  std::string out(size, 'a');
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<char>('a' + (i % 26));
  }
  return out;
}

}  // namespace hdds_probe

#endif  // HDDS_PROBE_BLOB_CHECKSUM_HPP_
