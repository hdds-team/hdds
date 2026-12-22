#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# Provenance of the gate-only probe package (hdds_ros2_probe). The package is
# built from the probe sources in the tree; the build records the sha256 of
# those sources in the install tree, and every probe role checks the record
# against the sources it is about to run with. A binary built from other
# sources is refused, never run: a file timestamp is not evidence of content.
#
# Sourced by build-rmw.sh (record) and run-case.sh (verify).

PROBE_SRC="${HDDS_PROBE_SRC:-/hdds/tools/docker-ros2/probe}"
PROBE_INSTALL="${HDDS_PROBE_INSTALL:-/build/ws/install/hdds_ros2_probe}"
PROBE_RECORD="${PROBE_INSTALL}/PROBE-SOURCES.sha256"

# One digest over every file that can change the probe binaries: sha256 of
# each file, path-sorted, then the digest of that list.
probe_source_hash() {
    (
        cd "$PROBE_SRC" || exit 1
        find CMakeLists.txt package.xml src srv include -type f 2>/dev/null \
            | LC_ALL=C sort \
            | while IFS= read -r path; do sha256sum "$path"; done \
            | sha256sum | cut -c1-64
    )
}

# Called by the build right after a successful colcon build of the probe package.
record_probe_provenance() {
    local hash="$1"
    printf '%s\n' "$hash" > "$PROBE_RECORD"
}

# Called before every probe role. Exit status 0 only when the installed probe
# was built from the sources now in the tree.
verify_probe_provenance() {
    local current recorded
    current=$(probe_source_hash) || { echo "[probe] cannot hash ${PROBE_SRC}" >&2; return 1; }
    if [[ ! -f "$PROBE_RECORD" ]]; then
        echo "[probe] REFUSED: no provenance record in ${PROBE_INSTALL}; rebuild the probe package (build-rmw.sh)" >&2
        return 1
    fi
    recorded=$(cat "$PROBE_RECORD")
    if [[ "$recorded" != "$current" ]]; then
        echo "[probe] REFUSED: probe built from sources ${recorded:0:12}, tree has ${current:0:12}; rebuild the probe package" >&2
        return 1
    fi
    echo "[probe] provenance ok: sources ${current:0:12}" >&2
    return 0
}
