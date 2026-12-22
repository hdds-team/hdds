#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# Prints one line that identifies the state of this tree: the HEAD commit, a
# digest of the tracked changes against HEAD, and a digest of the untracked
# files (their paths and their contents). The ROS 2 build stage records the line
# in the build volume, and the cross-RMW gate refuses to run on a volume whose
# recorded line differs from the current one.
#
# Output: HEAD <sha> diff <sha256> untracked <sha256>
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

fail() { echo "error: tree-identity: $*" >&2; exit 1; }

head_sha=$(git -C "$REPO_ROOT" rev-parse HEAD) \
    || fail "git rev-parse HEAD failed in ${REPO_ROOT}"

diff_sha=$(git -C "$REPO_ROOT" diff --binary HEAD | sha256sum | awk '{print $1}') \
    || fail "git diff --binary HEAD failed in ${REPO_ROOT}"

# One "<sha256> <path>" line per untracked file, in path order. The manifest is
# hashed as a whole, so an empty manifest (no untracked files) has a fixed digest.
untracked_sha=$(
    git -C "$REPO_ROOT" ls-files --others --exclude-standard -z \
        | LC_ALL=C sort -z \
        | while IFS= read -r -d '' path; do
            if [[ ! -f "${REPO_ROOT}/${path}" ]]; then
                echo "error: tree-identity: untracked entry is not a regular file: ${path}" >&2
                exit 1
            fi
            digest=$(sha256sum < "${REPO_ROOT}/${path}" | awk '{print $1}') \
                || { echo "error: tree-identity: cannot hash ${path}" >&2; exit 1; }
            printf '%s %s\n' "$digest" "$path"
        done \
        | sha256sum \
        | awk '{print $1}'
) || fail "could not hash the untracked files in ${REPO_ROOT}"

printf 'HEAD %s diff %s untracked %s\n' "$head_sha" "$diff_sha" "$untracked_sha"
