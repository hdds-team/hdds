#!/usr/bin/env bash
# Build the HDDS release artefacts for one version, from clean clones of its tags.
#
# Usage: build-release-binaries.sh <version> <tag> <out-dir>
#   e.g. build-release-binaries.sh 1.5.0 v1.5.0 ./out/1.5.0
#
# It builds a tag rather than being built by it. It ships as a release asset and
# its sha256 is in the signed SHA256SUMS, so the artefacts can be tied to the
# thing that made them.
#
# What it guarantees, and refuses to continue without:
#   - every artefact is built from a clean clone of a tag, never a worktree;
#   - no personal path survives in any artefact, checked per artefact and over
#     libraries as well as executables (rustc embeds source paths in panic
#     locations, and whether a given artefact carries them varies: one tool
#     carried 217 of them and another none);
#   - every archive carries, complete, the licence texts of what it links;
#   - the three feature-gated binaries are built, or the run fails. Forgetting
#     them silently produces 18 of 21;
#   - the C and C++ SDKs compile and link AGAINST THE STAGED ARCHIVE, not
#     against the build tree, because that is the only thing a user has.

set -euo pipefail

VERSION="${1:?usage: $0 <version> <tag> <out-dir>}"
TAG="${2:?usage: $0 <version> <tag> <out-dir>}"
OUT="${3:?usage: $0 <version> <tag> <out-dir>}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The public repositories, so that anyone can replay this build. Override them
# to clone from a mirror: HDDS_ORIGIN=... HDDS_GEN_ORIGIN=... build-release...
ORIGIN="${HDDS_ORIGIN:-https://github.com/hdds-team/hdds.git}"
GEN_ORIGIN="${HDDS_GEN_ORIGIN:-https://github.com/hdds-team/hdds_gen.git}"
GEN_TAG=v2.0.0
WORK="$OUT/work"
SRC="$WORK/src"
GEN_SRC="$WORK/gen"
LOG="$OUT/logs"

TOOLS_PLAIN=(
    hdds-admin hdds-convert-qos hdds-debugger hdds-discovery-dump
    hdds-discovery-server hdds-gateway hdds-gen hdds-latency-probe
    hdds-logger hdds-persistence hdds-recording hdds-router
    hdds-shm-viewer hdds-stress hdds-topic-echo hdds-ws hddsctl
)
# package:feature:binary
TOOLS_GATED=(
    "hdds-xrce:hdds:hdds-xrce-agent"
    "hdds-influx-sink:hdds:hdds-influx-sink"
    "hdds-schema-registry:server:hdds-schema-registry"
)
BINARIES=(
    hdds-admin hdds-convert-qos hdds-debugger hdds-discovery-dump
    hdds-discovery-server hdds-gateway hdds-gen hdds-latency-probe
    hdds-logger hdds-persistence hdds-record hdds-replay hdds-router
    hdds-shm-viewer hdds-stress hdds-topic-echo hdds-ws hddsctl
    hdds-xrce-agent hdds-influx-sink hdds-schema-registry
)
EXPECTED_BINARIES=21

# triple : archive suffix : rust linker tag : C++ compiler : binutils prefix : smoke link libs
# The smoke link libraries differ by platform and are not cosmetic: neither
# Windows nor macOS has a libdl (dynamic loading lives in kernel32 and in
# libSystem respectively), so a single "-ldl" for every target makes the test
# fail on two of the five for a reason that has nothing to do with the SDK.
TARGETS=(
    "x86_64-unknown-linux-gnu:linux-x86_64::g++::-lpthread -ldl -lm"
    "aarch64-unknown-linux-gnu:linux-aarch64:aarch64:aarch64-linux-gnu-g++:aarch64-linux-gnu-:-lpthread -ldl -lm"
    "x86_64-pc-windows-gnu:windows-x86_64::x86_64-w64-mingw32-g++:x86_64-w64-mingw32-:"
    "x86_64-apple-darwin:macos-x86_64:o64:o64-clang++::-lpthread -lm"
    "aarch64-apple-darwin:macos-arm64:oa64:oa64-clang++::-lpthread -lm"
)

mkdir -p "$OUT" "$WORK" "$LOG"

say() { printf '\n=== %s ===\n' "$*"; }

clone_tag() {
    local origin="$1" tag="$2" dest="$3"
    rm -rf "$dest"
    git clone --depth 1 --branch "$tag" "$origin" "$dest" 2>&1 | tail -1
    local got; got=$(git -C "$dest" describe --tags)
    [[ "$got" == "$tag" ]] || { echo "ERROR: $dest is at $got, not $tag" >&2; exit 1; }
    [[ -z "$(git -C "$dest" status --porcelain)" ]] || { echo "ERROR: $dest is dirty" >&2; exit 1; }
    echo "  $(basename "$dest") at $(git -C "$dest" rev-parse --short=9 HEAD), clean"
}

say "clean clones"
clone_tag "$ORIGIN" "$TAG" "$SRC"
clone_tag "$GEN_ORIGIN" "$GEN_TAG" "$GEN_SRC"

if [[ ${#BINARIES[@]} -ne $EXPECTED_BINARIES ]]; then
    echo "ERROR: the list holds ${#BINARIES[@]} binaries, the release ships $EXPECTED_BINARIES." >&2
    exit 1
fi

# Generate the licence document from the lockfiles of the clones that are about
# to be built, never from a file prepared earlier: the first version of this
# release was assembled from the core workspace alone, and when hddsgen joined
# the archives its dependency encoding_rs was linked into a shipped binary while
# its licence text was absent. A document whose perimeter is derived from the
# build cannot fall behind the build.
say "third-party licences, from the lockfiles of both clones"
python3 -I "$HERE/make-third-party-licences.py" "$HERE/THIRD-PARTY-LICENSES.md" \
    "$SRC" "$SRC/Cargo.lock" "$GEN_SRC/Cargo.lock"

# rustc embeds the source path of every panic location. Remap the roots that
# would otherwise publish a developer's home layout.
# $HOME is deliberately NOT remapped: a catch-all rule for it wins over the
# $CARGO_HOME rule and turns registry paths into "home/.cargo/...", a string
# that looks like a personal path without being one. Anything else under $HOME
# must make the check below REFUSE, not be disguised into looking clean.
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=rustup --remap-path-prefix=$SRC=hdds --remap-path-prefix=$GEN_SRC=hdds_gen"

# --remap-path-prefix is a rustc flag and does nothing for the C compiler, so
# any crate that builds C sources embeds this machine's absolute paths. Measured:
# with the security feature enabled, ring compiles curve25519.c and friends, and
# libhdds_c.a carried /home/<user>/.cargo/registry/src/.../ring-0.17.14/crypto/...
# until these were set. All five toolchains in use accept -ffile-prefix-map.
remap_c="-ffile-prefix-map=${CARGO_HOME:-$HOME/.cargo}=cargo -ffile-prefix-map=$SRC=hdds -ffile-prefix-map=$GEN_SRC=hdds_gen"
export CFLAGS="${CFLAGS:-} $remap_c"
export CXXFLAGS="${CXXFLAGS:-} $remap_c"

pick_ar() {
    local prefix="$1"
    if [[ -n "$prefix" ]] && command -v "${prefix}ar" >/dev/null; then echo "${prefix}ar"; return; fi
    if [[ "$2" == *apple* ]]; then
        for a in llvm-ar llvm-ar-19 llvm-ar-18 llvm-ar-17; do
            command -v "$a" >/dev/null && { echo "$a"; return; }
        done
        echo "ERROR: no llvm-ar for $2; a Mach-O static library cannot be made with GNU ar" >&2
        exit 1
    fi
    echo ar
}

for entry in "${TARGETS[@]}"; do
    IFS=: read -r triple suffix linker cxx arprefix smokelibs <<< "$entry"
    say "building $triple"
    (
        cd "$SRC"
        case "$linker" in
            o64)  export PATH="/opt/osxcross/bin:$PATH" \
                         CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER=o64-clang CC_x86_64_apple_darwin=o64-clang ;;
            oa64) export PATH="/opt/osxcross/bin:$PATH" \
                         CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=oa64-clang CC_aarch64_apple_darwin=oa64-clang ;;
            aarch64) export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
                            CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc ;;
        esac
        for p in "${TOOLS_PLAIN[@]}"; do
            nice -n 15 cargo build --release --locked --target "$triple" -p "$p"
        done
        for g in "${TOOLS_GATED[@]}"; do
            IFS=: read -r pkg feat _ <<< "$g"
            nice -n 15 cargo build --release --locked --target "$triple" -p "$pkg" --features "$feat"
        done
        # A macOS cdylib takes its install name from the link output path, which
        # is the build directory: that is a path leak AND a defect, since a
        # consumer cannot find a dylib whose install name points at a path that
        # does not exist. It has to be set at LINK time, not patched afterwards:
        # install_name_tool warns that it invalidates the code signature, and on
        # Apple silicon an invalid signature is worse than none -- the loader
        # refuses the image. "cargo rustc" is used rather than "cargo build"
        # because its trailing arguments apply to this package alone and leave
        # the dependency graph's fingerprint, and so its cache, untouched.
        # The C SDK ships WITH the security feature: without it the library
        # exports no hdds_config_set_security and a C user cannot enable
        # DDS-Security at all, on a product that offers it.
        if [[ "$triple" == *apple* ]]; then
            nice -n 15 cargo rustc --release --locked --target "$triple" -p hdds-c --features security \
                -- -C link-arg=-Wl,-install_name,@rpath/libhdds_c.dylib
            nice -n 15 cargo rustc --release --locked --target "$triple" -p hdds-micro-c \
                -- -C link-arg=-Wl,-install_name,@rpath/libhdds_micro_c.dylib
        else
            nice -n 15 cargo build --release --locked --target "$triple" -p hdds-c --features security
            nice -n 15 cargo build --release --locked --target "$triple" -p hdds-micro-c
        fi
        cd "$GEN_SRC"
        nice -n 15 cargo build --release --locked --target "$triple" --bin hddsgen
    ) > "$LOG/build-$suffix.log" 2>&1 || { echo "  BUILD FAILED, see $LOG/build-$suffix.log"; tail -15 "$LOG/build-$suffix.log"; exit 1; }

    stage="$WORK/hdds-$VERSION-$suffix"
    rm -rf "$stage"; mkdir -p "$stage/bin" "$stage/lib" "$stage/include"
    ext=""; [[ "$triple" == *windows* ]] && ext=".exe"
    missing=0
    for b in "${BINARIES[@]}"; do
        f="$SRC/target/$triple/release/$b$ext"
        if [[ -f "$f" ]]; then cp "$f" "$stage/bin/"; else echo "  MISSING: $b$ext"; missing=$((missing+1)); fi
    done
    [[ $missing -eq 0 ]] || { echo "ERROR: $missing of $EXPECTED_BINARIES binaries missing for $triple" >&2; exit 1; }

    gen="$GEN_SRC/target/$triple/release/hddsgen$ext"
    [[ -f "$gen" ]] || { echo "ERROR: hddsgen$ext not built for $triple" >&2; exit 1; }
    cp "$gen" "$stage/bin/"
    echo "  ${#BINARIES[@]} binaries staged, plus hddsgen"

    # The generator travels INSIDE each platform archive rather than in archives
    # of its own: hddsgen 2.0 pairs with HDDS 1.5, and a user who downloads one
    # archive then has the generator that matches the core it sits next to.
    # Separate downloads invite a mismatched pair, which is the one failure the
    # pairing rule exists to prevent.

    # The deliverable C header is sdk/c/include/hdds.h, not crates/hdds-c/hdds.h:
    # sdk/c/generate_header.sh produces the former from the latter by prepending
    # the licence identifier, and the SDK's CMake package expects it.
    # Mirror what the build declares public, never a hand-picked list.
    # sdk/cxx/CMakeLists.txt does install(DIRECTORY include/ DESTINATION
    # include), so every file in it is public. A curated list shipped hdds.hpp
    # without hdds_listener.hpp -- a header the published documentation tells
    # users to include and a public sample #includes -- so the archive
    # contradicted the docs while every other check passed.
    for dir in "$SRC/sdk/c/include" "$SRC/sdk/cxx/include"; do
        [[ -d "$dir" ]] || { echo "ERROR: missing include directory: $dir" >&2; exit 1; }
        cp -R "$dir"/. "$stage/include/"
    done
    [[ -s "$SRC/crates/hdds-micro-c/hdds_micro.h" ]] || {
        echo "ERROR: missing header: $SRC/crates/hdds-micro-c/hdds_micro.h" >&2; exit 1; }
    cp "$SRC/crates/hdds-micro-c/hdds_micro.h" "$stage/include/"
    for dir in "$SRC/sdk/c/include" "$SRC/sdk/cxx/include"; do
        while IFS= read -r h; do
            [[ -s "$stage/include/${h#$dir/}" ]] || {
                echo "ERROR: ${h#$dir/} is declared public by ${dir#$SRC/} and is absent from the archive" >&2
                exit 1; }
        done < <(find "$dir" -type f)
    done
    echo "  headers staged: $(ls "$stage/include" | tr '\n' ' ')"

    libs=0
    for pat in libhdds_c hdds_c libhdds_micro_c hdds_micro_c; do
        for f in "$SRC/target/$triple/release/$pat".{so,a,dylib,dll,dll.a}; do
            [[ -f "$f" ]] && { cp "$f" "$stage/lib/"; libs=$((libs+1)); }
        done
    done
    [[ $libs -ge 2 ]] || { echo "ERROR: only $libs C SDK libraries found for $triple" >&2; exit 1; }

    # Prove the security feature reached the artefact instead of trusting the
    # build flag: a static library is read with the target's own nm.
    secnm=nm; [[ -n "$arprefix" ]] && command -v "${arprefix}nm" >/dev/null && secnm="${arprefix}nm"
    [[ "$triple" == *apple* ]] && for c in llvm-nm llvm-nm-19 llvm-nm-18; do
        command -v "$c" >/dev/null && { secnm="$c"; break; }; done
    # grep -c and not grep -q, and the count captured rather than the pipeline's
    # status: under "set -o pipefail" a "grep -q" that matches early closes the
    # pipe, nm dies of SIGPIPE, and the pipeline reports failure even though the
    # symbol is there. Measured: the guard refused a correct build for that
    # reason alone.
    secfound=$("$secnm" "$stage/lib/libhdds_c.a" 2>/dev/null | grep -c 'hdds_config_set_security' || true)
    if [[ "${secfound:-0}" -eq 0 ]]; then
        echo "ERROR: libhdds_c for $triple exports no hdds_config_set_security: the security feature did not reach it" >&2
        exit 1
    fi
    echo "  C SDK carries the security feature"

    # libhdds_cxx is a real static library over 8 translation units, not a
    # header-only shim: sdk/cxx/CMakeLists.txt declares add_library(hdds_cxx
    # STATIC ...) and links hdds_c. Built here with the target's own C++
    # compiler so it ships alongside the C library it calls.
    command -v "$cxx" >/dev/null || [[ -x "/opt/osxcross/bin/$cxx" ]] || {
        echo "ERROR: no C++ compiler $cxx for $triple" >&2; exit 1; }
    AR=$(pick_ar "$arprefix" "$triple")
    (
        [[ "$linker" == o64 || "$linker" == oa64 ]] && export PATH="/opt/osxcross/bin:$PATH"
        objdir="$WORK/cxx-$suffix"; rm -rf "$objdir"; mkdir -p "$objdir"
        for s in "$SRC"/sdk/cxx/src/*.cpp; do
            "$cxx" -std=c++17 -O2 -fPIC -c "$s" -o "$objdir/$(basename "${s%.cpp}").o" \
                -I"$SRC/sdk/cxx/include" -I"$SRC/sdk/c/include"
        done
        "$AR" rcs "$stage/lib/libhdds_cxx.a" "$objdir"/*.o
    ) >> "$LOG/build-$suffix.log" 2>&1 || {
        echo "  C++ SDK BUILD FAILED, see $LOG/build-$suffix.log"; tail -15 "$LOG/build-$suffix.log"; exit 1; }
    echo "  SDK staged: $(ls "$stage/lib" | tr '\n' ' ')"

    # Debug info carries paths too. Strip what the platform allows -- and NOT the
    # macOS images: they carry an ad-hoc code signature that any modification
    # invalidates, and on Apple silicon an invalid signature is refused outright.
    # Static archives have no signature, so they are stripped on every target
    # (it also removes about 10 MB per archive).
    case "$triple" in
        *linux*)   strip --strip-debug "$stage"/bin/* "$stage"/lib/*.a "$stage"/lib/*.so 2>/dev/null || true ;;
        *windows*) x86_64-w64-mingw32-strip --strip-debug "$stage"/bin/* "$stage"/lib/*.a "$stage"/lib/*.dll 2>/dev/null || true ;;
        # Nothing is stripped on the macOS targets, deliberately. The images
        # carry an ad-hoc signature that any edit invalidates, and the static
        # archives must not be touched either: GNU strip, picked up here because
        # an empty tool prefix resolved to the host's, left every symbol in
        # place (208 before and after) while rewriting the archive index into a
        # form ld64 misreads -- the library then linked nowhere. Only the smoke
        # test caught it, because a symbol count is not linkability. Removing
        # the build paths is the C compiler's -ffile-prefix-map above; stripping
        # was only saving bytes, and it is not worth a library that does not link
        # on a platform this machine cannot test.
        *apple*)   : ;;
    esac

    # Per artefact, never on a sample, and over lib/ as well as bin/: a static
    # library carries the same panic locations as an executable.
    # What must not survive is THIS MACHINE: its home directory, its hostnames,
    # and any absolute path from its filesystem. Not the mere substring
    # "/home/", which a remapped registry path can produce next to an unrelated
    # literal. The user name alone is NOT tested: on this machine it is also the
    # project's own domain, deliberately in every copyright header.
    # Host names are site-specific, so they are given by the environment instead
    # of being written in a file that ships: HDDS_LEAK_NAMES is an extended-regex
    # alternation, e.g. 'buildhost|gitmirror'. Unset, the host-name scan is
    # ANNOUNCED as off rather than skipped in silence, because a guard that
    # disables itself quietly reads exactly like a guard that passed.
    me_home=$(printf '%s' "$HOME")
    host_pat="${HDDS_LEAK_NAMES:-}"
    if [[ -n "$host_pat" ]]; then
        host_args=(-e "(^|[^[:alnum:]])($host_pat)([^[:alnum:]]|\$)")
    else
        host_args=()
        echo "  note: host-name scan OFF (set HDDS_LEAK_NAMES to enable it)"
    fi
    leaks=0 scanned=0
    for f in "$stage"/bin/* "$stage"/lib/*; do
        [[ -f "$f" ]] || continue
        scanned=$((scanned+1))
        hits=$(strings -a "$f" 2>/dev/null | grep -nE \
            -e "$me_home" \
            -e '(^|[^[:alnum:].])/(home|Users)/[a-zA-Z]' \
            -e '(^|[^[:alnum:].])/(mnt|projects|var/tmp)/' \
            ${host_args[@]+"${host_args[@]}"} || true)
        if [[ -n "$hits" ]]; then
            echo "  IDENTITY LEAK in $(basename "$f"):"
            printf '%s\n' "$hits" | head -3 | sed 's/^/      /' || true
            leaks=$((leaks+1))
        fi
    done
    [[ $leaks -eq 0 ]] || { echo "ERROR: $leaks artefact(s) carry this machine's identity for $triple" >&2; exit 1; }
    echo "  no trace of this machine in any of the $scanned artefacts"

    # Shipping the licence texts of what the binaries link is a condition of
    # redistributing them, so a missing file REFUSES. An earlier version copied
    # with "|| true" from the wrong directory: the copy failed in silence and
    # five archives were built without it. A guard that cannot fail is not a guard.
    for lic in "$SRC/LICENSE-MIT" "$SRC/LICENSE-APACHE" "$SRC/README.md" \
               "$HERE/THIRD-PARTY-LICENSES.md"; do
        [[ -s "$lic" ]] || { echo "ERROR: missing or empty: $lic" >&2; exit 1; }
        cp "$lic" "$stage/"
    done
    if [[ "$triple" == *windows* ]]; then
        w="$HERE/THIRD-PARTY-LICENSES-windows.md"
        [[ -s "$w" ]] || { echo "ERROR: missing or empty: $w" >&2; exit 1; }
        grep -q 'requirements of the license of GCC\.' "$w" || {
            echo "ERROR: $w does not end the GCC Runtime Library Exception; it is abridged" >&2; exit 1; }
        cp "$w" "$stage/"
    fi
    for want in LICENSE-MIT LICENSE-APACHE README.md THIRD-PARTY-LICENSES.md; do
        [[ -s "$stage/$want" ]] || { echo "ERROR: $want absent from $stage" >&2; exit 1; }
    done
    echo "  licence texts in place"

    # The SDK smoke test compiles the project's own examples against the STAGED
    # include/ and lib/, which is what a user downloads. Compiling against the
    # build tree would prove nothing about the archive.
    smokedir="$WORK/smoke-$suffix"; rm -rf "$smokedir"; mkdir -p "$smokedir"
    # clang++ ends in "g++", so the clang rule must be tried first or
    # o64-clang++ becomes o64-clangcc.
    cc_for_c=$(printf '%s' "$cxx" | sed -e 's/clang++$/clang/' -e 's/g++$/gcc/')
    # rc is captured with "|| rc=$?" and not "rc=$?" on the next line: under
    # set -e a failing subshell aborts the script before the next line runs, so
    # the diagnosis below would never be printed. Measured: the first run died
    # with the subshell's own code and said nothing about which example failed.
    rc=0
    (
        [[ "$linker" == o64 || "$linker" == oa64 ]] && export PATH="/opt/osxcross/bin:$PATH"
        "$cc_for_c" -std=c11 -O1 "$SRC/sdk/c/examples/hello_world.c" \
            -I"$stage/include" -L"$stage/lib" -lhdds_c $smokelibs \
            -o "$smokedir/smoke_c$ext" 2>&1 || exit 11
        "$cxx" -std=c++17 -O1 "$SRC/sdk/cxx/examples/basic_pubsub.cpp" \
            -I"$stage/include" -L"$stage/lib" -lhdds_cxx -lhdds_c $smokelibs \
            -o "$smokedir/smoke_cxx$ext" 2>&1 || exit 12
        # A second C++ consumer, because the first one does not use listeners
        # and therefore compiled happily while hdds_listener.hpp was missing
        # from the archive. This is the public sample the documentation links to.
        "$cxx" -std=c++17 -O1 "$SRC/sdk/samples/04_discovery/cpp/discovery_listeners.cpp" \
            -I"$stage/include" -L"$stage/lib" -lhdds_cxx -lhdds_c $smokelibs \
            -o "$smokedir/smoke_listener$ext" 2>&1 || exit 13
    ) > "$LOG/smoke-$suffix.log" 2>&1 || rc=$?
    case $rc in
        0)  echo "  SDK smoke: C and C++ examples compiled and linked against the archive" ;;
        11) echo "ERROR: the C example does not build against the staged SDK for $triple" >&2
            tail -20 "$LOG/smoke-$suffix.log" >&2; exit 1 ;;
        12) echo "ERROR: the C++ example does not build against the staged SDK for $triple" >&2
            tail -20 "$LOG/smoke-$suffix.log" >&2; exit 1 ;;
        13) echo "ERROR: the public listener sample does not build against the staged SDK for $triple" >&2
            tail -20 "$LOG/smoke-$suffix.log" >&2; exit 1 ;;
        *)  echo "ERROR: SDK smoke test failed ($rc) for $triple" >&2
            tail -20 "$LOG/smoke-$suffix.log" >&2; exit 1 ;;
    esac
    # Running it is only meaningful where this machine can execute the target.
    if [[ "$triple" == "x86_64-unknown-linux-gnu" ]]; then
        if LD_LIBRARY_PATH="$stage/lib" timeout 60 "$smokedir/smoke_c" > "$LOG/smoke-run-$suffix.log" 2>&1; then
            echo "  SDK smoke: the C example RAN on this host"
        else
            echo "ERROR: the C example built but did not run, see $LOG/smoke-run-$suffix.log" >&2
            tail -20 "$LOG/smoke-run-$suffix.log" >&2; exit 1
        fi
    else
        echo "  SDK smoke: not run for $triple on this host (compiled and linked only)"
    fi
    if "$stage/bin/hddsgen$ext" --version > "$LOG/hddsgen-$suffix.log" 2>&1; then
        echo "  hddsgen --version: $(head -1 "$LOG/hddsgen-$suffix.log")"
    else
        echo "  hddsgen --version not runnable for $triple on this host"
    fi

    ( cd "$WORK" && if [[ "$triple" == *windows* ]]; then
          zip -qr "$OUT/hdds-$VERSION-$suffix.zip" "hdds-$VERSION-$suffix"
      else
          tar czf "$OUT/hdds-$VERSION-$suffix.tar.gz" "hdds-$VERSION-$suffix"
      fi )
    echo "  archive written"
done

say "release assets beside the archives"
# about.toml is deliberately NOT shipped: it configured cargo-about, which
# aborts on this dependency set and is no longer what produces the licence
# document. Shipping it would publish a recipe that does not reproduce the
# artefact. The generator that does is shipped instead.
for a in "$HERE/Dockerfile.release" "$HERE/make-third-party-licences.py"; do
    [[ -s "$a" ]] || { echo "ERROR: missing release asset: $a" >&2; exit 1; }
    cp "$a" "$OUT/" && echo "  $(basename "$a")"
done
cp "$0" "$OUT/build-release-binaries.sh"
echo "  build-release-binaries.sh"

say "SHA256SUMS over everything that ships (this is the file Olivier signs)"
( cd "$OUT" && rm -f about.toml && sha256sum hdds-"$VERSION"-*.tar.gz hdds-"$VERSION"-*.zip \
      build-release-binaries.sh make-third-party-licences.py Dockerfile.release > SHA256SUMS )
cat "$OUT/SHA256SUMS"
echo
echo "The previous SHA256SUMS.asc, if any, no longer matches this file and must be replaced."
