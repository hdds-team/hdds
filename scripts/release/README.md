# Release recipe

What produces the binary archives attached to a release, and what proves they
came from the source you are reading.

| File | Role |
|---|---|
| `build-release-binaries.sh` | Builds every artefact of one version from clean clones of its tags. Refuses to finish on a defect rather than shipping one. |
| `Dockerfile.release` | The build image for Linux x86_64, Linux aarch64 and Windows x86_64. The two macOS targets are built outside it, because they need an Apple SDK that cannot be redistributed. |
| `make-third-party-licences.py` | Generates `THIRD-PARTY-LICENSES.md` from the union of the lockfiles actually shipped, so the licence file cannot lag the binaries. Refuses on a crate offering neither MIT nor Apache-2.0. |
| `THIRD-PARTY-LICENSES-windows.md` | The licences of the MinGW-w64 runtime that the Windows binaries link, including the GCC Runtime Library Exception. Curated by hand, appended to the Windows archive only. |

## Running it

```sh
# in the image (Linux and Windows targets)
docker build -f Dockerfile.release -t hdds-release .
docker run --rm -v "$PWD/out:/out" hdds-release <version> <tag> /out

# or directly, with the toolchains installed
./build-release-binaries.sh <version> <tag> ./out/<version>
```

Two environment variables change its behaviour, and nothing else does:

- `HDDS_ORIGIN` / `HDDS_GEN_ORIGIN` clone from somewhere other than the public
  repositories, for a mirror or an air-gapped copy.
- `HDDS_LEAK_NAMES` is an extended-regex alternation of host names the artefacts
  must never contain, e.g. `buildhost|gitmirror`. Host names are site-specific,
  so they are not written in this file. Unset, that one scan announces itself as
  off instead of passing in silence.

## Why it is here

Every release asset's sha256 is listed in a `SHA256SUMS` signed with the
maintainer's OpenPGP key, and this recipe ships as an asset too. So the archives
are tied to the procedure that made them, and the procedure is tied to the
source tree, both by signature and by history. Anyone can rebuild the artefacts
without trusting the machine that built them.

The guards exist because each one caught something real: a library whose stripped
archive index made it link nowhere, a dylib whose install name was a build path,
an archive shipped without the licence texts of what it links, and a C
dependency embedding absolute source paths that no Rust flag reaches. A guard
that cannot fail is not a guard.
