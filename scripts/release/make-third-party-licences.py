#!/usr/bin/env python3
"""Collect the licence texts of every crate that can reach the shipped binaries.

Usage: make-third-party-licences.py OUT.md SOURCE_TREE LOCKFILE [LOCKFILE ...]

SOURCE_TREE is a clone that holds LICENSE-MIT and LICENSE-APACHE; those two
texts are the canonical ones used for crates that publish no licence file of
their own. The script REFUSES rather than skip such a crate: listing an SPDX
identifier is not reproducing a notice, and MIT, BSD and Zlib all require the
notice to travel with the binary.

Why it exists as a script rather than a one-off: the first version of this
document was assembled by hand from one workspace, and when hddsgen joined the
archives its dependency `encoding_rs` was linked into a shipped binary while its
licence was absent from the file. A hand-made list goes stale the moment the
perimeter changes; a script over the lockfiles does not.

It reads the UNION of the given Cargo.lock files, which over-includes (build and
dev dependencies travel in a lockfile but not always into a binary). For licence
compliance over-inclusion is harmless and under-inclusion is the defect, so the
bias is deliberate.
"""
import re
import sys
from pathlib import Path

LICENCE_NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")


def crates_from_lock(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    out = set()
    for block in text.split("[[package]]"):
        name = re.search(r'^name = "(.+)"$', block, re.M)
        ver = re.search(r'^version = "(.+)"$', block, re.M)
        src = re.search(r'^source = "(.+)"$', block, re.M)
        if name and ver and src:  # a path dependency is ours, not third party
            out.add((name.group(1), ver.group(1)))
    return out


def registry_dirs():
    root = Path.home() / ".cargo" / "registry" / "src"
    return [d for d in root.iterdir() if d.is_dir()] if root.is_dir() else []


def find_crate(name, version, dirs):
    for d in dirs:
        p = d / f"{name}-{version}"
        if p.is_dir():
            return p
    return None


def licence_expression(crate_dir):
    toml = crate_dir / "Cargo.toml"
    if not toml.is_file():
        return None
    text = toml.read_text(encoding="utf-8", errors="replace")
    m = re.search(r'^license\s*=\s*"(.+?)"', text, re.M)
    if m:
        return m.group(1)
    m = re.search(r'^license-file\s*=\s*"(.+?)"', text, re.M)
    return f"see {m.group(1)}" if m else None


def licence_texts(crate_dir):
    found = {}
    for f in sorted(crate_dir.iterdir()):
        if not f.is_file():
            continue
        upper = f.name.upper()
        if any(upper.startswith(n) for n in LICENCE_NAMES):
            body = f.read_text(encoding="utf-8", errors="replace").strip()
            if body:
                found[f.name] = body
    return found


def crate_authors(crate_dir, name):
    toml = crate_dir / "Cargo.toml"
    if toml.is_file():
        text = toml.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^authors\s*=\s*\[(.*?)\]", text, re.M | re.S)
        if m:
            people = re.findall(r'"([^"]+)"', m.group(1))
            if people:
                return ", ".join(people)
    return f"the {name} authors"


def canonical_texts(tree):
    mit = Path(tree, "LICENSE-MIT")
    apache = Path(tree, "LICENSE-APACHE")
    for f in (mit, apache):
        if not f.is_file():
            sys.exit(f"ERROR: {f} not found; it holds a canonical licence text")
    out = {}
    for ident, f in (("MIT", mit), ("Apache-2.0", apache)):
        body = f.read_text(encoding="utf-8", errors="replace")
        # Replace the copyright line of whoever this tree belongs to: each crate
        # gets its own, from its own manifest. The line is matched without
        # requiring "(c)", because the Apache-2.0 appendix writes "Copyright
        # <year> <holder>" plainly -- a narrower pattern silently left this
        # project's own copyright attributed to four unrelated crates.
        body, n = re.subn(r"^Copyright\b.*$", "{copyright}", body, count=1, flags=re.M)
        if n != 1:
            sys.exit(
                f"ERROR: no copyright line found in {f}; refusing to reproduce it "
                f"for another crate, which would attribute it wrongly"
            )
        out[ident] = body
    return out


def choose_licence(expression, available):
    # A disjunction lets the redistributor pick one option and reproduce that
    # one's notice. Prefer MIT, then Apache-2.0, and say which was chosen.
    parts = re.split(r"\s+OR\s+|/", expression)
    for preferred in ("MIT", "Apache-2.0"):
        for p in parts:
            if p.strip() == preferred and preferred in available:
                return preferred
    return None


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    out_path, tree, locks = sys.argv[1], sys.argv[2], sys.argv[3:]
    canon = canonical_texts(tree)

    crates = set()
    for lock in locks:
        crates |= crates_from_lock(lock)

    dirs = registry_dirs()
    by_text = {}          # licence body -> {"crates": set, "names": set}
    expressions = {}      # crate -> expression
    missing = []          # crates with no licence file on disk
    absent = []           # crates not found in the registry at all

    for name, version in sorted(crates):
        d = find_crate(name, version, dirs)
        if d is None:
            absent.append(f"{name} {version}")
            continue
        expressions[(name, version)] = licence_expression(d) or "unstated"
        texts = licence_texts(d)
        if not texts:
            expr = expressions[(name, version)]
            chosen = choose_licence(expr, canon)
            if chosen is None:
                sys.exit(
                    f"ERROR: {name} {version} publishes no licence file and its expression "
                    f"({expr}) offers neither MIT nor Apache-2.0. Its notice cannot be "
                    f"reproduced from what this script has; add its canonical text."
                )
            missing.append((name, version, expr, chosen, crate_authors(d, name)))
            continue
        for fname, body in texts.items():
            e = by_text.setdefault(body, {"crates": set(), "names": set()})
            e["crates"].add(f"{name} {version}")
            e["names"].add(fname)

    lines = [
        "# Third-party licences",
        "",
        "This file covers every crate in the dependency lockfiles of the two",
        "source trees that produce this release: the middleware workspace and the",
        "generator's. That is a SUPERSET of what any one binary links, because a",
        "lockfile also carries build-time and test-time dependencies. Each licence",
        "below requires its text to travel with the binary, and this file is that",
        "text, taken from each crate's own published sources.",
        "",
        "Nothing here applies to HDDS itself, which is MIT OR Apache-2.0: see",
        "LICENSE-MIT and LICENSE-APACHE in this archive.",
        "",
        # Count what is actually here, and name what each number counts. An
        # earlier version added 1 for the section holding the crates that ship
        # no licence file, which counted a SECTION as a TEXT and published a
        # figure that did not match the document.
        f"Licence texts reproduced from crate sources: {len(by_text)}, grouped by",
        f"identical text. Crates covered: {len(crates) - len(absent)}.",
        "",
    ]
    if missing:
        lines += [
            f"{len(missing)} of them publish no licence file in their own sources. Their",
            "notices are reproduced at the end from the canonical text of the licence",
            "they offer, with the copyright holder taken from their own manifest.",
            "",
        ]
    lines.append("---")
    lines.append("")

    ordered = sorted(by_text.items(), key=lambda kv: (-len(kv[1]["crates"]), sorted(kv[1]["crates"])[0]))
    for i, (body, meta) in enumerate(ordered, 1):
        exprs = sorted({expressions.get(tuple(c.rsplit(" ", 1)), "unstated") for c in meta["crates"]})
        lines += [
            f"## {i}. {', '.join(sorted(meta['names']))} -- {'; '.join(exprs)}",
            "",
            f"Applies to {len(meta['crates'])} crate(s): {', '.join(sorted(meta['crates']))}",
            "",
            "```",
            body,
            "```",
            "",
        ]

    if missing:
        lines += [
            "---",
            "",
            "## Crates that publish no licence file of their own",
            "",
            "Each one below declares its licence in its manifest but ships no text.",
            "Where it offers a choice, the option reproduced here is named, as a",
            "redistributor is entitled to pick one. The copyright line comes from the",
            "crate's own `authors` field, or names its authors collectively when that",
            "field is absent.",
            "",
        ]
        for name, version, expr, chosen, authors in sorted(missing):
            body = canon[chosen].replace("{copyright}", f"Copyright (c) {authors}")
            lines += [
                f"### {name} {version}",
                "",
                f"Declared: `{expr}`. Reproduced here: **{chosen}**.",
                "",
                "```",
                body.rstrip("\n"),
                "```",
                "",
            ]
    if absent:
        lines += ["---", "", "## Crates absent from this machine's registry cache", ""]
        lines += [f"- {a}" for a in sorted(absent)]
        lines.append("")

    Path(out_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"  {out_path}: {len(by_text)} distinct texts, {len(crates) - len(absent)} crates")
    if missing:
        print(f"  {len(missing)} crates with no licence file on disk")
    if absent:
        print(f"  WARNING: {len(absent)} crates not in the registry cache: {', '.join(absent[:5])}")
        sys.exit(2)


if __name__ == "__main__":
    main()
