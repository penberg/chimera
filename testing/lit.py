#!/usr/bin/env python3
"""Minimal LIT-style runner for chimera conformance tests.

Each test source file embeds one or more directives of the form:

    // RUN: <shell command>

The runner walks `testing/conformance/`, parses RUN lines from each `.c`
file, expands a small set of substitutions, and runs each command under
`sh -c`. A test passes when every RUN line exits 0.

Where a test runs is a property of where it lives, not of anything written
inside it. Every directory under `testing/conformance/` is named
`<topic>[-<condition>...]`, where a condition is one of `linux`, `darwin`,
`x86` or `arm64`: `signals/` runs everywhere, `signals-linux/` only on a
Linux host, `isolation-linux-x86/` only on an x86-64 Linux one. Topic names
carry no hyphen, so every segment after the first must name a condition — a
segment that names nothing is an error, not a directory that quietly runs
everywhere.

A directory says where a test applies; it cannot say that a test is expected
to fail, since the same directory runs both natively and under the runner.
That is what `// XFAIL: <condition>…` is for, and only that: a known bug,
tracked until it is fixed, at which point the run reports an `XPASS` and the
marker comes out.

Substitutions:
    %s        path to the test source file
    %t        path to a per-test scratch file (no extension)
    %cc       C compiler           (env: $CC,     default: `cc`)
    %cxx      C++ compiler         (env: $CXX,    default: `c++`)
    %runner   command prefix used to invoke a built test binary
              (env: $RUNNER, default: empty)
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_ROOT = REPO_ROOT / "testing" / "conformance"

# The conditions a directory name may carry, after its topic.
CONDITIONS = frozenset({"linux", "darwin", "x86", "arm64"})

RUN_RE = re.compile(r"//\s*RUN:\s*(.+?)\s*$")
XFAIL_RE = re.compile(r"//\s*XFAIL:\s*(.+?)\s*$")

_USE_COLOR = sys.stdout.isatty()
def _c(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if _USE_COLOR else s
GREEN = lambda s: _c("32", s)
RED   = lambda s: _c("31", s)
DIM   = lambda s: _c("2",  s)


def parse_runs(path: Path) -> list[str]:
    runs: list[str] = []
    for line in path.read_text().splitlines():
        m = RUN_RE.search(line)
        if m:
            runs.append(m.group(1).strip())
    return runs


def expected_failures(path: Path) -> list[str]:
    """The conditions the test's `XFAIL:` lines name, unioned."""
    xfail: list[str] = []
    for line in path.read_text().splitlines():
        if m := XFAIL_RE.search(line):
            # Everything after `--` is a human-readable reason, not a condition.
            body = m.group(1).split("--", 1)[0]
            xfail += [f.strip() for f in body.replace(",", " ").split() if f.strip()]
    return xfail


def substitute(
    cmd: str, *, source: Path, tmp: Path, cc: str, cxx: str, runner: str
) -> str:
    return (cmd
        .replace("%cxx", cxx)
        .replace("%cc", cc)
        .replace("%runner", runner)
        .replace("%s", str(source))
        .replace("%t", str(tmp)))


@dataclass
class Result:
    status: str   # "pass" | "fail" | "skip" | "xfail" | "xpass"
    detail: str = ""


def run_test(
    source: Path,
    *,
    cc: str,
    cxx: str,
    runner: str,
    timeout: float,
    failing: set[str],
) -> Result:
    expect_fail = [f for f in expected_failures(source) if f in failing]
    runs = parse_runs(source)
    if not runs:
        return Result("skip", "no RUN directives")
    failure: str | None = None
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / source.stem
        # Fresh filesystems land under $XDG_STATE_HOME/chimera/fs;
        # point that at the per-test directory so every run's filesystem is
        # born and dies with the test.
        env = dict(os.environ)
        env["XDG_STATE_HOME"] = str(Path(td) / "state")
        for cmd in runs:
            full = substitute(
                cmd, source=source.resolve(), tmp=tmp, cc=cc, cxx=cxx, runner=runner
            )
            try:
                # Each test runs in its own scratch directory, which a
                # run under Chimera sees because it starts there; the rest
                # of the temporary directory is closed to it.
                proc = subprocess.run(
                    ["sh", "-c", full],
                    cwd=td,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=env,
                )
            except subprocess.TimeoutExpired:
                # A test that never returns (e.g. a deadlock) is a failure, not
                # an excuse to hang the whole suite forever.
                failure = f"timed out after {timeout:g}s\n  cmd: {full}"
                break
            if proc.returncode != 0:
                detail = f"exit={proc.returncode}\n  cmd: {full}\n"
                if proc.stdout.strip():
                    detail += f"  stdout:\n{_indent(proc.stdout, '    ')}\n"
                if proc.stderr.strip():
                    detail += f"  stderr:\n{_indent(proc.stderr, '    ')}"
                failure = detail.rstrip()
                break

    # A test marked `XFAIL` for an active condition is expected to fail: a failure
    # is the tracked outcome (`xfail`), and a pass is an `xpass` — the bug got
    # fixed, so the marker is now stale and the run is flagged so it gets removed.
    if expect_fail:
        if failure is None:
            return Result("xpass", f"unexpectedly passed (drop the XFAIL: {', '.join(expect_fail)})")
        return Result("xfail", f"expected failure on {', '.join(expect_fail)}")
    return Result("fail", failure) if failure is not None else Result("pass")


def host_conditions() -> set[str]:
    """The conditions this host satisfies. Chimera translates same-ISA, so the
    guest's architecture is the host's."""
    machine = platform.machine()
    return {
        "darwin" if platform.system() == "Darwin" else "linux",
        "x86" if machine in ("x86_64", "AMD64") else "arm64",
    }


def conditions_of(name: str) -> set[str]:
    """The conditions a directory's name imposes."""
    _topic, *conds = name.split("-")
    unknown = [c for c in conds if c not in CONDITIONS]
    if unknown:
        raise ValueError(
            f"conformance directory {name!r}: {', '.join(unknown)} names no "
            f"condition (have: {', '.join(sorted(CONDITIONS))})"
        )
    return set(conds)


def collect(root: Path, satisfied: set[str], exclude: set[str]) -> list[Path]:
    """Every test under `root` whose directory conditions all hold. A directory
    this host does not satisfy is not descended into, so its tests are absent
    rather than skipped — they do not apply here at all."""
    tests: list[Path] = []
    for entry in sorted(root.iterdir()):
        if entry.is_dir():
            if entry.name in exclude or not conditions_of(entry.name) <= satisfied:
                continue
            tests.extend(collect(entry, satisfied, exclude))
        elif entry.suffix == ".c":
            tests.append(entry)
    return tests


def _indent(text: str, prefix: str) -> str:
    return "\n".join(prefix + line for line in text.rstrip("\n").splitlines())


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument(
        "--cc",
        default=os.environ.get("CC", "cc"),
        help="C compiler to substitute for %%cc (env: CC, default: cc)",
    )
    p.add_argument(
        "--cxx",
        default=os.environ.get("CXX", "c++"),
        help="C++ compiler to substitute for %%cxx (env: CXX, default: c++). A "
        "C++ test must link through this driver: compiling C++ with the C "
        "driver leaves the C++ runtime out, and a `thread_local` destructor "
        "then fails to link against `__cxa_thread_atexit`.",
    )
    p.add_argument(
        "--runner",
        default=os.environ.get("RUNNER", ""),
        help="command prefix to substitute for %%runner (env: RUNNER, default: empty)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=float(os.environ.get("LIT_TIMEOUT", "120")),
        help="per-RUN-line timeout in seconds; a slower run fails (env: LIT_TIMEOUT, default: 120)",
    )
    p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="DIR",
        help="skip this test directory by name; repeatable",
    )
    p.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="restrict to these test files or directories (default: all of testing/conformance)",
    )
    args = p.parse_args()

    satisfied = host_conditions()
    exclude = set(args.exclude)
    # An `XFAIL` may name a host condition, but running under a runner also
    # offers `chimera` and `<host>-chimera`: "expected to fail" is usually a
    # property of the translator on one host rather than of the host itself,
    # and a native run of the same test has no translator and would report a
    # stale `XFAIL` as an `XPASS`. The backend the run uses (`dbt`, `sud`,
    # `isolate`) is offered too, for a failure only one of them has.
    failing = set(satisfied)
    if args.runner:
        host = "darwin" if "darwin" in satisfied else "linux"
        failing |= {"chimera", f"{host}-chimera"}
        if backend := os.environ.get("CHIMERA_BACKEND"):
            failing.add(backend)

    roots = args.paths if args.paths else [TEST_ROOT]
    tests: list[Path] = []
    for r in roots:
        r = r.resolve()
        if r.is_file():
            # An explicitly named file runs: the caller has already decided.
            tests.append(r)
        elif r.is_dir():
            try:
                tests.extend(collect(r, satisfied, exclude))
            except ValueError as err:
                print(f"error: {err}", file=sys.stderr)
                return 1
        else:
            print(f"warning: {r} does not exist", file=sys.stderr)

    if not tests:
        print("no tests found", file=sys.stderr)
        return 1

    print(
        DIM(
            f"# cc={args.cc} cxx={args.cxx} runner={args.runner or '<none>'} "
            f"conditions={','.join(sorted(satisfied))}"
            + (f" excluded={','.join(sorted(exclude))}" if exclude else "")
        ),
        file=sys.stderr,
    )

    passed = failed = skipped = xfailed = xpassed = 0
    for t in tests:
        rel = t.relative_to(REPO_ROOT)
        res = run_test(
            t,
            cc=args.cc,
            cxx=args.cxx,
            runner=args.runner,
            timeout=args.timeout,
            failing=failing,
        )
        if res.status == "pass":
            passed += 1
            print(f"{GREEN('PASS')}  {rel}")
        elif res.status == "skip":
            skipped += 1
            print(f"{DIM('SKIP')}  {rel}  ({res.detail})")
        elif res.status == "xfail":
            xfailed += 1
            print(f"{DIM('XFAIL')} {rel}  ({res.detail})")
        elif res.status == "xpass":
            # An unexpected pass is a failure of the suite: the marker is stale.
            xpassed += 1
            print(f"{RED('XPASS')} {rel}  ({res.detail})")
        else:
            failed += 1
            print(f"{RED('FAIL')}  {rel}")
            if res.detail:
                print(_indent(res.detail, "    "))

    total = passed + failed + skipped + xfailed + xpassed
    parts = [f"{passed} passed", f"{failed} failed", f"{skipped} skipped"]
    if xfailed:
        parts.append(f"{xfailed} xfailed")
    if xpassed:
        parts.append(f"{xpassed} xpassed")
    parts.append(f"{total} total")
    summary = ", ".join(parts)
    bad = failed + xpassed
    print()
    print(summary if bad == 0 else RED(summary))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
