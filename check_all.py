"""Run every check in this repository, in one command, on any system.

Run:  python check_all.py        (Python 3.9+, standard library only, loopback only)
Exit code 0 if every step passes, 1 if any fails.

Steps:
  1. verify.py and challenge.py accept the finished run in example/run
  2. audit/regressions.py catches every counterexample from the review
  3. run.py writes a fresh run, and verify.py and challenge.py accept it
  4. the fresh run has the same bytes as example/run (port.txt and the Python version aside)
  5. the files listed in the dated checksum records still have the listed hashes
"""
import hashlib, json, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EXAMPLE = ROOT / "example" / "run"
# README.md was edited on 20 November 2026, after the 3 November record was made. Its line in that
# record matches the README at commit 126f1c0 and is skipped here. The record itself is not edited.
CHANGED_SINCE_RECORD = {"SHA256SUMS-2026-11-03.txt": {"README.md"}}
RECORDS = [(ROOT / "SHA256SUMS-2026-11-03.txt", ROOT),
           (ROOT / "review" / "2026-11-03_p2-verification" / "MANIFEST.sha256", ROOT / "review" / "2026-11-03_p2-verification")]

failed = []


def step(name, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {name}{'  ' + detail if detail and not ok else ''}")
    if not ok:
        failed.append(name)


def py(*args, cwd=ROOT):
    return subprocess.run([sys.executable, *map(str, args)], cwd=cwd, capture_output=True, text=True, encoding="utf-8")


def files(run):
    return {p.relative_to(run).as_posix(): p for p in run.rglob("*") if p.is_file() and p.name != "port.txt"}


def same_bytes(fresh, example):
    a, b = files(fresh), files(example)
    a.pop("verify-report.json", None); b.pop("verify-report.json", None)
    if set(a) != set(b):
        return False, f"file lists differ: {sorted(set(a) ^ set(b))}"
    for name in sorted(a):
        if name == "manifest.json":      # records the Python version that wrote it
            x, y = (json.loads(p.read_text(encoding="utf-8")) for p in (a[name], b[name]))
            x.pop("python", None); y.pop("python", None)
            if x != y:
                return False, "manifest.json differs beyond the python field"
        elif a[name].read_bytes() != b[name].read_bytes():
            return False, f"{name} differs"
    return True, ""


def main():
    for script in ("verify.py", "challenge.py"):
        r = py(script, EXAMPLE)
        step(f"{script} on example/run", r.returncode == 0, r.stdout[-300:] + r.stderr[-300:])
    r = py(Path("audit") / "regressions.py")
    step("audit/regressions.py", r.returncode == 0, r.stdout[-300:] + r.stderr[-300:])

    before = set((ROOT / "artifacts").glob("run-*"))
    r = py("run.py")
    new = sorted(set((ROOT / "artifacts").glob("run-*")) - before)
    step("run.py writes a fresh run", r.returncode == 0 and len(new) == 1, r.stdout[-300:] + r.stderr[-300:])
    if new:
        try:
            ok, why = same_bytes(new[0], EXAMPLE)   # before verify.py adds its report
            step("fresh run has the same bytes as example/run", ok, why)
            for script in ("verify.py", "challenge.py"):
                r = py(script, new[0])
                step(f"{script} on the fresh run", r.returncode == 0, r.stdout[-300:] + r.stderr[-300:])
        finally:
            for run in new:                         # remove only what this script made
                shutil.rmtree(run, ignore_errors=True)

    for record, base in RECORDS:
        skip = CHANGED_SINCE_RECORD.get(record.name, set())
        bad = []
        for line in record.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            want, name = line.split(None, 1)
            name = name.strip().lstrip("*")
            if name in skip:
                continue
            target = base / name
            if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest() != want:
                bad.append(name)
        step(f"{record.relative_to(ROOT).as_posix()} matches", not bad, f"mismatch: {bad}")

    print(f"\n{'every step passes' if not failed else str(len(failed)) + ' step(s) failed'} on Python {sys.version.split()[0]}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
