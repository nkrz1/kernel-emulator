
"""Run kernemul over a folder of drivers and summarise what happened to each one.

Each driver runs in its own kernemul process with --stop-on-return --timeout-ms, so a driver
that leaves worker threads behind does not hold the batch up. Results go to a fresh folder in
the system temp directory (or --out); summary.tsv has one row per driver and summary.txt the
aggregated report.
"""

import argparse
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

RETURNED_RE = re.compile(r"\] (.+?) returned, status=0x([0-9A-Fa-f]+)")
UNIMPL_RE = re.compile(r"unimplemented (\S+) called from")
DRIVER_REL = "Windows/System32/drivers"


def strip_prefix(line: str) -> str:
    """Drop the timestamp and [cpu=.. tid=.. pid=.. mode] prefix from a log line."""
    line = line.rstrip("\r\n")
    end = line.find("] ")
    if line.startswith("[") and end != -1:
        rest = line[end + 2:]
        if rest.startswith("["):
            close = rest.find("] ")
            if close != -1:
                rest = rest[close + 2:]
        return rest
    return line


def normalize(text: str) -> str:
    text = re.sub(r"0x[0-9A-Fa-f]+", "0x..", text)
    text = re.sub(r"\b\d+\b", "N", text)
    return text[:220]


def run_one(exe: Path, cwd: Path, driver: str, timeout_ms: int, hard_timeout: float,
            log_dir: Path) -> dict:
    rel = f"{DRIVER_REL}/{driver}"
    cmd = [str(exe), "--stop-on-return", "--timeout-ms", str(timeout_ms), rel]
    started = time.time()
    timed_out_outer = False
    try:
        cp = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=hard_timeout)
        out = cp.stdout or b""
        rc = cp.returncode
    except subprocess.TimeoutExpired as ex:
        out = (ex.stdout or b"")
        rc = -999
        timed_out_outer = True

    text = out.decode("utf-8", "replace")
    (log_dir / f"{driver}.log").write_text(text, encoding="utf-8", errors="replace")

    lines = text.splitlines()
    warnings = [l for l in lines if "[warning]" in l]
    errors = [l for l in lines if "[error]" in l]
    unimplemented_calls = []
    error_msgs = []
    warning_msgs = []
    seen_unimpl = set()

    for line in lines:
        m = UNIMPL_RE.search(line)
        if m:
            fn = m.group(1)
            unimplemented_calls.append(fn)
            seen_unimpl.add(fn)
        if "[error]" in line:
            error_msgs.append(normalize(strip_prefix(line)))
        elif "[warning]" in line:
            body = strip_prefix(line)
            if "unimplemented " in body:
                fn = UNIMPL_RE.search(line)
                warning_msgs.append("unimplemented call")
            else:
                warning_msgs.append(normalize(body))

    
    
    returned = None
    for line in lines:
        m = RETURNED_RE.search(line)
        if m and m.group(1).endswith(driver):
            returned = m.group(2)
    if returned is None:
        for line in lines:
            m = RETURNED_RE.search(line)
            if m:
                returned = m.group(2)

    if timed_out_outer:
        status = "outer-timeout"
    elif any("failed to map " in l for l in errors) or any(" is not in fs_x86_64" in l for l in errors):
        status = "map-failed"
    elif any("unhandled " in l or "unhandled page fault" in l for l in errors):
        status = "unhandled-exception"
    elif returned is not None:
        status = "returned"
    elif "still running when the run stopped" in text:
        status = "entry-hung"
    elif "Run stopped: timeout" in text or "run stopped: timeout" in text:
        status = "entry-hung"
    else:
        status = "other"

    returned_status = "0x" + returned if returned else ""
    return {
        "driver": driver,
        "status": status,
        "rc": rc,
        "seconds": round(time.time() - started, 1),
        "returned_status": returned_status,
        "warnings": len(warnings),
        "errors": len(errors),
        "unimpl_calls": len(unimplemented_calls),
        "unimpl_fns": sorted(seen_unimpl),
        "error_msgs": error_msgs,
        "warning_msgs": warning_msgs,
        "unimpl_call_list": unimplemented_calls,
    }


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--exe", default=str(root / "build-x64/Release/kernemul.exe"))
    ap.add_argument("--cwd", default=str(root / "build-x64/Release"),
                    help="working directory that holds fs_x86_64")
    ap.add_argument("--drivers-dir", default="",
                    help="host folder of .sys files (default: <cwd>/fs_x86_64/Windows/System32/drivers)")
    ap.add_argument("--filter", default="", help="only run drivers whose name contains this")
    ap.add_argument("--timeout-ms", type=int, default=6000,
                    help="kernemul's own stop timeout per driver")
    ap.add_argument("--hard-timeout", type=float, default=40.0,
                    help="kill a kernemul process that outlives this")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--out", default="", help="output folder (default: fresh temp folder)")
    ap.add_argument("--limit", type=int, default=0, help="only run the first N drivers")
    ap.add_argument("--sync-drivers", action="store_true",
                    help="copy host System32\\drivers\\*.sys and System32\\pshed.dll into the guest fs")
    args = ap.parse_args()

    cwd = Path(args.cwd)
    exe = Path(args.exe)
    drivers_dir = Path(args.drivers_dir) if args.drivers_dir else (
        cwd / "fs_x86_64" / DRIVER_REL.replace("/", os.sep))
    if not exe.exists():
        print(f"kernemul not found: {exe}", file=sys.stderr)
        return 2
    if not drivers_dir.exists():
        print(f"drivers folder not found: {drivers_dir}", file=sys.stderr)
        return 2

    if args.sync_drivers:
        host = Path(os.environ.get("SystemRoot", r"C:\\Windows")) / "System32"
        copied = 0
        for p in (host / "drivers").iterdir():
            dst = drivers_dir / p.name
            if p.is_file() and not dst.exists():
                shutil.copy2(p, dst)
                copied += 1
        for extra in ("pshed.dll",):
            dst = drivers_dir.parent.parent / extra
            if (host / extra).exists() and not dst.exists():
                shutil.copy2(host / extra, dst)
                copied += 1
        print(f"copied {copied} host file(s) into the guest filesystem")

    drivers = sorted(
        p.name for p in drivers_dir.iterdir()
        if p.is_file() and p.name.lower().endswith(".sys")
        and args.filter.lower() in p.name.lower()
    )
    if args.limit:
        drivers = drivers[:args.limit]
    if not drivers:
        print("no drivers to run", file=sys.stderr)
        return 2

    out_dir = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="kernemul_batch_"))
    log_dir = out_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    print(f"running {len(drivers)} driver(s), {args.jobs} at a time, timeout {args.timeout_ms} ms")
    print(f"results in {out_dir}")

    results = []
    started = time.time()
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = {pool.submit(run_one, exe, cwd, d, args.timeout_ms,
                               args.hard_timeout, log_dir): d for d in drivers}
        try:
            for fut in concurrent.futures.as_completed(futures):
                d = futures[fut]
                try:
                    r = fut.result()
                except Exception as ex:  
                    r = {"driver": d, "status": "harness-error", "rc": -1, "seconds": 0,
                         "returned_status": "", "warnings": 0, "errors": 1,
                         "unimpl_calls": 0, "unimpl_fns": [], "unimpl_call_list": [],
                         "error_msgs": [f"harness error: {ex}"], "warning_msgs": []}
                results.append(r)
                done += 1
                if done % 25 == 0 or done == len(drivers):
                    print(f"  {done}/{len(drivers)} done ({time.time() - started:.0f}s)", flush=True)
        except KeyboardInterrupt:
            print("\ninterrupted, cancelling remaining drivers", file=sys.stderr)
            for f in futures:
                f.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
            raise

    results.sort(key=lambda r: r["driver"].lower())

    
    with (out_dir / "summary.tsv").open("w", encoding="utf-8", newline="\n") as f:
        f.write("driver\tstatus\trc\tseconds\treturned_status\twarnings\terrors\tunimpl_calls\n")
        for r in results:
            f.write(f"{r['driver']}\t{r['status']}\t{r['rc']}\t{r['seconds']}\t"
                    f"{r['returned_status']}\t{r['warnings']}\t{r['errors']}\t{r['unimpl_calls']}\n")

    by_status = Counter(r["status"] for r in results)
    clean = [r for r in results if r["status"] == "returned" and r["warnings"] == 0
             and r["errors"] == 0 and r["unimpl_calls"] == 0]
    returned_clean_journal = [r for r in results if r["status"] == "returned"
                              and r["warnings"] == 0 and r["errors"] == 0]

    err_drivers = defaultdict(int)
    err_examples = defaultdict(str)
    warn_drivers = defaultdict(int)
    warn_examples = defaultdict(str)
    unimpl_drivers = defaultdict(int)
    unimpl_total_calls = Counter()
    for r in results:
        for e in set(r["error_msgs"]):
            err_drivers[e] += 1
            err_examples[e] = r["driver"]
        for w in set(r["warning_msgs"]):
            warn_drivers[w] += 1
            warn_examples[w] = r["driver"]
        for fn in r["unimpl_fns"]:
            unimpl_drivers[fn] += 1
        for fn in r["unimpl_call_list"]:
            unimpl_total_calls[fn] += 1

    lines = []
    lines.append(f"drivers: {len(results)}   elapsed: {time.time() - started:.0f}s")
    lines.append("status:")
    for s, c in by_status.most_common():
        lines.append(f"  {s:<22} {c:4d}")
    lines.append("")
    lines.append(f"clean returned journals (0 warn/error/unimpl): {len(clean)}")
    lines.append(f"returned with 0 warnings and 0 errors:         {len(returned_clean_journal)}")
    lines.append("")
    lines.append("returned status values:")
    st = Counter(r["returned_status"] for r in results if r["status"] == "returned")
    for s, c in st.most_common(15):
        lines.append(f"  {s or '(none)':<12} {c:4d}")

    lines.append("")
    lines.append("failures by status:")
    for s in ("map-failed", "unhandled-exception", "entry-hung", "outer-timeout", "other", "harness-error"):
        names = [r["driver"] for r in results if r["status"] == s]
        if names:
            shown = ", ".join(names[:20]) + (" ..." if len(names) > 20 else "")
            lines.append(f"  {s} ({len(names)}): {shown}")

    lines.append("")
    lines.append("top error lines (drivers affected):")
    for e, c in sorted(err_drivers.items(), key=lambda kv: (-kv[1], kv[0]))[:25]:
        lines.append(f"  {c:4d}  {e}   [{err_examples[e]}]")

    lines.append("")
    lines.append("top unimplemented functions (drivers, calls):")
    for fn, c in sorted(unimpl_drivers.items(), key=lambda kv: (-kv[1], kv[0]))[:40]:
        lines.append(f"  {c:4d} drivers {unimpl_total_calls[fn]:5d} calls  {fn}")

    lines.append("")
    lines.append("top warnings (drivers affected):")
    for w, c in sorted(warn_drivers.items(), key=lambda kv: (-kv[1], kv[0]))[:25]:
        lines.append(f"  {c:4d}  {w}   [{warn_examples[w]}]")

    report = "\n".join(lines) + "\n"
    (out_dir / "summary.txt").write_text(report, encoding="utf-8")
    print()
    print(report)
    print(f"logs: {log_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
