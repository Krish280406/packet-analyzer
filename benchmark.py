#!/usr/bin/env python3
"""
Run both engines on a pcap and compare speed and results.

  mvn -q clean compile
  python3 benchmark.py big_test.pcap --app YouTube --runs 3 --threads 1,2,4,8

Times include JVM start-up. Every run of a rule should drop the same number
of packets, and the script tells you if they do not.
"""

import argparse
import re
import statistics
import subprocess
import sys
import time

CLASSES = "target/classes"
OUT = "bench_out.pcap"


def run(cmd):
    start = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True)
    seconds = time.perf_counter() - start
    if p.returncode != 0:
        print("Command failed:", " ".join(cmd))
        print(p.stdout[-800:])
        print(p.stderr[-800:])
        sys.exit(1)
    dropped = re.search(r"Dropped:\s+(\d+)", p.stdout)
    if not dropped:
        print("Could not find Dropped in the output of:", " ".join(cmd))
        sys.exit(1)
    return seconds, int(dropped.group(1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--app", default="YouTube")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--threads", default="1,2,4,8")
    args = ap.parse_args()

    configs = [("single", ["java", "-cp", CLASSES, "com.dpi.engine.DPIEngine",
                           args.pcap, OUT, "--block-app", args.app])]
    for t in args.threads.split(","):
        t = t.strip()
        configs.append((f"multi x{t}", ["java", "-cp", CLASSES,
                                        "com.dpi.engine.MultiThreadedDPIEngine",
                                        args.pcap, OUT, "--threads", t,
                                        "--block-app", args.app]))

    print(f"{'engine':<10} {'median s':>9} {'best s':>8}   dropped values seen")
    reference = None
    consistent = True
    for name, cmd in configs:
        times, drops = [], set()
        for _ in range(args.runs):
            seconds, dropped = run(cmd)
            times.append(seconds)
            drops.add(dropped)
        if reference is None:
            reference = drops
        if drops != reference:
            consistent = False
        print(f"{name:<10} {statistics.median(times):>9.2f} {min(times):>8.2f}   {sorted(drops)}")

    print()
    print("All engines agree on every run" if consistent
          else "MISMATCH: results differ between runs or engines")


if __name__ == '__main__':
    main()
