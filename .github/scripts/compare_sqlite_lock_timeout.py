#!/usr/bin/env python3
"""Compare precompiled base/current migration test binaries under identical load.

Compile each with: go test -buildvcs=false -race -c ./internal/migrations -o PATH
This only runs TestSQLiteLockWaitIsBounded, using disposable SQLite fixtures.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--current", required=True, type=Path)
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.count < 1 or args.workers < 1:
        parser.error("count and workers must be positive")
    env = dict(os.environ, GOAUTH_TEST_DRIVER="sqlite", GOMAXPROCS="4", GORACE="atexit_sleep_ms=0")
    target = "TestSQLiteLockWaitIsBounded"
    binaries = {"base": args.base.resolve(), "current": args.current.resolve()}

    def run(label):
        started = time.monotonic()
        result = subprocess.run([str(binaries[label]), "-test.run=^"+target+"$", "-test.count=1", "-test.v"], env=env, capture_output=True, text=True, timeout=60)
        output = result.stdout + result.stderr
        passed = result.returncode == 0 and "--- PASS: " + target in output
        return {"tree": label, "passed": passed, "seconds": time.monotonic()-started, "output": output if not passed else ""}

    for label in binaries:
        for _ in range(4):
            result = run(label)
            if not result["passed"]:
                print("Warmup failure: " + json.dumps(result), flush=True)
    jobs = [label for label in binaries for _ in range(args.count)]
    random.Random(42).shuffle(jobs)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(run, jobs))
    summary = {}
    for label in binaries:
        selected = [r for r in results if r["tree"] == label]
        failures = sum(not r["passed"] for r in selected)
        summary[label] = {"runs": len(selected), "failures": failures, "failure_rate": failures/len(selected)}
    artifact = {"workers": args.workers, "GOMAXPROCS": 4, "race": True, "shuffle_seed": 42, "warmups_excluded_per_tree": 4, "summary": summary, "results": results}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(artifact, indent=2)+"\n")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
