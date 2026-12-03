"""Run frozen M4 regressions with a correctly ordered external cleanup oracle.

The old observer sampled PID presence before job presence. A legitimate Wait
and cleanup between those reads could be reported as a reversed order. Keep
the frozen product and driver, replace only that observer, and retain bounds.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time


def identity(pid):
    try:
        # comm can contain spaces or ')'; the final ')' terminates field 2.
        rest = Path("/proc", str(pid), "stat").read_text().rsplit(")", 1)[1].split()
        return int(rest[19])  # field 22: starttime; rest begins at field 3.
    except (FileNotFoundError, ProcessLookupError):
        # Linux procfs may return ESRCH after open but before read as the
        # process exits. Permission/I/O failures must still fail the observer.
        return None


def challenge(output):
    output.mkdir(parents=True, exist_ok=False)
    results = []
    for name, orderly in (("wait-then-cleanup", True), ("cleanup-while-alive", False)):
        job = output / name
        job.mkdir()
        process = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
        try:
            original = identity(process.pid)
            assert original is not None
            old_alive = identity(process.pid) == original
            if orderly:
                process.stdin.close()
                process.wait(timeout=5)
            job.rmdir()
            old_present = job.exists()
            new_present = job.exists()
            new_alive = identity(process.pid) == original
            old_violation, new_violation = old_alive and not old_present, new_alive and not new_present
            assert old_violation and new_violation == (not orderly)
            results.append({"case": name, "original_observer_reports_violation": old_violation,
                            "ordered_observer_reports_violation": new_violation, "status": "PASS"})
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            if job.exists():
                job.rmdir()
    (output / "summary.json").write_text(json.dumps({"status": "PASS", "checks": results}, indent=2))


def main(args):
    sys.path.insert(0, str(args.source / "tests/integration/m4"))
    import extended_acceptance as driver
    starts = {}
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    challenge(output / "observer-challenges")
    original_wait_ack = driver.wait_ack

    def wait_ack(cell, nonce, timeout=10):
        row = original_wait_ack(cell, nonce, timeout)
        started = identity(row["pid"])
        assert started is not None, "Actual ACK sensor disappeared before identity capture"
        starts[row["pid"]] = started
        row["proc_start_ticks"] = started
        return row

    def wait_absent(pid, job, timeout=12):
        expected = starts[pid]
        deadline = time.monotonic() + timeout
        observations = []
        while time.monotonic() < deadline:
            start = time.monotonic_ns()
            present = job.exists()  # Observe cleanup first, then the same PID incarnation.
            after_job_read = time.monotonic_ns()
            actual = identity(pid)
            end = time.monotonic_ns()
            alive = actual == expected
            row = {"pid": pid, "proc_start_ticks": expected, "job": str(job),
                   "sample_begin_monotonic_ns": start, "job_read_monotonic_ns": after_job_read,
                   "process_read_monotonic_ns": end, "job_present": present,
                   "same_process_present": alive, "observed_start_ticks": actual}
            observations.append(row)
            if (not present and alive) or (not present and not alive):
                with (output / "cleanup-observations.jsonl").open("a") as stream:
                    stream.write(json.dumps({"pid": pid, "observations": observations}) + "\n")
                assert not alive, "Job absent before read of the same live sensor incarnation"
                return
            time.sleep(.002)
        raise AssertionError("Retired sensor/job did not disappear within deadline")

    driver.wait_ack, driver.wait_absent = wait_ack, wait_absent
    args.seconds, args.minimum, args.warmup, args.protocol = 0, 1, 0, "h2"
    driver.run_isolation(args)
    driver.run_generation_fence(args)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--worker-config", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--cycles", type=int, default=100)
    main(parser.parse_args())
