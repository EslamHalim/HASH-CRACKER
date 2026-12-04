import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.dictionary_attack import run_dictionary
from core.hash_engine import compute_hash
from core.validator import validate_batch_size

STRESS_RECORD_BYTES = 216
STRESS_BLOCK_RECORDS = 4096
STRESS_SIZES = {"small": 100_000, "large": 5_000_000}
MEMORY_SCALING_TOLERANCE_BYTES = 64 * 1024 * 1024


def positive_integer(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use a positive integer.") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("Use a positive integer.")
    return number


def batch_size_argument(value):
    try:
        return validate_batch_size(int(value))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(description="Measure real offline dictionary throughput; no universal threading speedup assumed.")
    parser.add_argument("--candidates", type=positive_integer, default=10_000,
                        help="Ordinary benchmark size (positive; no one-million script cap).")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--batch-size", type=batch_size_argument, default=1024)
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "benchmark_results.json")
    parser.add_argument("--stress", action="store_true",
                        help="Physically generate 100,000 and 5,000,000 paired 216-byte records; use fresh child processes.")
    parser.add_argument("--stress-dir", type=Path,
                        help="New evidence directory; default output/upgrade-stress-<UTC timestamp>.")
    parser.add_argument("--_stress-child", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not 1 <= args.repeats <= 10:
        parser.error("Use 1..10 repeats.")
    if not args.stress and args.stress_dir is not None:
        parser.error("--stress-dir requires --stress.")
    if not args.stress and args._stress_child is None and args.output.exists():
        parser.error("Output already exists; choose a new filename.")
    return args


def process_memory():
    """Kernel-observed process RSS/WorkingSet high-water mark, not tracemalloc."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, ctypes.c_size_t) for name in (
                    "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                    "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                    "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE,
                                               ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        if not psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
            raise ctypes.WinError(ctypes.get_last_error())
        return {"method": "ctypes GetProcessMemoryInfo: WorkingSetSize / PeakWorkingSetSize",
                "rss_bytes": counters.WorkingSetSize, "peak_rss_bytes": counters.PeakWorkingSetSize,
                "current_rss_method": "WorkingSetSize"}
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak = int(peak if sys.platform == "darwin" else peak * 1024)
    if sys.platform.startswith("linux"):
        with Path("/proc/self/statm").open("r", encoding="ascii") as stream:
            current = int(stream.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        current_method = "/proc/self/statm resident pages"
    else:
        # ru_maxrss is still an actual OS measurement; identify the baseline as a peak.
        current = peak
        current_method = "resource.ru_maxrss (import high-water RSS, not instantaneous RSS)"
    return {"method": "resource.getrusage(RUSAGE_SELF).ru_maxrss",
            "rss_bytes": current, "peak_rss_bytes": peak, "current_rss_method": current_method}


def stress_record(number):
    prefix = f"FictionalUpgradeStress-{number // 2:012d}-".encode("ascii")
    return prefix + b"x" * (STRESS_RECORD_BYTES - 1 - len(prefix)) + b"\n"


def write_evidence(path, document):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(document, stream, indent=2, allow_nan=False)
        stream.write("\n")


def generate_stress_file(path, records):
    started = time.perf_counter()
    digest = hashlib.sha256()
    written = 0
    with path.open("xb") as stream:
        for start in range(0, records, STRESS_BLOCK_RECORDS):
            block = bytearray()
            for number in range(start, min(start + STRESS_BLOCK_RECORDS, records), 2):
                record = stress_record(number)
                if len(record) != STRESS_RECORD_BYTES or record.count(b"\n") != 1:
                    raise RuntimeError("Synthetic record width/newline validation failed.")
                block.extend(record)
                block.extend(record)
            stream.write(block)
            digest.update(block)
            written += len(block)
    if written != records * STRESS_RECORD_BYTES or path.stat().st_size != written:
        raise RuntimeError("Physical synthetic file size validation failed.")
    return {"path": str(path.resolve()), "physical_records": records,
            "record_bytes_including_lf": STRESS_RECORD_BYTES, "size_bytes": written,
            "sha256": digest.hexdigest(), "generation_elapsed_seconds": time.perf_counter() - started,
            "generation_max_block_bytes": STRESS_BLOCK_RECORDS * STRESS_RECORD_BYTES,
            "unique_candidates": records // 2, "adjacent_duplicates": records // 2,
            "synthetic": True, "external_dataset": False, "deleted_after_checks": False}


def stress_child(config):
    baseline = process_memory()  # After engine imports, before file access / hashing.
    records = config["records"]
    expected_bytes = records * STRESS_RECORD_BYTES
    path = Path(config["wordlist"])
    if path.stat().st_size != expected_bytes:
        raise RuntimeError("Child input has an unexpected physical size.")
    case = config["case"]
    target = compute_hash(stress_record(records - 1)[:-1].decode("ascii")
                          if case == "late_match" else "AbsentFromUpgradeStress!", "sha256")
    cancel = threading.Event()
    threads_before = {thread.ident for thread in threading.enumerate()}
    samples = {}
    callback_count = 0
    previous_tested = previous_skipped = previous_bytes = 0
    max_current_rate = 0.0
    cancellation_trigger = None

    def check(condition, message):
        if not condition:
            raise RuntimeError(message)

    def on_progress(snapshot):
        nonlocal callback_count, previous_tested, previous_skipped, previous_bytes
        nonlocal max_current_rate, cancellation_trigger
        callback_count += 1
        tested, skipped, total = (snapshot.candidates_tested, snapshot.duplicates_skipped,
                                  snapshot.total_candidates)
        check(previous_tested <= tested and previous_skipped <= skipped,
              "Progress counters regressed.")
        check(previous_bytes <= snapshot.bytes_counted <= expected_bytes,
              "Binary pre-count byte progress is invalid.")
        check(snapshot.total_bytes in (None, expected_bytes), "Progress total_bytes is invalid.")
        check(0 <= tested + skipped <= records, "Progress exceeds physical raw records.")
        for rate in (snapshot.current_candidates_per_second, snapshot.candidates_per_second):
            check(math.isfinite(rate) and rate >= 0, "Progress rate is not a real finite rate.")
        if total is None:
            check(tested == skipped == 0 and snapshot.remaining_candidates is None
                  and snapshot.completion_percent is None, "Unknown counting total was fabricated.")
        else:
            check(total == records, "Total does not include every raw record.")
            check(snapshot.remaining_candidates == records - tested - skipped,
                  "Remaining does not account for tested and skipped records.")
            check(math.isclose(snapshot.completion_percent, 100 * (tested + skipped) / records),
                  "Percentage does not account for tested and skipped records.")
            check(snapshot.bytes_counted == expected_bytes, "Hashing began before exact byte pre-count.")
        previous_tested, previous_skipped, previous_bytes = tested, skipped, snapshot.bytes_counted
        max_current_rate = max(max_current_rate, snapshot.current_candidates_per_second)
        value = snapshot.to_dict()  # Snapshots have counters only; never serialize AttackResult secrets.
        samples.setdefault("first", value)
        if snapshot.status == "counting":
            samples["last_counting"] = value
            if snapshot.bytes_counted:
                samples.setdefault("first_counting_with_bytes", value)
        if snapshot.status == "running":
            samples.setdefault("first_running", value)
            if tested:
                samples.setdefault("first_active_hashing", value)
                samples["last_active_hashing"] = value
        samples["final"] = value
        should_cancel = ((case == "cancel_counting" and snapshot.status == "counting"
                          and snapshot.bytes_counted > 0)
                         or (case == "cancel_hashing" and snapshot.status == "running" and tested >= 1024))
        if should_cancel and not cancel.is_set():
            cancellation_trigger = value
            cancel.set()

    started = time.perf_counter()
    result = run_dictionary(target, "sha256", path, workers=config["workers"],
                            batch_size=config["batch_size"], deduplicate=True,
                            cancel_event=cancel, on_progress=on_progress)
    elapsed = time.perf_counter() - started
    memory = process_memory()
    new_threads = [thread.name for thread in threading.enumerate() if thread.ident not in threads_before]
    audit_threads = [thread.name for thread in threading.enumerate() if thread.name.startswith("audit-")]
    check(not new_threads and not audit_threads, "Worker threads were not cleaned up.")
    check(callback_count > 1 and samples["first"]["status"] == "counting", "Counting callbacks missing.")
    check(samples["final"]["status"] == result.status, "Final progress/result status mismatch.")
    for field in ("total_candidates", "candidates_tested", "duplicates_skipped",
                  "remaining_candidates", "completion_percent"):
        check(samples["final"][field] == getattr(result, field), "Final counters/result disagree.")
    recovered_verified = None
    if case == "not_found":
        check(result.status == "not_found" and result.recovered_candidate is None,
              "Absent-target search did not finish not_found.")
        check(result.total_candidates == records and result.candidates_tested == records // 2
              and result.duplicates_skipped == records // 2 and result.remaining_candidates == 0
              and result.completion_percent == 100, "Full-file paired accounting failed.")
    elif case == "late_match":
        expected = stress_record(records - 1)[:-1].decode("ascii")
        recovered_verified = (result.recovered_candidate == expected
                              and compute_hash(result.recovered_candidate, "sha256") == target)
        check(result.status == "found" and recovered_verified, "Final synthetic candidate recovery failed.")
        check(0 < result.candidates_tested <= records // 2, "Late match tested count is invalid.")
    elif case == "cancel_counting":
        check(result.status == "cancelled" and cancellation_trigger is not None,
              "Counting cancellation did not trigger.")
        check(result.total_candidates is None and result.candidates_tested == 0
              and result.duplicates_skipped == 0 and result.remaining_candidates is None
              and result.completion_percent is None, "Counting cancellation reported a partial total.")
        check(0 < samples["final"]["bytes_counted"] < expected_bytes
              and "first_running" not in samples, "Counting cancellation started hashing.")
    elif case == "cancel_hashing":
        check(result.status == "cancelled" and cancellation_trigger is not None,
              "Hashing cancellation did not trigger.")
        check(result.total_candidates == records and 0 < result.candidates_tested < records
              and result.remaining_candidates > 0, "Hashing cancellation counters are invalid.")
    else:
        raise ValueError("Unknown stress case.")
    return {"passed": True, "case": case, "pid": os.getpid(), "python": platform.python_version(),
            "platform": platform.platform(), "algorithm": "sha256", "workers": config["workers"],
            "batch_size": config["batch_size"], "deduplicate": True, "wordlist_bytes": expected_bytes,
            "physical_records": records, "status": result.status,
            "total_candidates": result.total_candidates, "candidates_tested": result.candidates_tested,
            "duplicates_skipped": result.duplicates_skipped, "remaining_candidates": result.remaining_candidates,
            "completion_percent": result.completion_percent, "elapsed_seconds": elapsed,
            "engine_duration_seconds": result.duration_seconds,
            "actual_tested_per_wall_second": result.candidates_tested / elapsed,
            "engine_candidates_per_second": result.candidates_per_second,
            "baseline_import_memory": baseline, "memory_after_run": memory,
            "peak_increase_over_import_peak_bytes": max(0, memory["peak_rss_bytes"] - baseline["peak_rss_bytes"]),
            "worker_threads_cleaned": True, "new_live_threads": new_threads,
            "recovered_candidate_equality_and_hash_verified": recovered_verified,
            "progress_callback_count": callback_count, "max_observed_current_candidates_per_second": max_current_rate,
            "progress_snapshots": samples, "cancellation_trigger": cancellation_trigger,
            "validation": "All observed snapshots validated: monotonic actual hashes/skips/bytes, exact raw totals, remaining/percentage including skips, finite current rates; final counters and thread cleanup checked.",
            "candidate_and_target_values_recorded": False}


def run_stress(args):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    directory = (args.stress_dir or ROOT / "output" / f"upgrade-stress-{timestamp}").resolve()
    directory.mkdir(parents=True, exist_ok=False)
    document = {"created_at": datetime.now(timezone.utc).isoformat(), "python": platform.python_version(),
                "platform": platform.platform(), "processor": platform.processor(), "batch_size": args.batch_size,
                "invocation": [sys.executable, str(Path(__file__).resolve()), *sys.argv[1:]],
                "benchmark_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "method": "Physically generated synthetic files: 100,000 and 5,000,000 records, exactly 216 bytes each including LF; candidate identity is n//2. The large file physically contains five million records, NOT one billion. No special billion-record fixture or external dataset. Each case runs in a fresh Python process; wall time includes binary pre-count and worker startup/shutdown. OS caches may be warm.",
                "memory_scope": "Kernel process peak WorkingSet/RSS since process creation, plus engine-import baseline; not tracemalloc. Does not include system file cache. Scaling conclusions apply only to these observed files, workers and this machine, not arbitrary billion-record inputs.",
                "memory_scaling_tolerance_bytes": MEMORY_SCALING_TOLERANCE_BYTES,
                "candidate_and_target_values_recorded": False, "files": {}, "results": [],
                "memory_comparisons": [], "passed": False}
    write_evidence(directory / "manifest.json", document)
    try:
        for size, records in STRESS_SIZES.items():
            path = directory / f"synthetic-{size}.txt"
            metadata = generate_stress_file(path, records)
            document["files"][size] = metadata
            write_evidence(directory / f"{size}-generated.json", metadata)
            cases = [("not_found", workers) for workers in (1, 4)]
            if size == "large":
                cases.extend((case, 4) for case in ("late_match", "cancel_hashing", "cancel_counting"))
            for case, workers in cases:
                config = {"wordlist": str(path), "records": records, "workers": workers,
                          "batch_size": args.batch_size, "case": case}
                started = time.perf_counter()
                completed = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                            "--_stress-child", json.dumps(config)],
                                           capture_output=True, text=True, timeout=1800)
                process_elapsed = time.perf_counter() - started
                try:
                    row = json.loads(completed.stdout)
                except json.JSONDecodeError as exc:
                    # Do not persist arbitrary stdout/stderr that could contain candidate values.
                    raise RuntimeError(f"Stress child did not return JSON (exit {completed.returncode}).") from exc
                row["file_size"] = size
                row["fresh_process_elapsed_seconds"] = process_elapsed
                row["exit_code"] = completed.returncode
                write_evidence(directory / f"{size}-{case}-w{workers}.json", row)
                document["results"].append(row)
                if completed.returncode != 0 or not row.get("passed"):
                    raise RuntimeError(f"Stress child failed: {size}/{case}/w{workers}; see child evidence.")
                print(f"{size:5} | {case:15} | {workers} workers | tested {row['candidates_tested']:,} | "
                      f"{row['elapsed_seconds']:.3f}s | peak {row['memory_after_run']['peak_rss_bytes'] / 1048576:.2f} MiB",
                      flush=True)
            # Re-hash the physical file before individually deleting ONLY our synthetic file.
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                while block := stream.read(STRESS_BLOCK_RECORDS * STRESS_RECORD_BYTES):
                    digest.update(block)
            metadata["size_bytes_before_cleanup"] = path.stat().st_size
            metadata["sha256_before_cleanup"] = digest.hexdigest()
            if metadata["size_bytes_before_cleanup"] != metadata["size_bytes"] or digest.hexdigest() != metadata["sha256"]:
                raise RuntimeError("Synthetic file changed before cleanup.")
            path.unlink()
            metadata["deleted_after_checks"] = True
            write_evidence(directory / f"{size}-cleanup.json", metadata)
        for workers in (1, 4):
            small, large = [next(row for row in document["results"]
                                 if row["file_size"] == size and row["case"] == "not_found"
                                 and row["workers"] == workers) for size in ("small", "large")]
            delta = large["memory_after_run"]["peak_rss_bytes"] - small["memory_after_run"]["peak_rss_bytes"]
            adjusted_delta = large["peak_increase_over_import_peak_bytes"] - small["peak_increase_over_import_peak_bytes"]
            document["memory_comparisons"].append({"workers": workers, "physical_input_byte_ratio": 50,
                "small_peak_rss_bytes": small["memory_after_run"]["peak_rss_bytes"],
                "large_peak_rss_bytes": large["memory_after_run"]["peak_rss_bytes"],
                "large_minus_small_peak_rss_bytes": delta,
                "large_minus_small_baseline_adjusted_peak_bytes": adjusted_delta,
                "observed_bounded_scaling_within_tolerance": delta <= MEMORY_SCALING_TOLERANCE_BYTES
                    and adjusted_delta <= MEMORY_SCALING_TOLERANCE_BYTES})
        document["passed"] = all(row["observed_bounded_scaling_within_tolerance"]
                                 for row in document["memory_comparisons"])
        if not document["passed"]:
            raise RuntimeError("Measured memory growth exceeded the declared 64 MiB scaling tolerance.")
    except Exception as exc:
        document["error"] = {"type": type(exc).__name__, "message": str(exc)}
        write_evidence(directory / "summary.json", document)
        print(f"Stress failed; evidence: {directory}", file=sys.stderr)
        raise
    write_evidence(directory / "summary.json", document)
    print(f"Stress passed; evidence: {directory}", flush=True)


def main(argv=None):
    args = parse_arguments(argv)
    if args._stress_child is not None:
        try:
            result = stress_child(json.loads(args._stress_child))
        except Exception as exc:
            result = {"passed": False, "error_type": type(exc).__name__, "message": str(exc),
                      "trace": [{"file": frame.filename, "line": frame.lineno, "function": frame.name}
                                for frame in traceback.extract_tb(exc.__traceback__)],
                      "candidate_and_target_values_recorded": False}
        print(json.dumps(result, allow_nan=False))
        return 0 if result["passed"] else 1
    if args.stress:
        run_stress(args)
        return 0
    rows = []
    with tempfile.TemporaryDirectory(prefix="hashscope-benchmark-") as directory:
        wordlist = Path(directory) / "synthetic.txt"
        with wordlist.open("w", encoding="utf-8", newline="\n") as stream:
            for number in range(args.candidates):
                stream.write(f"FictionalBenchmark-{number:08d}!\n")
        for algorithm in ("md5", "sha256", "ntlm"):
            target = compute_hash("NotInTheSyntheticBenchmark!", algorithm)
            for workers in (1, 2, 4, 8):
                results = [run_dictionary(target, algorithm, wordlist, workers=workers,
                                          batch_size=args.batch_size) for _ in range(args.repeats)]
                if any(result.status != "not_found" or result.candidates_tested != args.candidates for result in results):
                    raise RuntimeError("Benchmark did not process the expected candidate count.")
                median = statistics.median(result.candidates_per_second for result in results)
                rows.append({"algorithm": algorithm, "workers": workers, "candidates_per_run": args.candidates, "repeats": args.repeats, "median_candidates_per_second": median, "durations_seconds": [result.duration_seconds for result in results]})
                print(f"{algorithm:6} | {workers} worker(s) | median {median:,.0f} candidates/s")
    document = {
        "created_at": datetime.now(timezone.utc).isoformat(), "python": platform.python_version(),
        "platform": platform.platform(), "processor": platform.processor(), "batch_size": args.batch_size,
        "method": "Synthetic UTF-8 wordlist, absent target, bounded streaming queue, wall-clock time including worker startup and shutdown. Warm OS caches; not a GPU or pure hash primitive benchmark.",
        "caveat": "Small-input hashing, GIL, locks, queues and disk access can make extra threads slower. Results apply only to this machine and run.",
        "results": rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(document, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
