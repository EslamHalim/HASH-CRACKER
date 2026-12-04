import hmac
import queue
import sys
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable
from datetime import datetime, timezone

from config import DEFAULT_BATCH_SIZE, DEDUPE_WINDOW, MAX_BATCH_BYTES, MAX_DEDUPE_BYTES
from core.hash_engine import compute_hash, get_hasher
from core.models import AttackResult, ProgressSnapshot
from core.progress_manager import ProgressManager
from core.validator import validate_batch_size, validate_workers


def run_candidates(
    candidates: Iterable[str], target_hash: str, algorithm: str, *,
    attack_type: str, wordlist: str | None, workers: int,
    extra_algorithms: tuple[str, ...] = (),
    total_candidates: int | None = None, max_seconds: float | None = None,
    deduplicate: bool = False, batch_size: int = DEFAULT_BATCH_SIZE,
    cancel_event: threading.Event | None = None,
    on_progress: Callable[[ProgressSnapshot], None] | None = None,
    prepare_total: Callable | None = None, source_check: Callable | None = None,
) -> AttackResult:
    validate_workers(workers)
    validate_batch_size(batch_size)
    if type(deduplicate) is not bool:
        raise ValueError("deduplicate must be a boolean.")
    # One hasher per candidate algorithm, primary first; tried in order per candidate so an
    # ambiguous format (e.g. MD5/NTLM) is resolved automatically in a single pass, no manual pick.
    hashers = [(algorithm, get_hasher(algorithm))] + [(name, get_hasher(name)) for name in extra_algorithms]
    session_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    progress = ProgressManager(total_candidates)
    deadline = progress.started + max_seconds if max_seconds is not None else None
    work: queue.Queue[list[str]] = queue.Queue(maxsize=workers * 2)
    stop = threading.Event()
    source_done = threading.Event()
    cancelled = threading.Event()
    timed_out = threading.Event()
    state_lock = threading.Lock()
    recovered: list[str] = []
    recovered_algorithm: list[str] = []
    errors: list[Exception] = []
    threads = []

    def should_stop() -> bool:
        if stop.is_set():
            return True
        if cancel_event is not None and cancel_event.is_set():
            cancelled.set()
            stop.set()
        elif deadline is not None and time.monotonic() >= deadline:
            timed_out.set()
            stop.set()
        return stop.is_set()

    def worker() -> None:
        while not should_stop():
            try:
                batch = work.get(timeout=0.02)
            except queue.Empty:
                if source_done.is_set():
                    return
                continue
            completed = 0
            last_flush = time.monotonic()
            try:
                for candidate in batch:
                    if should_stop():
                        break
                    matched = None
                    for name, hash_fn in hashers:
                        if hmac.compare_digest(hash_fn(candidate), target_hash):
                            matched = name
                            break
                    completed += 1
                    if matched is not None:
                        if not hmac.compare_digest(compute_hash(candidate, matched), target_hash):
                            raise RuntimeError("Recovered candidate verification failed.")
                        with state_lock:
                            if not recovered:
                                recovered.append(candidate)
                                recovered_algorithm.append(matched)
                        stop.set()
                        break
                    now = time.monotonic()
                    if completed >= 64 or now - last_flush >= 0.05:
                        progress.increment(completed)
                        completed = 0
                        last_flush = now
            except Exception as exc:
                with state_lock:
                    errors.append(exc)
                stop.set()
            finally:
                progress.increment(completed)
                work.task_done()

    last_update = 0.0

    def emit(force: bool = False, status: str = "running") -> None:
        nonlocal last_update
        now = time.monotonic()
        if on_progress is not None and (force or now - last_update >= 0.1):
            on_progress(progress.snapshot(status))
            last_update = now

    def submit(batch: list[str]) -> None:
        while not should_stop():
            try:
                work.put(batch, timeout=0.02)
                return
            except queue.Full:
                emit()

    try:
        if prepare_total is not None:
            emit(force=True, status="counting")
            total_candidates = prepare_total(progress, should_stop, emit)
        progress.begin_search(total_candidates)
        if not should_stop():
            for i in range(workers):
                thread = threading.Thread(target=worker, name=f"audit-{session_id[:8]}-{i}")
                thread.start()
                threads.append(thread)
            emit(force=True)
            iterator = iter(candidates)
            recent: set[str] = set()
            order: deque[tuple[str, int]] = deque()
            recent_bytes = 0
            batch: list[str] = []
            batch_bytes = 0
            skipped = 0
            try:
                while not should_stop():
                    try:
                        candidate = next(iterator)
                    except StopIteration:
                        break
                    size = sys.getsizeof(candidate) + 64
                    if deduplicate:
                        if candidate in recent:
                            skipped += 1
                            if skipped >= 64:
                                progress.increment(0, skipped)
                                skipped = 0
                            emit()
                            continue
                        while order and (len(order) >= DEDUPE_WINDOW or recent_bytes + size > MAX_DEDUPE_BYTES):
                            oldest, old_size = order.popleft()
                            recent.remove(oldest)
                            recent_bytes -= old_size
                        if size <= MAX_DEDUPE_BYTES:
                            recent.add(candidate)
                            order.append((candidate, size))
                            recent_bytes += size
                    if batch and (len(batch) >= batch_size or batch_bytes + size > MAX_BATCH_BYTES):
                        submit(batch)
                        batch = []
                        batch_bytes = 0
                    batch.append(candidate)
                    batch_bytes += size
                    if len(batch) >= batch_size:
                        submit(batch)
                        batch = []
                        batch_bytes = 0
                    emit()
                if batch and not should_stop():
                    submit(batch)
            finally:
                progress.increment(0, skipped)
        source_done.set()
        while any(thread.is_alive() for thread in threads):
            should_stop()
            for thread in threads:
                thread.join(timeout=0.01)
            emit()
    except KeyboardInterrupt:
        cancelled.set()
        stop.set()
    except BaseException:
        stop.set()
        raise
    finally:
        source_done.set()
        for thread in threads:
            thread.join()
    if errors:
        emit(force=True, status="error")
        raise errors[0]
    if source_check is not None:
        source_check()
    status = "found" if recovered else "cancelled" if cancelled.is_set() else "time_limit" if timed_out.is_set() else "not_found"
    snapshot = progress.snapshot(status)
    if on_progress is not None:
        on_progress(snapshot)
    final_algorithm = recovered_algorithm[0] if recovered_algorithm else algorithm
    return AttackResult(
        session_id, created_at, target_hash, final_algorithm, attack_type, wordlist,
        snapshot.candidates_tested, snapshot.duration_seconds, snapshot.candidates_per_second,
        status, recovered[0] if recovered else None, snapshot.total_candidates,
        snapshot.duplicates_skipped, snapshot.remaining_candidates,
        snapshot.completion_percent, snapshot.eta_seconds,
    )
