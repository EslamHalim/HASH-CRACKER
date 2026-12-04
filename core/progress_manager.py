from collections import deque
import threading
import time

from core.models import ProgressSnapshot


class ProgressManager:
    def __init__(self, total_candidates: int | None = None):
        self.started = time.monotonic()
        self.total_candidates = total_candidates
        self.bytes_counted = 0
        self.total_bytes = None
        self._tested = 0
        self._skipped = 0
        self._lock = threading.Lock()
        self._samples = deque([(self.started, 0, 0)], maxlen=64)
        self._search_started = self.started

    def begin_search(self, total: int | None) -> None:
        with self._lock:
            self.total_candidates = total
            self._search_started = time.monotonic()
            self._samples.clear()
            self._samples.append((self._search_started, 0, 0))

    def increment(self, tested: int = 1, skipped: int = 0) -> None:
        with self._lock:
            self._tested += tested
            self._skipped += skipped

    def snapshot(self, status: str = "running") -> ProgressSnapshot:
        now = time.monotonic()
        elapsed = max(now - self.started, 0.0)
        with self._lock:
            tested, skipped, total = self._tested, self._skipped, self.total_candidates
            if now - self._samples[-1][0] >= 0.1:
                self._samples.append((now, tested, tested + skipped))
            while len(self._samples) > 2 and self._samples[1][0] < now - 2:
                self._samples.popleft()
            sample_time, sample_tested, sample_processed = self._samples[0]
            interval = now - sample_time
            current = (tested - sample_tested) / interval if interval > 0 else 0.0
            processed_rate = (tested + skipped - sample_processed) / interval if interval > 0 else 0.0
        remaining = None if total is None else max(total - tested - skipped, 0)
        percent = None if total is None else (100.0 if total == 0 else min(100.0, 100 * (tested + skipped) / total))
        eta = None
        if remaining == 0:
            eta = 0.0
        elif status == "running" and remaining is not None and processed_rate > 0:
            eta = remaining / processed_rate
        return ProgressSnapshot(
            tested, elapsed, tested / elapsed if elapsed else 0.0, total, status,
            skipped, remaining, percent, eta, current,
            self.bytes_counted, self.total_bytes,
        )
