import threading

import pytest

from config import MAX_CANDIDATE_BYTES
from core.dictionary_attack import run_dictionary
from core.hash_engine import compute_hash


def make_wordlist(tmp_path, content):
    path = tmp_path / "words.txt"
    path.write_text(content, encoding="utf-8")
    return path


def assert_workers_stopped():
    assert not [thread.name for thread in threading.enumerate() if thread.name.startswith("audit-")]


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256", "sha512", "ntlm"])
@pytest.mark.parametrize("workers", [1, 4])
def test_success(tmp_path, algorithm, workers):
    path = make_wordlist(tmp_path, "first\nLab-Orbit!27\nlast\n")
    progress = []
    result = run_dictionary(compute_hash("Lab-Orbit!27", algorithm), algorithm, path, workers=workers, on_progress=progress.append)
    assert result.status == "found"
    assert result.recovered_candidate == "Lab-Orbit!27"
    assert 1 <= result.candidates_tested <= 3
    assert progress[-1].status == "found"
    assert result.duration_seconds > 0
    assert result.total_candidates == 3
    assert_workers_stopped()


@pytest.mark.parametrize("newline,bom", [(b"\n", b""), (b"\r\n", b"\xef\xbb\xbf")])
@pytest.mark.parametrize("batch_size", [1, 1024, 8192])
def test_required_md5_password_at_fourth_record(tmp_path, newline, bom, batch_size):
    path = tmp_path / "md5-five.txt"
    contents = bom + newline.join([b"admin123", b"hello123", b"test123", b"password", b"qwerty123"]) + newline
    path.write_bytes(contents)
    snapshots = []
    result = run_dictionary("5f4dcc3b5aa765d61d8327deb882cf99", "md5", path,
                            workers=1, batch_size=batch_size, on_progress=snapshots.append)
    assert result.status == "found"
    assert result.recovered_candidate == "password"
    assert result.candidates_tested == 4
    assert result.total_candidates == 5
    assert result.wordlist == path.name
    assert result.wordlist_size_bytes == len(contents)
    assert result.remaining_candidates == 1
    assert result.completion_percent == 80
    assert snapshots[-1].total_bytes == len(contents)
    assert path.read_bytes() == contents
    assert_workers_stopped()


@pytest.mark.parametrize("workers", [1, 4])
def test_real_one_hundred_thousand_unique_records(tmp_path, workers):
    path = tmp_path / "large.txt"
    with path.open("wb") as stream:
        for index in range(100000):
            stream.write(f"FictionalMD5-{index:08d}\n".encode("ascii"))
    snapshots = []
    result = run_dictionary("5f4dcc3b5aa765d61d8327deb882cf99", "md5", path,
                            workers=workers, on_progress=snapshots.append)
    assert result.status == "not_found"
    assert result.total_candidates == result.candidates_tested == 100000
    assert result.duplicates_skipped == 0
    assert result.remaining_candidates == 0
    assert result.completion_percent == 100
    assert result.wordlist_size_bytes == path.stat().st_size
    assert snapshots[-1].bytes_counted == path.stat().st_size
    assert all(s.candidates_tested + s.duplicates_skipped + s.remaining_candidates == 100000
               for s in snapshots if s.total_candidates is not None)
    assert_workers_stopped()


def test_no_match_and_duplicate_window(tmp_path):
    path = make_wordlist(tmp_path, "one\none\ntwo\ntwo\nthree\n")
    result = run_dictionary(compute_hash("absent", "sha256"), "sha256", path)
    assert result.status == "not_found"
    assert result.candidates_tested == 3
    assert result.recovered_candidate is None
    assert_workers_stopped()


def test_empty_file(tmp_path):
    result = run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, ""))
    assert result.status == "not_found" and result.candidates_tested == 0


def test_empty_candidate_is_a_valid_match(tmp_path):
    result = run_dictionary(compute_hash("", "md5"), "md5", make_wordlist(tmp_path, "\n"))
    assert result.status == "found" and result.recovered_candidate == ""


def test_missing_file(tmp_path):
    with pytest.raises(ValueError, match="existing regular"):
        run_dictionary("a" * 32, "md5", tmp_path / "missing.txt")


@pytest.mark.parametrize("algorithm", ["sha256", "ntlm"])
def test_unicode_and_spaces(tmp_path, algorithm):
    candidate = " \u0645\u062e\u062a\u0628\u0631-\u96ea-\U0001d11e "
    result = run_dictionary(compute_hash(candidate, algorithm), algorithm, make_wordlist(tmp_path, candidate + "\n"))
    assert result.recovered_candidate == candidate


def test_bom_and_crlf(tmp_path):
    path = tmp_path / "bom.txt"
    path.write_bytes(b"\xef\xbb\xbfabc\r\n")
    assert run_dictionary(compute_hash("abc", "md5"), "md5", path).recovered_candidate == "abc"


def test_invalid_utf8_stops_all_workers(tmp_path):
    path = tmp_path / "binary.txt"
    path.write_bytes(b"hello\n\xff\n")
    with pytest.raises(ValueError, match="not valid UTF-8"):
        run_dictionary("a" * 32, "md5", path)
    assert_workers_stopped()


def test_line_limit(tmp_path):
    path = make_wordlist(tmp_path, "a" * (MAX_CANDIDATE_BYTES + 1) + "\n")
    with pytest.raises(ValueError, match="exceeds"):
        run_dictionary("a" * 32, "md5", path)
    assert_workers_stopped()


def test_pre_cancel(tmp_path):
    cancel = threading.Event()
    cancel.set()
    result = run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "one\ntwo\n"), cancel_event=cancel)
    assert result.status == "cancelled" and result.candidates_tested == 0
    assert_workers_stopped()


def test_live_cancellation(tmp_path):
    cancel = threading.Event()
    path = make_wordlist(tmp_path, "".join(f"fictional-{n}\n" for n in range(5000)))
    result = run_dictionary("a" * 32, "md5", path, cancel_event=cancel, on_progress=lambda snapshot: cancel.set())
    assert result.status == "cancelled" and result.candidates_tested < 5000
    assert_workers_stopped()


def test_callback_failure_cleans_up(tmp_path):
    def fail(snapshot):
        raise RuntimeError("callback failed")
    with pytest.raises(RuntimeError, match="callback failed"):
        run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "hello\n"), on_progress=fail)
    assert_workers_stopped()


def test_cancellation_after_hashing_begins(tmp_path, monkeypatch):
    cancel = threading.Event()
    tested = []

    def hasher(algorithm):
        def digest(candidate):
            tested.append(candidate)
            if len(tested) == 10:
                cancel.set()
            return "0" * 32
        return digest

    monkeypatch.setattr("core._runner.get_hasher", hasher)
    path = make_wordlist(tmp_path, "".join(f"lab-{n}\n" for n in range(5000)))
    result = run_dictionary("a" * 32, "md5", path, workers=1, cancel_event=cancel)
    assert result.status == "cancelled" and result.candidates_tested == 10
    assert_workers_stopped()


def test_worker_exception_cleans_up(tmp_path, monkeypatch):
    def hasher(algorithm):
        def digest(candidate):
            raise RuntimeError("synthetic hasher failure")
        return digest
    monkeypatch.setattr("core._runner.get_hasher", hasher)
    with pytest.raises(RuntimeError, match="synthetic hasher failure"):
        run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "hello\n"))
    assert_workers_stopped()


@pytest.mark.parametrize("content, total", [
    (b"", 0), (b"\n", 1), (b"\n\n", 2), (b"a", 1),
    (b"a\n", 1), (b"a\nb", 2), (b"a\r\nb\r\n", 2),
    (b"\xef\xbb\xbf", 1), ("\u96ea\n\u0645\n".encode(), 2),
])
def test_exact_raw_totals(tmp_path, content, total):
    path = tmp_path / "count.txt"
    path.write_bytes(content)
    result = run_dictionary("a" * 32, "md5", path, deduplicate=False)
    assert result.status == "not_found"
    assert result.total_candidates == result.candidates_tested == total
    assert result.wordlist == "count.txt"
    assert result.wordlist_size_bytes == len(content)
    assert result.remaining_candidates == 0
    assert result.completion_percent == 100
    assert result.eta_seconds == 0


@pytest.mark.parametrize("batch_size", [1, 7, 1024, 8192])
@pytest.mark.parametrize("workers", [1, 4])
def test_entire_wordlist_batched_accounting(tmp_path, batch_size, workers):
    path = make_wordlist(tmp_path, "".join(f"fictional-{n}\nfictional-{n}\n" for n in range(5000)))
    snapshots = []
    result = run_dictionary("a" * 32, "md5", path, workers=workers,
                            batch_size=batch_size, on_progress=snapshots.append)
    assert result.status == "not_found"
    assert result.total_candidates == 10000
    assert result.candidates_tested == result.duplicates_skipped == 5000
    assert result.remaining_candidates == 0
    assert result.completion_percent == 100
    assert snapshots[0].status == "counting"
    assert snapshots[-1].status == "not_found"
    assert all(s.candidates_tested + s.duplicates_skipped + s.remaining_candidates == s.total_candidates
               for s in snapshots if s.total_candidates is not None)
    assert_workers_stopped()


def test_disable_duplicate_removal(tmp_path):
    result = run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "one\none\ntwo\ntwo\n"),
                            deduplicate=False, batch_size=2)
    assert result.candidates_tested == 4
    assert result.duplicates_skipped == 0
    assert result.total_candidates == 4


@pytest.mark.parametrize("batch_size", [0, -1, True, 1.5, "1024", 8193])
def test_invalid_batch_sizes(tmp_path, batch_size):
    with pytest.raises(ValueError, match="Batch size"):
        run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "a\n"), batch_size=batch_size)


@pytest.mark.parametrize("deduplicate", [None, 0, 1, "true"])
def test_invalid_deduplicate(tmp_path, deduplicate):
    with pytest.raises(ValueError, match="boolean"):
        run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "a\n"), deduplicate=deduplicate)


def test_counting_cancellation_is_not_a_partial_total(tmp_path, monkeypatch):
    import core.dictionary_attack as module
    monkeypatch.setattr(module, "COUNT_BLOCK_BYTES", 32)
    path = make_wordlist(tmp_path, "lab\n" * 1000)
    cancel = threading.Event()
    snapshots = []

    def callback(snapshot):
        snapshots.append(snapshot)
        if snapshot.status == "counting" and snapshot.bytes_counted:
            cancel.set()

    result = run_dictionary("a" * 32, "md5", path, cancel_event=cancel, on_progress=callback)
    assert result.status == "cancelled"
    assert result.total_candidates is None
    assert result.candidates_tested == 0
    assert result.remaining_candidates is None
    assert snapshots[-1].total_bytes == path.stat().st_size
    assert_workers_stopped()


def test_source_changed_after_count_rejected(tmp_path):
    path = make_wordlist(tmp_path, "one\ntwo\n")

    def callback(snapshot):
        if snapshot.status == "running":
            path.write_bytes(b"changed\n")

    with pytest.raises(ValueError, match="changed during"):
        run_dictionary("a" * 32, "md5", path, on_progress=callback)
    assert_workers_stopped()


def test_false_positive_is_reverified(tmp_path, monkeypatch):
    monkeypatch.setattr("core._runner.get_hasher", lambda algorithm: lambda candidate: "a" * 32)
    with pytest.raises(RuntimeError, match="verification failed"):
        run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "fictional\n"))
    assert_workers_stopped()


def test_partial_batch_counts_only_completed_hashes(tmp_path, monkeypatch):
    cancel = threading.Event()
    calls = []

    def hasher(algorithm):
        def digest(candidate):
            calls.append(candidate)
            if len(calls) == 73:
                cancel.set()
            return "0" * 32
        return digest

    monkeypatch.setattr("core._runner.get_hasher", hasher)
    result = run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "".join(f"lab-{n}\n" for n in range(10000))),
                            workers=1, batch_size=1024, cancel_event=cancel)
    assert result.status == "cancelled"
    assert result.candidates_tested == len(calls) == 73
    assert result.remaining_candidates == 9927
    assert result.eta_seconds is None
    assert_workers_stopped()


def test_byte_bounded_batches(tmp_path, monkeypatch):
    import core._runner as runner
    import queue
    import sys
    batches = []
    original = queue.Queue.put

    def put(self, batch, *args, **kwargs):
        batches.append((len(batch), sum(sys.getsizeof(c) + 64 for c in batch)))
        return original(self, batch, *args, **kwargs)

    monkeypatch.setattr(runner.queue.Queue, "put", put)
    path = make_wordlist(tmp_path, "".join(f"{n:04d}" + "x" * 16000 + "\n" for n in range(40)))
    result = run_dictionary("a" * 32, "md5", path, batch_size=8192)
    assert result.candidates_tested == 40
    assert all(count <= 8192 and size <= runner.MAX_BATCH_BYTES for count, size in batches)
    assert len(batches) > 1


def test_dedupe_memory_budget_evicts_without_losing_candidates(tmp_path, monkeypatch):
    import core._runner as runner
    monkeypatch.setattr(runner, "MAX_DEDUPE_BYTES", 1)
    result = run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "one\none\none\n"))
    assert result.candidates_tested == 3
    assert result.duplicates_skipped == 0


def test_progress_arithmetic_above_billion_not_physical_execution():
    from core.progress_manager import ProgressManager
    progress = ProgressManager(3_000_000_005)
    progress.increment(2_500_000_000, 100_000_000)
    snapshot = progress.snapshot()
    assert snapshot.candidates_tested == 2_500_000_000
    assert snapshot.remaining_candidates == 400_000_005
    assert 86 < snapshot.completion_percent < 87
    assert snapshot.eta_seconds is not None


def test_count_block_boundary(tmp_path, monkeypatch):
    monkeypatch.setattr("core.dictionary_attack.COUNT_BLOCK_BYTES", 2)
    path = tmp_path / "boundary.txt"
    path.write_bytes(b"a\nb\r\nc")
    result = run_dictionary("a" * 32, "md5", path)
    assert result.total_candidates == result.candidates_tested == 3


def test_thread_start_failure_joins_started_workers(tmp_path, monkeypatch):
    original = threading.Thread.start
    started = []

    def start(thread):
        if thread.name.startswith("audit-"):
            if started:
                raise RuntimeError("synthetic start failure")
            started.append(thread)
        return original(thread)

    monkeypatch.setattr(threading.Thread, "start", start)
    with pytest.raises(RuntimeError, match="start failure"):
        run_dictionary("a" * 32, "md5", make_wordlist(tmp_path, "one\n"), workers=4)
    assert_workers_stopped()


def test_current_rate_and_eta_use_observed_processed_records(monkeypatch):
    from core.progress_manager import ProgressManager
    clock = [100.0]
    monkeypatch.setattr("core.progress_manager.time.monotonic", lambda: clock[0])
    progress = ProgressManager()
    clock[0] = 110.0
    progress.begin_search(1000)
    progress.increment(100, 100)
    clock[0] = 111.0
    snapshot = progress.snapshot()
    assert snapshot.duration_seconds == 11
    assert snapshot.candidates_per_second == 100 / 11
    assert snapshot.current_candidates_per_second == 100
    assert snapshot.remaining_candidates == 800
    assert snapshot.completion_percent == 20
    assert snapshot.eta_seconds == 4
    clock[0] = 115.0
    progress.snapshot()
    clock[0] = 118.0
    assert progress.snapshot().current_candidates_per_second == 0
