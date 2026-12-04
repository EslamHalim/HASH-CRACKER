import threading
import time

import pytest

from config import MAX_BRUTE_CANDIDATES, MAX_BRUTE_SECONDS
from core.brute_force import run_brute_force, search_space_size
from core.hash_engine import compute_hash


def test_bounded_match():
    result = run_brute_force(compute_hash("ba", "md5"), "md5", "ab", max_length=2, confirmed=True, workers=2)
    assert result.status == "found" and result.recovered_candidate == "ba"
    assert result.total_candidates == 6
    assert result.candidates_tested <= 6


def test_no_match():
    result = run_brute_force("a" * 32, "md5", "ab", max_length=2, confirmed=True)
    assert result.status == "not_found" and result.candidates_tested == 6


def test_empty_candidate():
    result = run_brute_force(compute_hash("", "ntlm"), "ntlm", "a", min_length=0, max_length=0, confirmed=True)
    assert result.status == "found" and result.recovered_candidate == ""
    assert result.total_candidates == 1


def test_requires_confirmation():
    with pytest.raises(ValueError, match="confirmation"):
        run_brute_force("a" * 32, "md5", "ab")


@pytest.mark.parametrize("kwargs", [
    {"charset": ""}, {"charset": "aa"}, {"charset": "x" * 129}, {"charset": "\ud800"},
    {"charset": "abc", "max_length": 13}, {"charset": "abc", "min_length": -1},
    {"charset": "abc", "min_length": 4, "max_length": 3},
    {"charset": "abc", "max_candidates": 1}, {"charset": "abc", "max_candidates": MAX_BRUTE_CANDIDATES + 1},
    {"charset": "abc", "max_seconds": MAX_BRUTE_SECONDS + 1}, {"charset": "abc", "max_seconds": float("nan")},
    {"charset": "abc", "max_seconds": 0}, {"charset": "abc", "max_seconds": True},
    {"charset": "abc", "max_seconds": 10 ** 1000},
    {"charset": "abc", "max_length": True}, {"charset": "abc", "max_candidates": False},
])
def test_limits(kwargs):
    with pytest.raises(ValueError):
        search_space_size(**kwargs)


def test_cancel():
    cancel = threading.Event()
    cancel.set()
    result = run_brute_force("a" * 32, "md5", "ab", confirmed=True, cancel_event=cancel)
    assert result.status == "cancelled" and result.candidates_tested == 0


def test_time_limit(monkeypatch):
    def slow_hasher(algorithm):
        def digest(candidate):
            time.sleep(0.002)
            return "0" * 32
        return digest
    monkeypatch.setattr("core._runner.get_hasher", slow_hasher)
    result = run_brute_force("a" * 32, "md5", "ab", max_length=10, max_seconds=0.01, confirmed=True)
    assert result.status == "time_limit"
    assert result.candidates_tested < result.total_candidates
    assert not [t for t in threading.enumerate() if t.name.startswith("audit-")]


def test_unicode_space():
    result = run_brute_force(compute_hash("\u96ea", "ntlm"), "ntlm", "a\u96ea", max_length=1, confirmed=True)
    assert result.recovered_candidate == "\u96ea"


@pytest.mark.parametrize("batch_size", [1, 7, 1024, 8192])
def test_batch_no_match_metrics(batch_size):
    result = run_brute_force("a" * 32, "md5", "abc", max_length=5,
                            confirmed=True, batch_size=batch_size, workers=4)
    assert result.total_candidates == result.candidates_tested == 363
    assert result.remaining_candidates == result.duplicates_skipped == 0
    assert result.completion_percent == 100
    assert result.eta_seconds == 0


@pytest.mark.parametrize("batch_size", [True, 0, 8193, 1.5])
def test_invalid_batch_size(batch_size):
    with pytest.raises(ValueError, match="Batch size"):
        run_brute_force("a" * 32, "md5", "ab", confirmed=True, batch_size=batch_size)
