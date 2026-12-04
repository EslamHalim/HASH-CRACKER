import itertools

from config import DEFAULT_BATCH_SIZE, MAX_BRUTE_CANDIDATES, MAX_BRUTE_LENGTH, MAX_BRUTE_SECONDS
from core._runner import run_candidates
from core.validator import positive_number, validate_algorithm, validate_extra_algorithms, validate_target, validate_workers


def search_space_size(charset, min_length=1, max_length=3, *, max_candidates=100_000, max_seconds=10):
    if not isinstance(charset, str) or not charset or len(charset) > 128:
        raise ValueError("The character set must contain 1 to 128 Unicode characters.")
    try:
        charset.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("The character set must contain valid Unicode.") from exc
    if len(set(charset)) != len(charset):
        raise ValueError("The character set must not contain duplicate characters.")
    if type(min_length) is not int or type(max_length) is not int or not 0 <= min_length <= max_length <= MAX_BRUTE_LENGTH:
        raise ValueError(f"Lengths must be integers with 0 <= minimum <= maximum <= {MAX_BRUTE_LENGTH}.")
    if type(max_candidates) is not int or not 1 <= max_candidates <= MAX_BRUTE_CANDIDATES:
        raise ValueError(f"The candidate limit must be 1 to {MAX_BRUTE_CANDIDATES:,}.")
    positive_number(max_seconds, "Time limit", MAX_BRUTE_SECONDS)
    total = sum(len(charset) ** length for length in range(min_length, max_length + 1))
    if total > max_candidates:
        raise ValueError(f"Search space has {total:,} candidates, exceeding the {max_candidates:,} limit. Reduce charset or length.")
    return total


def run_brute_force(
    target_hash, algorithm, charset, *, min_length=1, max_length=3,
    max_candidates=100_000, max_seconds=10, workers=1, confirmed=False,
    batch_size=DEFAULT_BATCH_SIZE, extra_algorithms=(), cancel_event=None, on_progress=None,
):
    if confirmed is not True:
        raise ValueError("Explicit confirmation is required for bounded brute force on authorized offline test data.")
    algorithm = validate_algorithm(algorithm)
    target_hash = validate_target(target_hash, algorithm)
    extra_algorithms = validate_extra_algorithms(extra_algorithms, algorithm)
    validate_workers(workers)
    total = search_space_size(charset, min_length, max_length, max_candidates=max_candidates, max_seconds=max_seconds)
    candidates = (
        "".join(chars)
        for length in range(min_length, max_length + 1)
        for chars in itertools.product(charset, repeat=length)
    )
    return run_candidates(
        candidates, target_hash, algorithm, attack_type="brute_force", wordlist=None,
        workers=workers, total_candidates=total, max_seconds=max_seconds,
        extra_algorithms=extra_algorithms,
        batch_size=batch_size, cancel_event=cancel_event, on_progress=on_progress,
    )
