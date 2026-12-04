import os
from dataclasses import replace
from pathlib import Path

from config import COUNT_BLOCK_BYTES, DEFAULT_BATCH_SIZE, MAX_CANDIDATE_BYTES
from core._runner import run_candidates
from core.validator import validate_algorithm, validate_batch_size, validate_extra_algorithms, validate_target, validate_workers


def run_dictionary(target_hash, algorithm, wordlist, *, workers=4,
                   batch_size=DEFAULT_BATCH_SIZE, deduplicate=True,
                   extra_algorithms=(), cancel_event=None, on_progress=None):
    algorithm = validate_algorithm(algorithm)
    target_hash = validate_target(target_hash, algorithm)
    extra_algorithms = validate_extra_algorithms(extra_algorithms, algorithm)
    validate_workers(workers)
    validate_batch_size(batch_size)
    if type(deduplicate) is not bool:
        raise ValueError("deduplicate must be a boolean.")
    path = Path(wordlist)
    if not path.is_file():
        raise ValueError("The wordlist must be an existing regular file.")

    with path.open("rb") as stream:
        initial = os.fstat(stream.fileno())

        def signature(stat):
            # Windows handle and path queries can disagree on creation-time metadata.
            return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns

        def check_source():
            if (signature(os.fstat(stream.fileno())) != signature(initial)
                    or signature(path.stat()) != signature(initial)):
                raise ValueError("The wordlist changed during the audit. Start again with a stable file.")

        def count_records(progress, should_stop, emit):
            progress.total_bytes = initial.st_size
            total = 0
            last = b""
            while not should_stop():
                block = stream.read(COUNT_BLOCK_BYTES)
                if not block:
                    check_source()
                    stream.seek(0)
                    return total + int(bool(last) and last != b"\n")
                total += block.count(b"\n")
                last = block[-1:]
                progress.bytes_counted += len(block)
                emit(force=progress.bytes_counted == len(block), status="counting")
            return None

        def candidates():
            line_number = 0
            while True:
                raw = stream.readline(MAX_CANDIDATE_BYTES + 6)
                if not raw:
                    check_source()
                    return
                line_number += 1
                raw = raw.removesuffix(b"\n").removesuffix(b"\r")
                if line_number == 1:
                    raw = raw.removeprefix(b"\xef\xbb\xbf")
                if len(raw) > MAX_CANDIDATE_BYTES:
                    raise ValueError(f"Wordlist line {line_number} exceeds {MAX_CANDIDATE_BYTES} bytes.")
                try:
                    candidate = raw.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise ValueError(f"Wordlist line {line_number} is not valid UTF-8.") from exc
                yield candidate

        result = run_candidates(
            candidates(), target_hash, algorithm, attack_type="dictionary", wordlist=path.name,
            workers=workers, batch_size=batch_size, deduplicate=deduplicate,
            extra_algorithms=extra_algorithms,
            cancel_event=cancel_event, on_progress=on_progress,
            prepare_total=count_records, source_check=check_source,
        )
        return replace(result, wordlist_size_bytes=initial.st_size)
