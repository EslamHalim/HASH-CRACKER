import math
import re

from config import ALGORITHMS, MAX_BATCH_SIZE, MAX_WORKERS

HASH_LENGTHS = {"md5": 32, "ntlm": 32, "sha1": 40, "sha256": 64, "sha512": 128}


def validate_algorithm(algorithm: str) -> str:
    if not isinstance(algorithm, str) or algorithm.lower() not in ALGORITHMS:
        raise ValueError("Choose md5, sha1, sha256, sha512, or ntlm.")
    return algorithm.lower()


def validate_hash(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("The hash must be a hexadecimal string.")
    value = value.strip().lower()
    if len(value) not in set(HASH_LENGTHS.values()) or not re.fullmatch(r"[0-9a-f]+", value):
        raise ValueError("Expected 32, 40, 64, or 128 hexadecimal characters; no prefixes or salts.")
    return value


def validate_target(value: str, algorithm: str) -> str:
    algorithm = validate_algorithm(algorithm)
    value = validate_hash(value)
    if len(value) != HASH_LENGTHS[algorithm]:
        raise ValueError(f"{algorithm} requires {HASH_LENGTHS[algorithm]} hexadecimal characters.")
    return value


def validate_extra_algorithms(extra_algorithms, algorithm: str) -> tuple:
    """Validate the additional algorithms tried per candidate alongside the primary one.

    Used when a hash format is ambiguous (e.g. MD5/NTLM share 32 hex characters) so a single
    audit can test every same-length candidate algorithm automatically, with no manual pick.
    """
    if not isinstance(extra_algorithms, (list, tuple)):
        raise ValueError("extra_algorithms must be a list of algorithm names.")
    validated = []
    seen = {algorithm}
    for name in extra_algorithms:
        name = validate_algorithm(name)
        if name in seen:
            raise ValueError("extra_algorithms must not repeat the primary algorithm or each other.")
        if HASH_LENGTHS[name] != HASH_LENGTHS[algorithm]:
            raise ValueError("extra_algorithms must produce the same hash length as the primary algorithm.")
        seen.add(name)
        validated.append(name)
    return tuple(validated)


def validate_workers(workers: int) -> int:
    if type(workers) is not int or not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"Workers must be an integer between 1 and {MAX_WORKERS}.")
    return workers


def validate_batch_size(batch_size: int) -> int:
    if type(batch_size) is not int or not 1 <= batch_size <= MAX_BATCH_SIZE:
        raise ValueError(f"Batch size must be an integer between 1 and {MAX_BATCH_SIZE}.")
    return batch_size


def positive_number(value: float, name: str, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive number no greater than {maximum}.")
    if not 0 < value <= maximum or not math.isfinite(value):
        raise ValueError(f"{name} must be a positive number no greater than {maximum}.")
    return float(value)
