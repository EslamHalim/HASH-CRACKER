import hashlib
from collections.abc import Callable

from core.validator import validate_algorithm


def get_hasher(algorithm: str) -> Callable[[str], str]:
    algorithm = validate_algorithm(algorithm)
    if algorithm == "ntlm":
        try:
            from Crypto.Hash import MD4
        except ImportError as exc:
            raise RuntimeError("NTLM requires pycryptodome. Install requirements.txt in your virtual environment.") from exc
        return lambda candidate: MD4.new(data=candidate.encode("utf-16le")).hexdigest()
    return lambda candidate: hashlib.new(algorithm, candidate.encode("utf-8"), usedforsecurity=False).hexdigest()


def compute_hash(candidate: str, algorithm: str) -> str:
    if not isinstance(candidate, str):
        raise ValueError("The candidate must be text.")
    try:
        return get_hasher(algorithm)(candidate)
    except UnicodeEncodeError as exc:
        raise ValueError("Candidates must contain valid Unicode without lone surrogates.") from exc
