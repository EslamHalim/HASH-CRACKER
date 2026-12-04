import pytest

from core.hash_identifier import identify_hash
from core.validator import validate_target, validate_workers


@pytest.mark.parametrize("length,algorithms", [(32, ["md5", "ntlm"]), (40, ["sha1"]), (64, ["sha256"]), (128, ["sha512"])])
def test_possible_algorithms(length, algorithms):
    result = identify_hash("A" * length)
    assert result["candidates"] == algorithms
    assert result["hash"] == "a" * length
    assert result["structure"] == "hexadecimal"
    assert result["confidence"] == ("ambiguous" if length == 32 else "format-compatible")
    assert "unsupported" in result["reason"]


@pytest.mark.parametrize("value", ["", "g" * 32, "0" * 31, "a b", None, 123, "$2b$12$example", "\uff10" * 32])
def test_invalid_hash(value):
    with pytest.raises(ValueError):
        identify_hash(value)


def test_hash_normalizes_surrounding_whitespace():
    assert identify_hash(" \n" + "A" * 32 + "\t")["hash"] == "a" * 32


def test_selected_algorithm_must_match_length():
    with pytest.raises(ValueError):
        validate_target("a" * 32, "sha256")
    with pytest.raises(ValueError):
        validate_target("a" * 32, "unsupported")


@pytest.mark.parametrize("workers", [0, 33, True, 1.5, "4"])
def test_worker_limits(workers):
    with pytest.raises(ValueError):
        validate_workers(workers)
