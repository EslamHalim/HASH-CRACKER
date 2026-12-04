import hashlib
import json
from pathlib import Path

import pytest

from core.hash_engine import compute_hash


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256", "sha512"])
@pytest.mark.parametrize("candidate", ["", "abc", "Lab-Orbit!27", "\u0645\u062e\u062a\u0628\u0631-\u96ea-\U0001d11e"])
def test_hashlib_vectors(algorithm, candidate):
    assert compute_hash(candidate, algorithm) == hashlib.new(algorithm, candidate.encode("utf-8"), usedforsecurity=False).hexdigest()


@pytest.mark.parametrize("candidate,expected", [
    ("", "31d6cfe0d16ae931b73c59d7e0c089c0"),
    ("password", "8846f7eaee8fb117ad06bdd830b7586c"),
    ("Password", "a4f49c406510bdcab6824ee7c30fd852"),
])
def test_ntlm_known_vectors(candidate, expected):
    assert compute_hash(candidate, "ntlm") == expected


def test_ntlm_unicode_is_utf16le():
    from Crypto.Hash import MD4
    candidate = "\u96ea\U0001d11e"
    assert compute_hash(candidate, "ntlm") == MD4.new(data=candidate.encode("utf-16le")).hexdigest()
    assert compute_hash(candidate, "ntlm") != compute_hash(candidate, "md5")


@pytest.mark.parametrize("candidate,algorithm", [(123, "md5"), ("x", "md4"), ("\ud800", "ntlm")])
def test_invalid_hash_request(candidate, algorithm):
    with pytest.raises(ValueError):
        compute_hash(candidate, algorithm)


def test_programmatically_generated_dataset():
    root = Path(__file__).resolve().parents[1]
    records = json.loads((root / "data" / "sample_hashes.json").read_text(encoding="utf-8"))["records"]
    assert {row["algorithm"] for row in records} == {"md5", "sha1", "sha256", "sha512", "ntlm"}
    for row in records:
        assert compute_hash(row["password"], row["algorithm"]) == row["hash"]
