from core.validator import validate_hash


CANDIDATES_BY_LENGTH = {32: ["md5", "ntlm"], 40: ["sha1"], 64: ["sha256"], 128: ["sha512"]}


def identify_hash(value: str) -> dict:
    value = validate_hash(value)
    candidates = CANDIDATES_BY_LENGTH[len(value)].copy()
    ambiguous = len(candidates) > 1
    reason = (
        "MD5 and NTLM both produce 32 hexadecimal characters; length cannot distinguish them."
        if ambiguous else
        "This format is compatible with the listed supported algorithm, but does not prove its identity."
    )
    return {
        "hash": value,
        "length": len(value),
        "structure": "hexadecimal",
        "candidates": candidates,
        "confidence": "ambiguous" if ambiguous else "format-compatible",
        "reason": reason + " Other unsupported algorithms or truncated digests may share this format.",
    }
