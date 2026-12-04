"""Validated, connection-per-operation persistence for offline audit results."""

from contextlib import contextmanager
from datetime import datetime, timedelta
import math
from pathlib import Path
import re
import sqlite3
from uuid import UUID

from config import ALGORITHMS, DEFAULT_DATABASE, MAX_CANDIDATE_BYTES
from core.models import AttackResult


_FIELDS = (
    "session_id", "created_at", "target_hash", "algorithm", "attack_type",
    "wordlist", "candidates_tested", "duration_seconds", "candidates_per_second",
    "status", "recovered_candidate", "total_candidates",
    "duplicates_skipped", "remaining_candidates", "completion_percent", "eta_seconds",
    "wordlist_size_bytes",
)
_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128, "ntlm": 32}
_STATUSES = {"found", "not_found", "cancelled", "time_limit"}
_MAX_SQLITE_INTEGER = (1 << 63) - 1
_PROGRESS_COLUMNS = (
    ("duplicates_skipped", "INTEGER NOT NULL DEFAULT 0 CHECK "
     "(typeof(duplicates_skipped) = 'integer' AND duplicates_skipped >= 0)"),
    ("remaining_candidates", "INTEGER CHECK (remaining_candidates IS NULL OR "
     "(typeof(remaining_candidates) = 'integer' AND remaining_candidates >= 0))"),
    ("completion_percent", "REAL CHECK (completion_percent IS NULL OR "
     "(typeof(completion_percent) IN ('integer', 'real') AND "
     "completion_percent BETWEEN 0 AND 100))"),
    ("eta_seconds", "REAL CHECK (eta_seconds IS NULL OR "
     "(typeof(eta_seconds) IN ('integer', 'real') AND "
     "eta_seconds BETWEEN 0 AND 1.7976931348623157e308))"),
    ("wordlist_size_bytes", "INTEGER CHECK (wordlist_size_bytes IS NULL OR "
     "(typeof(wordlist_size_bytes) = 'integer' AND wordlist_size_bytes >= 0))"),
)
_BUSY_TIMEOUT_MS = 10_000
_UTC_TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)",
    re.ASCII,
)


def _text(value: object, field: str, maximum: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > maximum:
        raise ValueError(f"{field} must be text within its length limit")
    if (not allow_empty and not value) or "\x00" in value:
        raise ValueError(f"{field} must be nonempty text without NUL characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{field} must be valid Unicode text") from None
    return value


def _session_id(value: object) -> str:
    value = _text(value, "session_id", 36)
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError):
        raise ValueError("session_id must be a hyphenated UUID") from None
    if str(parsed) != value.lower():
        raise ValueError("session_id must be a hyphenated UUID")
    return str(parsed)


def _timestamp(value: object) -> str:
    value = _text(value, "created_at", 32)
    if not _UTC_TIMESTAMP.fullmatch(value):
        raise ValueError("created_at must be an ISO 8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("created_at must be a valid UTC timestamp") from None
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("created_at must use UTC")
    # Fixed precision makes chronological ordering correct for mixed input precision.
    return parsed.isoformat(timespec="microseconds")


def _counter(value: object, field: str, *, nullable: bool = False) -> int | None:
    if nullable and value is None:
        return None
    if type(value) is not int or not 0 <= value <= _MAX_SQLITE_INTEGER:
        raise ValueError(f"{field} must be a nonnegative SQLite-sized integer")
    return value


def _finite_number(
    value: object, field: str, *, nullable: bool = False, maximum: float | None = None,
) -> float | None:
    if nullable and value is None:
        return None
    if type(value) not in (int, float):
        raise ValueError(f"{field} must be a nonnegative finite number")
    try:
        number = float(value)
    except (ValueError, OverflowError):
        raise ValueError(f"{field} must be a nonnegative finite number") from None
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{field} must be a nonnegative finite number")
    if maximum is not None and number > maximum:
        raise ValueError(f"{field} must not exceed {maximum:g}")
    return number


def _validated_values(result: AttackResult, store_candidate: bool) -> tuple:
    if not isinstance(result, AttackResult):
        raise TypeError("result must be an AttackResult")
    if type(store_candidate) is not bool:
        raise ValueError("store_candidate must be a boolean")

    session_id = _session_id(result.session_id)
    created_at = _timestamp(result.created_at)
    algorithm = _text(result.algorithm, "algorithm", 16)
    if algorithm not in ALGORITHMS or algorithm not in _HASH_LENGTHS:
        raise ValueError("algorithm is not supported")
    target_hash = _text(result.target_hash, "target_hash", 128)
    if (len(target_hash) != _HASH_LENGTHS[algorithm]
            or re.fullmatch(r"[0-9a-fA-F]+", target_hash) is None):
        raise ValueError("target_hash must be hexadecimal of the selected algorithm's length")
    attack_type = _text(result.attack_type, "attack_type", 16)
    if attack_type not in {"dictionary", "brute_force"}:
        raise ValueError("attack_type must be dictionary or brute_force")
    status = _text(result.status, "status", 16)
    if status not in _STATUSES:
        raise ValueError("status is not a supported terminal status")

    wordlist = result.wordlist
    if wordlist is not None:
        wordlist = _text(wordlist, "wordlist", 4096)
        # Handle either platform's paths, even when records came from another OS.
        wordlist = wordlist.replace("\\", "/").rsplit("/", 1)[-1]
        wordlist = _text(wordlist, "wordlist basename", 255)
        if wordlist in {".", ".."}:
            raise ValueError("wordlist must have a filename")

    candidate = result.recovered_candidate
    if candidate is not None:
        if not isinstance(candidate, str):
            raise ValueError("recovered_candidate must be text or None")
        if len(candidate) > MAX_CANDIDATE_BYTES:
            raise ValueError("recovered_candidate exceeds the byte limit")
        try:
            candidate_size = len(candidate.encode("utf-8"))
        except UnicodeEncodeError:
            raise ValueError("recovered_candidate must be valid Unicode text") from None
        if candidate_size > MAX_CANDIDATE_BYTES:
            raise ValueError("recovered_candidate exceeds the byte limit")
        if status != "found":
            raise ValueError("only a found result may contain a recovered candidate")

    return (
        session_id, created_at, target_hash.lower(), algorithm, attack_type, wordlist,
        _counter(result.candidates_tested, "candidates_tested"),
        _finite_number(result.duration_seconds, "duration_seconds"),
        _finite_number(result.candidates_per_second, "candidates_per_second"),
        status, candidate if store_candidate else None,
        _counter(result.total_candidates, "total_candidates", nullable=True),
        _counter(result.duplicates_skipped, "duplicates_skipped"),
        _counter(result.remaining_candidates, "remaining_candidates", nullable=True),
        _finite_number(result.completion_percent, "completion_percent", nullable=True, maximum=100),
        _finite_number(result.eta_seconds, "eta_seconds", nullable=True),
        _counter(result.wordlist_size_bytes, "wordlist_size_bytes", nullable=True),
    )


class Database:

    def __init__(self, path: Path | str = DEFAULT_DATABASE):
        if not isinstance(path, (str, Path)):
            raise TypeError("database path must be a string or Path")
        if not str(path) or str(path) == ":memory:" or "\x00" in str(path):
            raise ValueError("database path must name a persistent file")
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as connection:
            # Serialize schema inspection and additive migration across instances.
            connection.execute("BEGIN IMMEDIATE")
            progress_columns = ", ".join(
                f"{name} {definition}" for name, definition in _PROGRESS_COLUMNS
            )
            connection.execute(f"""
                CREATE TABLE IF NOT EXISTS audit_results (
                    session_id TEXT PRIMARY KEY NOT NULL,
                    created_at TEXT NOT NULL,
                    target_hash TEXT NOT NULL,
                    algorithm TEXT NOT NULL CHECK (algorithm IN ('md5','sha1','sha256','sha512','ntlm')),
                    attack_type TEXT NOT NULL CHECK (attack_type IN ('dictionary','brute_force')),
                    wordlist TEXT,
                    candidates_tested INTEGER NOT NULL CHECK (candidates_tested >= 0),
                    duration_seconds REAL NOT NULL CHECK (duration_seconds >= 0),
                    candidates_per_second REAL NOT NULL CHECK (candidates_per_second >= 0),
                    status TEXT NOT NULL CHECK (status IN ('found','not_found','cancelled','time_limit')),
                    recovered_candidate TEXT,
                    total_candidates INTEGER CHECK (total_candidates IS NULL OR total_candidates >= 0),
                    {progress_columns}
                )
            """)
            existing_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(audit_results)")
            }
            for name, definition in _PROGRESS_COLUMNS:
                if name not in existing_columns:
                    connection.execute(f"ALTER TABLE audit_results ADD COLUMN {name} {definition}")
            connection.execute("""
                CREATE INDEX IF NOT EXISTS audit_results_created_at
                ON audit_results(created_at DESC)
            """)

    @contextmanager
    def _connection(self):
        connection = sqlite3.connect(self.path, timeout=_BUSY_TIMEOUT_MS / 1000)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
            with connection:
                yield connection
        finally:
            connection.close()

    def save(self, result: AttackResult, *, store_candidate: bool = False) -> str:
        values = _validated_values(result, store_candidate)
        placeholders = ", ".join("?" for _ in _FIELDS)
        with self._connection() as connection:
            connection.execute(
                f"INSERT INTO audit_results ({', '.join(_FIELDS)}) VALUES ({placeholders})",
                values,
            )
        return values[0]

    def history(self, limit: int = 100) -> list[dict]:
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("history limit must be an integer from 1 to 10000")
        with self._connection() as connection:
            rows = connection.execute(
                f"SELECT {', '.join(_FIELDS)} FROM audit_results "
                "ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get(self, session_id: str) -> dict | None:
        session_id = _session_id(session_id)
        with self._connection() as connection:
            row = connection.execute(
                f"SELECT {', '.join(_FIELDS)} FROM audit_results WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, session_id: str | None = None) -> int:
        if session_id is not None:
            session_id = _session_id(session_id)
        with self._connection() as connection:
            if session_id is None:
                cursor = connection.execute("DELETE FROM audit_results")
            else:
                cursor = connection.execute(
                    "DELETE FROM audit_results WHERE session_id = ?", (session_id,),
                )
            return cursor.rowcount
