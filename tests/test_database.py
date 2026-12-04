from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields, replace
from datetime import datetime, timedelta, timezone
import sqlite3
from uuid import uuid4

import pytest

from config import DEFAULT_DATABASE, MAX_CANDIDATE_BYTES
from core.models import AttackResult
from database import Database


def result(**changes):
    values = dict(
        session_id=str(uuid4()), created_at="2026-11-20T12:00:00+00:00",
        target_hash="a" * 64, algorithm="sha256", attack_type="dictionary",
        wordlist="C:\\private\\research\\authorized.txt", candidates_tested=10,
        duration_seconds=0.25, candidates_per_second=40.0, status="found",
        recovered_candidate="audit-only-secret-7ab32", total_candidates=100,
    )
    values.update(changes)
    return AttackResult(**values)


@pytest.fixture
def database(tmp_path):
    return Database(tmp_path / "audits.sqlite3")


_LEGACY_FIELDS = (
    "session_id", "created_at", "target_hash", "algorithm", "attack_type",
    "wordlist", "candidates_tested", "duration_seconds", "candidates_per_second",
    "status", "recovered_candidate", "total_candidates",
)
_PROGRESS_FIELDS = (
    "duplicates_skipped", "remaining_candidates", "completion_percent", "eta_seconds",
)
_SOURCE_FIELDS = ("wordlist_size_bytes",)


@pytest.fixture
def legacy_database(tmp_path):
    # Build the pre-metrics schema locally; never open the default/user database.
    path = tmp_path / "legacy.sqlite3"
    redacted = result(wordlist="authorized.txt", recovered_candidate="legacy-redacted-secret")
    retained = result(wordlist=None, total_candidates=None, recovered_candidate="legacy-retained-secret")
    rows = []
    for audit in [redacted, retained]:
        row = {field: getattr(audit, field) for field in _LEGACY_FIELDS}
        if audit is redacted:
            row["recovered_candidate"] = None
        rows.append(row)
    with sqlite3.connect(path) as connection:
        connection.execute("""
            CREATE TABLE audit_results (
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
                total_candidates INTEGER CHECK (total_candidates IS NULL OR total_candidates >= 0)
            )
        """)
        connection.execute("CREATE INDEX audit_results_created_at ON audit_results(created_at DESC)")
        connection.executemany(
            f"INSERT INTO audit_results ({', '.join(_LEGACY_FIELDS)}) "
            f"VALUES ({', '.join('?' for _ in _LEGACY_FIELDS)})",
            [tuple(row.values()) for row in rows],
        )
    return path, rows, redacted.recovered_candidate


def test_round_trip_schema_and_private_defaults(database, capsys):
    original = result()
    session_id = database.save(original)
    saved = database.get(session_id)
    assert session_id == original.session_id
    assert set(saved) == {field.name for field in fields(AttackResult)}
    assert saved["target_hash"] == original.target_hash
    assert saved["wordlist"] == "authorized.txt"
    assert saved["recovered_candidate"] is None
    assert saved["total_candidates"] == 100
    assert saved["duplicates_skipped"] == 0
    assert saved["remaining_candidates"] is None
    assert saved["completion_percent"] is None
    assert saved["eta_seconds"] is None
    assert list(saved) == [field.name for field in fields(AttackResult)]
    assert saved["created_at"] == "2026-11-20T12:00:00.000000+00:00"
    assert original.recovered_candidate == "audit-only-secret-7ab32"
    assert original.recovered_candidate.encode() not in database.path.read_bytes()
    assert b"private" not in database.path.read_bytes()
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("candidate", ["", "example", "\x00", "secret\nline", "a" * MAX_CANDIDATE_BYTES])
def test_explicit_candidate_retention_including_empty_string(database, candidate):
    audit = result(recovered_candidate=candidate)
    database.save(audit, store_candidate=True)
    assert database.get(audit.session_id)["recovered_candidate"] == candidate


def test_opt_in_applies_to_each_save(database):
    retained, redacted = result(), result()
    database.save(retained, store_candidate=True)
    database.save(redacted)
    assert database.get(retained.session_id)["recovered_candidate"] == retained.recovered_candidate
    assert database.get(redacted.session_id)["recovered_candidate"] is None


@pytest.mark.parametrize("algorithm,length", [("md5", 32), ("ntlm", 32), ("sha1", 40), ("sha256", 64), ("sha512", 128)])
def test_supported_algorithm_hex_lengths(database, algorithm, length):
    audit = result(algorithm=algorithm, target_hash="AB" * (length // 2))
    database.save(audit)
    assert database.get(audit.session_id)["target_hash"] == audit.target_hash.lower()
    for invalid_hash in ["a" * (length - 1), "a" * (length + 1), "g" * length, "Ａ" * length]:
        with pytest.raises(ValueError):
            database.save(replace(audit, session_id=str(uuid4()), target_hash=invalid_hash))
    assert len(database.history()) == 1


@pytest.mark.parametrize("status", ["found", "not_found", "cancelled", "time_limit"])
@pytest.mark.parametrize("attack_type", ["dictionary", "brute_force"])
def test_terminal_statuses_and_attack_types(database, status, attack_type):
    audit = result(status=status, attack_type=attack_type, recovered_candidate=None, wordlist=None)
    database.save(audit)
    assert database.get(audit.session_id)["status"] == status


@pytest.mark.parametrize("field,value", [
    ("session_id", "not-a-session"), ("session_id", "a" * 32),
    ("session_id", "' OR 1=1 --"), ("session_id", None), ("session_id", 10),
    ("session_id", "{" + str(uuid4()) + "}"),
    ("created_at", "2026-11-20"), ("created_at", "2026-11-20T12:00:00"),
    ("created_at", "2026-11-20T12:00:00+01:00"),
    ("created_at", "2026-11-20T12:00:00-00:00"),
    ("created_at", "2026-02-30T12:00:00Z"), ("created_at", "x" * 100),
    ("created_at", None), ("created_at", "2026-11-20T12:00:00.1234567Z"),
    ("algorithm", "bcrypt"), ("algorithm", "sha256; DROP TABLE audit_results"),
    ("algorithm", None), ("target_hash", "a" * 63 + "\n"),
    ("target_hash", None), ("target_hash", " a" + "b" * 62),
    ("attack_type", "remote"), ("attack_type", None),
    ("status", "running"), ("status", "failed"), ("status", None),
    ("wordlist", "x" * 4097), ("wordlist", "x" * 256),
    ("wordlist", "a\x00b"), ("wordlist", "a\ud800b"),
    ("wordlist", 42), ("wordlist", ""), ("wordlist", "directory/"),
    ("wordlist", "/tmp/.."), ("wordlist", "."),
    ("recovered_candidate", b"bytes"),
    ("recovered_candidate", "a" * (MAX_CANDIDATE_BYTES + 1)),
    ("recovered_candidate", "\u20ac" * (MAX_CANDIDATE_BYTES // 3 + 1)),
    ("recovered_candidate", "\ud800"),
])
def test_invalid_fields_are_rejected_without_partial_save(database, field, value):
    with pytest.raises(ValueError):
        database.save(result(**{field: value}))
    assert database.history() == []


@pytest.mark.parametrize("field", [
    "candidates_tested", "total_candidates", "duplicates_skipped", "remaining_candidates",
])
@pytest.mark.parametrize("value", [-1, True, False, 1.0, "10", float("nan"), float("inf"), 2**63])
def test_counter_boundaries(database, field, value):
    with pytest.raises(ValueError):
        database.save(result(**{field: value}))
    assert database.history() == []


@pytest.mark.parametrize("field", ["duration_seconds", "candidates_per_second"])
@pytest.mark.parametrize("value", [-0.01, True, "1", None, float("nan"), float("inf"), -float("inf"), 10**1000])
def test_duration_and_speed_boundaries(database, field, value):
    with pytest.raises(ValueError):
        database.save(result(**{field: value}))


def test_zero_and_maximum_counters_are_supported(database):
    first = result(
        candidates_tested=0, total_candidates=None, duration_seconds=0, candidates_per_second=0,
        duplicates_skipped=0, remaining_candidates=0,
    )
    second = result(
        candidates_tested=2**63 - 1, total_candidates=2**63 - 1,
        duplicates_skipped=2**63 - 1, remaining_candidates=2**63 - 1,
    )
    database.save(first)
    database.save(second)
    assert database.get(first.session_id)["total_candidates"] is None
    assert database.get(first.session_id)["duplicates_skipped"] == 0
    assert database.get(first.session_id)["remaining_candidates"] == 0
    for field in ["candidates_tested", "total_candidates", "duplicates_skipped", "remaining_candidates"]:
        assert database.get(second.session_id)[field] == 2**63 - 1
    for field in ["candidates_tested", "duplicates_skipped"]:
        with pytest.raises(ValueError):
            database.save(result(**{field: None}))


@pytest.mark.parametrize("value", [None, 0, 1, "true", []])
def test_candidate_retention_requires_actual_boolean(database, value):
    with pytest.raises(ValueError):
        database.save(result(), store_candidate=value)


def test_non_found_result_cannot_claim_a_candidate(database):
    with pytest.raises(ValueError):
        database.save(result(status="not_found", recovered_candidate=""), store_candidate=True)


def test_save_requires_concrete_attack_result(database):
    with pytest.raises(TypeError):
        database.save(result().to_dict())


@pytest.mark.parametrize("wordlist,expected", [
    ("/sensitive/operator/words.txt", "words.txt"),
    ("C:\\sensitive\\operator\\words.txt", "words.txt"),
    ("folder\\mixed/sub/words.txt", "words.txt"),
    ("\\\\server\\share\\words.txt", "words.txt"),
    ("words.txt", "words.txt"), (None, None),
])
def test_wordlists_retain_only_basename(database, wordlist, expected):
    audit = result(wordlist=wordlist)
    database.save(audit)
    assert database.get(audit.session_id)["wordlist"] == expected


def test_values_are_parameterized_and_never_logged(database, capsys):
    payload = "'; DROP TABLE audit_results; --"
    audit = result(wordlist=payload, recovered_candidate=payload)
    database.save(audit, store_candidate=True)
    saved = database.get(audit.session_id)
    assert saved["wordlist"] == payload
    assert saved["recovered_candidate"] == payload
    for method in [database.get, database.delete]:
        with pytest.raises(ValueError) as error:
            method(payload)
        assert payload not in str(error.value)
    assert len(database.history()) == 1
    assert capsys.readouterr() == ("", "")


def test_uuid_normalization_and_get_missing(database):
    audit = result(session_id=str(uuid4()).upper())
    assert database.save(audit) == audit.session_id.lower()
    assert database.get(audit.session_id)["session_id"] == audit.session_id.lower()
    assert database.get(str(uuid4())) is None


def test_history_orders_utc_times_with_mixed_precision(database):
    later = result(created_at="2026-11-20T12:00:00.1Z")
    earlier = result(created_at="2026-11-20T12:00:00+00:00")
    middle = result(created_at="2026-11-20T12:00:00.000001+00:00")
    for audit in [later, earlier, middle]:
        database.save(audit)
    assert [row["session_id"] for row in database.history()] == [
        later.session_id, middle.session_id, earlier.session_id,
    ]
    assert len(database.history(1)) == 1
    assert len(database.history(10_000)) == 3


def test_equal_timestamps_have_deterministic_newest_insert_order(database):
    audits = [result() for _ in range(3)]
    for audit in audits:
        database.save(audit)
    assert [row["session_id"] for row in database.history()] == [a.session_id for a in reversed(audits)]


@pytest.mark.parametrize("limit", [0, -1, 10_001, True, 1.5, "10", None, "1; DROP TABLE audit_results"])
def test_history_limit_validation(database, limit):
    with pytest.raises(ValueError):
        database.history(limit)


def test_history_default_is_one_hundred(database):
    for _ in range(101):
        database.save(result())
    assert len(database.history()) == 100
    assert len(database.history(101)) == 101


def test_duplicate_session_cannot_overwrite_existing_result(database):
    audit = result()
    database.save(audit)
    with pytest.raises(sqlite3.IntegrityError):
        database.save(replace(audit, target_hash="b" * 64), store_candidate=True)
    assert database.get(audit.session_id)["target_hash"] == "a" * 64
    assert database.get(audit.session_id)["recovered_candidate"] is None
    database.save(result())
    assert len(database.history()) == 2


def test_transaction_rollback_busy_timeout_and_connection_close(database):
    audit = result()
    database.save(audit)
    with pytest.raises(RuntimeError, match="abort test transaction"):
        with database._connection() as connection:
            assert connection.execute("PRAGMA busy_timeout").fetchone()[0] >= 1000
            connection.execute("DELETE FROM audit_results WHERE session_id = ?", (audit.session_id,))
            raise RuntimeError("abort test transaction")
    assert database.get(audit.session_id) is not None
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")
    with database._connection() as fresh_connection:
        assert fresh_connection.execute("SELECT 1").fetchone()[0] == 1
    with pytest.raises(sqlite3.ProgrammingError):
        fresh_connection.execute("SELECT 1")


def test_parallel_reads_and_writes_on_shared_instance(database):
    start = datetime(2026, 11, 20, tzinfo=timezone.utc)
    audits = [result(created_at=(start + timedelta(seconds=i)).isoformat()) for i in range(64)]

    def save_and_read(audit):
        database.save(audit)
        assert database.get(audit.session_id) is not None
        assert database.history(5)
        return audit.session_id

    with ThreadPoolExecutor(max_workers=12) as executor:
        saved_ids = list(executor.map(save_and_read, audits))
    history = database.history()
    assert {row["session_id"] for row in history} == set(saved_ids)
    assert [row["session_id"] for row in history] == [a.session_id for a in reversed(audits)]


def test_parallel_independent_instances_and_initialization(tmp_path):
    path = tmp_path / "concurrent.sqlite3"

    def save_one(_):
        instance = Database(path)
        return instance.save(result())

    with ThreadPoolExecutor(max_workers=8) as executor:
        ids = list(executor.map(save_one, range(32)))
    assert len(Database(path).history()) == len(set(ids)) == 32


def test_delete_counts_and_persistence(database):
    audits = [result() for _ in range(3)]
    for audit in audits:
        database.save(audit)
    reopened = Database(database.path)
    assert reopened.delete(audits[0].session_id) == 1
    assert reopened.get(audits[0].session_id) is None
    assert reopened.delete(audits[0].session_id) == 0
    assert reopened.delete(str(uuid4())) == 0
    assert reopened.delete() == 2
    assert reopened.delete() == 0
    assert database.history() == []


def test_parallel_deletion_counts_each_record_once(database):
    ids = [database.save(result()) for _ in range(20)]
    with ThreadPoolExecutor(max_workers=8) as executor:
        counts = list(executor.map(database.delete, ids * 2))
    assert sum(counts) == 20
    assert database.history() == []


def test_parent_creation_and_default_path_signature(tmp_path):
    import inspect

    assert inspect.signature(Database).parameters["path"].default == DEFAULT_DATABASE
    path = tmp_path / "nested" / "audits.sqlite3"
    assert Database(path).path == path
    assert path.is_file()


@pytest.mark.parametrize("path", ["", ":memory:", "bad\x00path"])
def test_nonpersistent_or_invalid_database_path_is_rejected(path):
    with pytest.raises(ValueError):
        Database(path)


def test_database_path_type_validation():
    with pytest.raises(TypeError):
        Database(None)


def test_legacy_positional_result_can_be_saved_with_default_metrics(database):
    original = result()
    audit = AttackResult(*(getattr(original, field) for field in _LEGACY_FIELDS))
    database.save(audit)
    saved = database.get(audit.session_id)
    assert tuple(saved[field] for field in _PROGRESS_FIELDS) == (0, None, None, None)
    assert saved["total_candidates"] == original.total_candidates
    assert saved["recovered_candidate"] is None
    assert original.recovered_candidate.encode() not in database.path.read_bytes()


@pytest.mark.parametrize("field", ["completion_percent", "eta_seconds"])
@pytest.mark.parametrize("value", [
    -0.01, True, False, "1", [], {}, float("nan"), float("inf"), -float("inf"), 10**1000,
])
def test_optional_progress_numbers_reject_invalid_values_without_save(database, field, value):
    with pytest.raises(ValueError, match=field):
        database.save(result(**{field: value}))
    assert database.history() == []


@pytest.mark.parametrize("value", [100.000001, 101, 1.7976931348623157e308])
def test_completion_percent_cannot_exceed_one_hundred(database, value):
    with pytest.raises(ValueError, match="completion_percent"):
        database.save(result(completion_percent=value))
    assert database.history() == []


@pytest.mark.parametrize("metrics", [
    (0, None, None, None),
    (0, 0, 0, 0),
    (7, 83, 17.25, 2.125),
    (2**63 - 1, 2**63 - 1, 100, 1.7976931348623157e308),
])
def test_progress_metrics_round_trip_in_model_order(database, metrics):
    audit = result(**dict(zip(_PROGRESS_FIELDS, metrics)))
    database.save(audit)
    expected = dict(zip(_PROGRESS_FIELDS, metrics))
    for saved in [database.get(audit.session_id), database.history()[0], Database(database.path).get(audit.session_id)]:
        assert {field: saved[field] for field in _PROGRESS_FIELDS} == expected
        assert list(saved) == [field.name for field in fields(AttackResult)]
        assert saved["recovered_candidate"] is None
    assert audit.recovered_candidate.encode() not in database.path.read_bytes()


def test_legacy_migration_preserves_rows_privacy_and_is_idempotent(legacy_database, capsys):
    path, old_rows, redacted_candidate = legacy_database
    database = Database(path)
    defaults = dict(zip(_PROGRESS_FIELDS, (0, None, None, None))) | {"wordlist_size_bytes": None}
    for old_row in old_rows:
        assert database.get(old_row["session_id"]) == old_row | defaults
    assert redacted_candidate.encode() not in path.read_bytes()
    with sqlite3.connect(path) as connection:
        schema = connection.execute("SELECT type, name, sql FROM sqlite_master ORDER BY name").fetchall()
        columns = connection.execute("PRAGMA table_info(audit_results)").fetchall()
    assert [column[1] for column in columns] == list(_LEGACY_FIELDS + _PROGRESS_FIELDS + _SOURCE_FIELDS)
    assert columns[-5][3:5] == (1, "0")  # NOT NULL, default zero.
    assert all(column[3:5] == (0, None) for column in columns[-4:])
    reopened = Database(path)
    assert reopened.history() == database.history()
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT type, name, sql FROM sqlite_master ORDER BY name").fetchall() == schema
        assert connection.execute("PRAGMA table_info(audit_results)").fetchall() == columns
    new_audit = result(duplicates_skipped=4, remaining_candidates=86, completion_percent=14, eta_seconds=2.15)
    reopened.save(new_audit)
    assert reopened.get(new_audit.session_id)["duplicates_skipped"] == 4
    assert reopened.get(new_audit.session_id)["recovered_candidate"] is None
    assert new_audit.recovered_candidate.encode() not in path.read_bytes()
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("existing", [
    (("duplicates_skipped", "INTEGER NOT NULL DEFAULT 0", 9),),
    (("remaining_candidates", "INTEGER", 37),),
    (("completion_percent", "REAL", 62.5), ("eta_seconds", "REAL", 1.5)),
])
def test_partial_migration_adds_only_missing_columns(legacy_database, existing):
    path, old_rows, _ = legacy_database
    with sqlite3.connect(path) as connection:
        for name, definition, value in existing:
            connection.execute(f"ALTER TABLE audit_results ADD COLUMN {name} {definition}")
            connection.execute(f"UPDATE audit_results SET {name} = ?", (value,))
    database = Database(path)
    defaults = dict(zip(_PROGRESS_FIELDS, (0, None, None, None))) | {"wordlist_size_bytes": None}
    defaults.update({name: value for name, _, value in existing})
    for old_row in old_rows:
        saved = database.get(old_row["session_id"])
        assert saved == old_row | defaults
        assert list(saved) == list(_LEGACY_FIELDS + _PROGRESS_FIELDS + _SOURCE_FIELDS)
    with sqlite3.connect(path) as connection:
        columns = connection.execute("PRAGMA table_info(audit_results)").fetchall()
    assert len(columns) == len(_LEGACY_FIELDS + _PROGRESS_FIELDS + _SOURCE_FIELDS)
    assert Database(path).history() == database.history()


@pytest.mark.parametrize("size", [None, 0, 45, 21600000, 2**63 - 1])
def test_wordlist_size_round_trip(database, size):
    audit = result(wordlist_size_bytes=size)
    database.save(audit)
    assert database.get(audit.session_id)["wordlist_size_bytes"] == size


@pytest.mark.parametrize("size", [-1, True, False, 1.5, "45", 2**63, float("inf")])
def test_wordlist_size_validation(database, size):
    with pytest.raises(ValueError, match="wordlist_size_bytes"):
        database.save(result(wordlist_size_bytes=size))
    assert database.history() == []


def test_migration_rolls_back_schema_changes_on_failure(legacy_database):
    path, old_rows, _ = legacy_database
    with sqlite3.connect(path) as connection:
        connection.execute("DROP INDEX audit_results_created_at")
        # Force the final index creation to fail after all ALTER statements ran.
        connection.execute("CREATE TABLE audit_results_created_at (marker TEXT)")
        before = connection.execute("SELECT type, name, sql FROM sqlite_master ORDER BY name").fetchall()
    with pytest.raises(sqlite3.OperationalError):
        Database(path)
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT type, name, sql FROM sqlite_master ORDER BY name").fetchall() == before
        assert connection.execute("SELECT * FROM audit_results ORDER BY rowid").fetchall() == [
            tuple(row.values()) for row in old_rows
        ]
        connection.execute("DROP TABLE audit_results_created_at")
    assert len(Database(path).history()) == len(old_rows)


def test_parallel_legacy_migrations_are_serialized(legacy_database):
    path, old_rows, _ = legacy_database
    with ThreadPoolExecutor(max_workers=8) as executor:
        histories = list(executor.map(lambda _: Database(path).history(), range(16)))
    assert all(history == histories[0] for history in histories)
    assert len(histories[0]) == len(old_rows)
    assert all(row["duplicates_skipped"] == 0 for row in histories[0])
    assert all(row[field] is None for row in histories[0] for field in _PROGRESS_FIELDS[1:])


@pytest.mark.parametrize("migrated", [False, True], ids=["fresh", "migrated"])
@pytest.mark.parametrize("field,value", [
    ("duplicates_skipped", None), ("duplicates_skipped", -1),
    ("duplicates_skipped", 1.5), ("duplicates_skipped", float(2**63)),
    ("duplicates_skipped", "invalid"),
    ("remaining_candidates", -1), ("remaining_candidates", 1.5),
    ("remaining_candidates", float(2**63)), ("remaining_candidates", "invalid"),
    ("completion_percent", -0.1), ("completion_percent", 100.000001),
    ("completion_percent", float("inf")), ("completion_percent", "invalid"),
    ("eta_seconds", -0.1), ("eta_seconds", float("inf")),
    ("eta_seconds", -float("inf")), ("eta_seconds", "invalid"),
    ("wordlist_size_bytes", -1), ("wordlist_size_bytes", 1.5),
    ("wordlist_size_bytes", "invalid"),
])
def test_progress_schema_checks_apply_to_direct_sql(database, legacy_database, migrated, field, value):
    if migrated:
        path, old_rows, _ = legacy_database
        database = Database(path)
        session_id = old_rows[0]["session_id"]
    else:
        session_id = database.save(result())
    before = database.get(session_id)
    with pytest.raises(sqlite3.IntegrityError):
        with database._connection() as connection:
            connection.execute(
                f"UPDATE audit_results SET {field} = ? WHERE session_id = ?", (value, session_id),
            )
    assert database.get(session_id) == before
