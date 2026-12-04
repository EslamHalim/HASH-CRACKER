import json
from pathlib import Path
from uuid import uuid4

import pytest

from config import DEFAULT_BATCH_SIZE, MAX_BATCH_SIZE
from core.hash_engine import compute_hash
from core.models import AttackResult, ProgressSnapshot
from interface.cli import _print_progress, build_parser, main


def test_identify_json(capsys):
    assert main(["identify", "--hash", "a" * 32, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["candidates"] == ["md5", "ntlm"]


def test_invalid_input(capsys):
    assert main(["identify", "--hash", "invalid"]) == 2
    assert "Error:" in capsys.readouterr().err


def test_authorization_required(tmp_path, capsys):
    assert main(["crack", "--hash", "a" * 32, "--algorithm", "md5", "--wordlist", str(tmp_path / "missing")]) == 2
    assert "--authorized" in capsys.readouterr().err


def test_cli_end_to_end(tmp_path, capsys):
    database = str(tmp_path / "audits.sqlite3")
    words = tmp_path / "words.txt"
    words.write_text("DemoCandidate_27\n", encoding="utf-8")
    args = ["crack", "--hash", compute_hash("DemoCandidate_27", "md5"), "--algorithm", "md5", "--wordlist", str(words), "--database", database, "--authorized", "--quiet", "--json"]
    assert main(args) == 0
    match = json.loads(capsys.readouterr().out)
    assert match["status"] == "found"
    assert main(["history", "--database", database, "--json"]) == 0
    history = json.loads(capsys.readouterr().out)
    assert len(history) == 1 and "recovered_candidate" not in history[0]
    for extension in ("csv", "pdf"):
        output = tmp_path / f"report.{extension}"
        assert main(["report", "--database", database, "--format", extension, "--output", str(output)]) == 0
        assert output.stat().st_size > 100
        assert main(["report", "--database", database, "--format", extension, "--output", str(output)]) == 2
    assert main(["delete", "--database", database, "--session", match["session_id"], "--confirm"]) == 0
    capsys.readouterr()
    assert main(["history", "--database", database, "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_brute_force_confirmation_and_success(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    args = ["brute-force", "--hash", compute_hash("ba", "md5"), "--algorithm", "md5", "--charset", "ab", "--max-length", "2", "--authorized", "--database", str(tmp_path / "audits.sqlite3"), "--quiet", "--json"]
    assert main(args) == 2
    assert main(args + ["--confirm"]) == 0
    assert json.loads(capsys.readouterr().out)["recovered_candidate"] == "ba"


def test_not_found_exit_code(tmp_path, capsys):
    words = tmp_path / "words.txt"
    words.write_text("no-match\n", encoding="utf-8")
    assert main(["crack", "--hash", "a" * 32, "--algorithm", "md5", "--wordlist", str(words), "--authorized", "--database", str(tmp_path / "audits.sqlite3"), "--quiet"]) == 1


def test_md5_required_case_reports_source_and_exact_hash_count(tmp_path, capsys):
    words = tmp_path / "md5-five.txt"
    contents = b"admin123\nhello123\ntest123\npassword\nqwerty123\n"
    words.write_bytes(contents)
    assert main(["crack", "--hash", "5f4dcc3b5aa765d61d8327deb882cf99", "--algorithm", "md5",
                 "--wordlist", str(words), "--workers", "1", "--batch-size", "1", "--authorized",
                 "--database", str(tmp_path / "md5.sqlite3"), "--quiet"]) == 0
    output = capsys.readouterr().out
    assert 'Wordlist: "md5-five.txt" | File size: 45 bytes' in output
    assert "Raw records: 5" in output
    assert "Tested: 4" in output
    assert 'Recovered candidate: "password"' in output


def test_cli_auto_detects_algorithm_when_omitted(tmp_path, capsys):
    words = tmp_path / "words.txt"
    words.write_text("password\n", encoding="utf-8")
    args = ["crack", "--hash", "5f4dcc3b5aa765d61d8327deb882cf99", "--wordlist", str(words),
            "--authorized", "--database", str(tmp_path / "audits.sqlite3"), "--quiet", "--json"]
    assert main(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["algorithm"] == "md5"
    assert payload["recovered_candidate"] == "password"


def test_cli_auto_detect_still_matches_second_candidate_algorithm(tmp_path, capsys):
    import hashlib
    from Crypto.Hash import MD4
    target = MD4.new(data="ntlmonly".encode("utf-16le")).hexdigest()
    assert hashlib.md5(b"ntlmonly").hexdigest() != target
    words = tmp_path / "words.txt"
    words.write_text("ntlmonly\n", encoding="utf-8")
    args = ["crack", "--hash", target, "--wordlist", str(words), "--authorized",
            "--database", str(tmp_path / "audits.sqlite3"), "--quiet", "--json"]
    assert main(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["algorithm"] == "ntlm"
    assert payload["recovered_candidate"] == "ntlmonly"


def test_cli_auto_detect_rejects_unidentifiable_hash(tmp_path, capsys):
    args = ["crack", "--hash", "not-a-hash", "--wordlist", str(tmp_path / "lab.txt"), "--authorized",
            "--database", str(tmp_path / "audits.sqlite3")]
    assert main(args) == 2
    assert "Error:" in capsys.readouterr().err


def test_cli_store_candidate_defaults_on_and_opt_out_works(tmp_path, capsys):
    from database.database import Database
    words = tmp_path / "words.txt"
    words.write_text("DemoCandidate_27\n", encoding="utf-8")
    base = ["crack", "--hash", compute_hash("DemoCandidate_27", "md5"), "--algorithm", "md5",
            "--wordlist", str(words), "--authorized", "--quiet", "--json"]
    database = str(tmp_path / "audits.sqlite3")
    assert main(base + ["--database", database]) == 0
    session = json.loads(capsys.readouterr().out)["session_id"]
    assert Database(database).get(session)["recovered_candidate"] == "DemoCandidate_27"
    database2 = str(tmp_path / "audits2.sqlite3")
    assert main(base + ["--database", database2, "--no-store-candidate"]) == 0
    session2 = json.loads(capsys.readouterr().out)["session_id"]
    assert Database(database2).get(session2)["recovered_candidate"] is None


def test_real_entrypoint_subprocess(tmp_path):
    import subprocess
    import sys
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run([sys.executable, str(root / "main.py"), "identify", "--hash", "a" * 32, "--json"], capture_output=True, text=True, check=False, cwd=tmp_path)
    assert result.returncode == 0
    assert json.loads(result.stdout)["confidence"] == "ambiguous"


def test_cli_report_include_candidates_is_explicit_opt_in(tmp_path, capsys):
    database = str(tmp_path / "audits.sqlite3")
    words = tmp_path / "words.txt"
    words.write_text("DemoCandidate_27\n", encoding="utf-8")
    args = ["crack", "--hash", compute_hash("DemoCandidate_27", "md5"), "--algorithm", "md5",
            "--wordlist", str(words), "--database", database, "--authorized", "--quiet", "--json"]
    assert main(args) == 0
    capsys.readouterr()
    default_output = tmp_path / "default.csv"
    assert main(["report", "--database", database, "--format", "csv", "--output", str(default_output)]) == 0
    assert "DemoCandidate_27" not in default_output.read_text(encoding="utf-8")
    assert "handle as sensitive" not in capsys.readouterr().out
    included_output = tmp_path / "included.csv"
    assert main(["report", "--database", database, "--format", "csv", "--output", str(included_output),
                "--include-candidates"]) == 0
    assert "DemoCandidate_27" in included_output.read_text(encoding="utf-8")
    assert "handle as sensitive" in capsys.readouterr().out


@pytest.mark.parametrize("command", ["crack", "brute-force"])
def test_batch_parser_defaults_and_bounds(command):
    base = [command, "--hash", "a" * 32, "--algorithm", "md5"]
    base += ["--wordlist", "lab.txt"] if command == "crack" else ["--charset", "ab"]
    parser = build_parser()
    args = parser.parse_args(base)
    assert args.batch_size == DEFAULT_BATCH_SIZE == 1024
    if command == "crack":
        assert args.deduplicate is True
        assert parser.parse_args(base + ["--no-deduplicate"]).deduplicate is False
    for size in (1, MAX_BATCH_SIZE):
        assert parser.parse_args(base + ["--batch-size", str(size)]).batch_size == size


@pytest.mark.parametrize("command", ["crack", "brute-force"])
@pytest.mark.parametrize("value", ["0", "-1", "8193", "1.5", "true"])
def test_cli_rejects_invalid_batch_size(command, value, capsys):
    args = [command, "--hash", "a" * 32, "--algorithm", "md5", "--batch-size", value]
    args += ["--wordlist", "lab.txt"] if command == "crack" else ["--charset", "ab"]
    with pytest.raises(SystemExit) as rejected:
        main(args)
    assert rejected.value.code == 2
    assert "Batch size must be an integer from 1 to 8192" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["crack", "brute-force"])
def test_cli_forwards_batch_and_dictionary_opt_out(command, tmp_path, monkeypatch, capsys):
    captured = {}
    audit = AttackResult(str(uuid4()), "2026-11-20T12:00:00+00:00", "a" * 32,
                         "md5", "dictionary" if command == "crack" else "brute_force",
                         None, 3, 0.1, 30.0, "cancelled", None, 10, 2, 5, 50.0, None)

    def fake(*args, **kwargs):
        captured.update(kwargs)
        return audit

    monkeypatch.setattr("interface.cli.run_dictionary" if command == "crack" else "interface.cli.run_brute_force", fake)
    args = [command, "--hash", "a" * 32, "--algorithm", "md5", "--authorized",
            "--database", str(tmp_path / "audits.sqlite3"), "--batch-size", "8192", "--quiet", "--json"]
    args += ["--wordlist", str(tmp_path / "lab.txt"), "--no-deduplicate"] if command == "crack" else ["--charset", "ab", "--confirm"]
    assert main(args) == 130
    assert captured["batch_size"] == MAX_BATCH_SIZE
    assert captured["on_progress"] is None
    if command == "crack":
        assert captured["deduplicate"] is False
    else:
        assert "deduplicate" not in captured
        assert captured["confirmed"] is True
    payload = json.loads(capsys.readouterr().out)
    assert payload["duplicates_skipped"] == 2
    assert payload["remaining_candidates"] == 5
    assert payload["completion_percent"] == 50.0
    assert payload["eta_seconds"] is None


@pytest.mark.parametrize("deduplicate", [True, False])
def test_cli_dictionary_raw_records_and_metrics(deduplicate, tmp_path, capsys):
    words = tmp_path / "words.txt"
    words.write_text("first\nfirst\nsecond\n", encoding="utf-8")
    args = ["crack", "--hash", compute_hash("absent", "md5"), "--algorithm", "md5",
            "--wordlist", str(words), "--authorized", "--workers", "1", "--batch-size", "2",
            "--database", str(tmp_path / "audits.sqlite3"), "--quiet", "--json"]
    if not deduplicate:
        args += ["--no-deduplicate"]
    assert main(args) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["total_candidates"] == 3
    assert payload["wordlist"] == words.name
    assert payload["wordlist_size_bytes"] == words.stat().st_size
    assert payload["duplicates_skipped"] == (1 if deduplicate else 0)
    assert payload["candidates_tested"] == (2 if deduplicate else 3)
    assert payload["remaining_candidates"] == 0
    assert payload["completion_percent"] == 100.0


@pytest.mark.parametrize("total_bytes", [None, 1000])
def test_cli_counting_progress_has_bytes_not_fabricated_records(total_bytes, capsys):
    _print_progress(ProgressSnapshot(0, 0.25, 0.0, None, "counting", bytes_counted=500, total_bytes=total_bytes))
    output = capsys.readouterr().err
    assert f"500/{'unknown' if total_bytes is None else '1,000'} bytes counted" in output
    assert "raw records: unknown" in output and "ETA: unknown" in output
    assert "%" not in output and " tested" not in output


def test_cli_progress_uses_completion_current_speed_and_terminal_average(capsys):
    live = ProgressSnapshot(3, 1.0, 3.0, 10, "running", 2, 5, 50.0, 2.5, 2.0)
    _print_progress(live)
    output = capsys.readouterr().err
    assert "50.0%" in output and "30.0%" not in output
    assert "2 duplicates skipped" in output and "5 remaining" in output
    assert "2/s current" in output and "ETA: 2.5s" in output
    terminal = ProgressSnapshot(3, 1.0, 3.0, 10, "cancelled", 2, 5, 50.0, None, 2.0)
    _print_progress(terminal)
    output = capsys.readouterr().err
    assert "3/s average" in output and "ETA: unknown" in output
    _print_progress(ProgressSnapshot(3, 1.0, 3.0, 10, "running", 2, 5, 50.0, 2.5, 0.0))
    assert "ETA: 2.5s" in capsys.readouterr().err
    _print_progress(ProgressSnapshot(3, 1.0, 3.0, 10, "running", 2, 5, 50.0, None, 0.0))
    assert "ETA: unknown" in capsys.readouterr().err
