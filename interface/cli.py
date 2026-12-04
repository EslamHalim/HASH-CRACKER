import argparse
import json
import signal
import sqlite3
import sys
import threading
from pathlib import Path

from config import ALGORITHMS, DEFAULT_BATCH_SIZE, DEFAULT_DATABASE, MAX_BATCH_SIZE, OUTPUT_DIR
from core.brute_force import run_brute_force, search_space_size
from core.dictionary_attack import run_dictionary
from core.hash_identifier import identify_hash


EXIT_CODES = {"found": 0, "not_found": 1, "time_limit": 3, "cancelled": 130}


def _batch_size(value: str) -> int:
    try:
        size = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Batch size must be an integer from 1 to {MAX_BATCH_SIZE}.") from None
    if not 1 <= size <= MAX_BATCH_SIZE:
        raise argparse.ArgumentTypeError(f"Batch size must be an integer from 1 to {MAX_BATCH_SIZE}.")
    return size


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="HashScope: offline hash auditing for owned or explicitly authorized data only.")
    commands = parser.add_subparsers(dest="command", required=True)
    identify = commands.add_parser("identify", help="Show possible algorithms, not a proven identity")
    identify.add_argument("--hash", required=True)
    identify.add_argument("--json", action="store_true")
    for name, help_text in (("crack", "Run an authorized streaming dictionary audit"), ("brute-force", "Run a strictly bounded offline search")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--hash", required=True)
        command.add_argument("--algorithm", choices=ALGORITHMS,
                             help="Override automatic detection. Omit to auto-detect from --hash — "
                                  "an ambiguous format (e.g. MD5/NTLM) is then tested as both automatically.")
        command.add_argument("--workers", type=int, default=4 if name == "crack" else 1)
        command.add_argument("--batch-size", type=_batch_size, default=DEFAULT_BATCH_SIZE,
                             help=f"Candidates per bounded batch (1–{MAX_BATCH_SIZE}; default {DEFAULT_BATCH_SIZE})")
        command.add_argument("--authorized", action="store_true", help="Confirm you own the hashes or have explicit authorization")
        command.add_argument("--store-candidate", action=argparse.BooleanOptionalAction, default=True,
                             help="Log the recovered plaintext candidate in SQLite (on by default, matching "
                                  "standard offline-audit practice). Use --no-store-candidate to opt out.")
        command.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
        command.add_argument("--json", action="store_true", help="Print a machine-readable result (includes a match, if found)")
        command.add_argument("--quiet", action="store_true", help="Suppress live progress")
        if name == "crack":
            command.add_argument("--wordlist", type=Path, required=True)
            command.add_argument("--no-deduplicate", dest="deduplicate", action="store_false",
                                 help="Disable bounded-window duplicate skipping (on by default)")
        else:
            command.add_argument("--charset", required=True)
            command.add_argument("--min-length", type=int, default=1)
            command.add_argument("--max-length", type=int, default=3)
            command.add_argument("--max-candidates", type=int, default=100_000)
            command.add_argument("--max-seconds", type=float, default=10)
            command.add_argument("--confirm", action="store_true", help="Confirm the displayed bounded search; required in non-interactive mode")
    history = commands.add_parser("history", help="Read saved audit history without displaying candidates")
    history.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    history.add_argument("--limit", type=int, default=100)
    history.add_argument("--json", action="store_true")
    delete = commands.add_parser("delete", help="Delete local audit records (not secure forensic erasure)")
    delete.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    target = delete.add_mutually_exclusive_group(required=True)
    target.add_argument("--session")
    target.add_argument("--all", action="store_true")
    delete.add_argument("--confirm", action="store_true", required=True)
    report = commands.add_parser("report", help="Generate a PDF or CSV report (candidates redacted by default)")
    report.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    report.add_argument("--format", choices=("pdf", "csv"), default="pdf")
    report.add_argument("--output", type=Path)
    report.add_argument("--session", help="Export one audit UUID instead of the latest 10,000")
    report.add_argument("--include-candidates", action="store_true",
                        help="Include recovered plaintext candidates in this export. Off by default; use only "
                             "for data you own or are authorized to audit — the file then becomes sensitive.")
    dashboard = commands.add_parser("dashboard", help="Serve a token-protected dashboard on 127.0.0.1 only")
    dashboard.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    dashboard.add_argument("--port", type=int, default=8765)
    return parser


def _print_progress(progress) -> None:
    if progress.status == "counting":
        byte_total = "unknown" if progress.total_bytes is None else f"{progress.total_bytes:,}"
        detail = f"{progress.bytes_counted:,}/{byte_total} bytes counted | raw records: unknown | ETA: unknown"
    else:
        total = "unknown" if progress.total_candidates is None else f"{progress.total_candidates:,}"
        remaining = "unknown" if progress.remaining_candidates is None else f"{progress.remaining_candidates:,}"
        percent = "unknown" if progress.completion_percent is None else f"{progress.completion_percent:.1f}%"
        live = progress.status == "running"
        speed = progress.current_candidates_per_second if live else progress.candidates_per_second
        eta = (f"{progress.eta_seconds:.1f}s" if progress.eta_seconds is not None
               and (live or progress.remaining_candidates == 0) else "unknown")
        detail = (f"{progress.candidates_tested:,} tested | {progress.duplicates_skipped:,} duplicates skipped | "
                  f"{total} raw records | {remaining} remaining | {percent} | "
                  f"{speed:,.0f}/s {'current' if live else 'average'} | ETA: {eta}")
    print(f"\r{progress.status:10} | {detail} | {progress.duration_seconds:.2f}s   ",
          end="", file=sys.stderr, flush=True)


def _audit(args) -> int:
    from database.database import Database

    if not args.authorized:
        raise ValueError("Add --authorized only for hashes you own or have explicit permission to audit.")
    auto_detected = args.algorithm is None
    if auto_detected:
        try:
            identified = identify_hash(args.hash)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Could not detect an algorithm from --hash: {exc}") from None
        algorithm, *extra_algorithms = identified["candidates"]
        extra_algorithms = tuple(extra_algorithms)
    else:
        algorithm, extra_algorithms = args.algorithm, ()
    if args.command == "brute-force":
        total = search_space_size(args.charset, args.min_length, args.max_length, max_candidates=args.max_candidates, max_seconds=args.max_seconds)
        if not args.quiet:
            print(f"Search grows exponentially: {total:,} candidates; deadline {args.max_seconds:g}s.", file=sys.stderr)
        if not args.confirm:
            if not sys.stdin.isatty() or input("Type CONFIRM to search this authorized offline lab space: ") != "CONFIRM":
                raise ValueError("Bounded brute force requires --confirm or interactive CONFIRM.")
    db = Database(args.database)
    cancel = threading.Event()
    old_handler = None
    if threading.current_thread() is threading.main_thread():
        old_handler = signal.signal(signal.SIGINT, lambda signum, frame: cancel.set())
    try:
        options = {"workers": args.workers, "batch_size": args.batch_size, "cancel_event": cancel,
                   "extra_algorithms": extra_algorithms,
                   "on_progress": None if args.quiet else _print_progress}
        if args.command == "crack":
            result = run_dictionary(args.hash, algorithm, args.wordlist, deduplicate=args.deduplicate, **options)
        else:
            result = run_brute_force(
                args.hash, algorithm, args.charset, min_length=args.min_length, max_length=args.max_length,
                max_candidates=args.max_candidates, max_seconds=args.max_seconds, confirmed=True, **options,
            )
    finally:
        if old_handler is not None:
            signal.signal(signal.SIGINT, old_handler)
        if not args.quiet:
            print(file=sys.stderr)
    db.save(result, store_candidate=args.store_candidate)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=True))
    else:
        if auto_detected:
            note = (f"auto-detected; also tried {', '.join(a.upper() for a in extra_algorithms)}"
                    if extra_algorithms else "auto-detected from the hash")
        else:
            note = "manually specified"
        print(f"Session: {result.session_id}\nStatus: {result.status}\nAlgorithm: {result.algorithm} ({note})")
        if result.wordlist is not None:
            size = "unknown" if result.wordlist_size_bytes is None else f"{result.wordlist_size_bytes:,}"
            print(f"Wordlist: {json.dumps(result.wordlist, ensure_ascii=True)} | File size: {size} bytes")
        print(f"Tested: {result.candidates_tested:,} | Elapsed: {result.duration_seconds:.3f}s | Average speed: {result.candidates_per_second:,.0f}/s")
        total = "unknown" if result.total_candidates is None else f"{result.total_candidates:,}"
        remaining = "unknown" if result.remaining_candidates is None else f"{result.remaining_candidates:,}"
        percent = "unknown" if result.completion_percent is None else f"{result.completion_percent:.1f}%"
        print(f"Raw records: {total} | Duplicates skipped: {result.duplicates_skipped:,} | Remaining: {remaining} | Completion: {percent}")
        if result.recovered_candidate is not None:
            print("Recovered candidate: " + json.dumps(result.recovered_candidate, ensure_ascii=True))
        print("Candidate persistence: " + ("enabled (stored in SQLite)" if args.store_candidate else "disabled (--no-store-candidate)"))
    return EXIT_CODES[result.status]


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "identify":
            result = identify_hash(args.hash)
            if args.json:
                print(json.dumps(result))
            else:
                print(f"Possible algorithms: {', '.join(result['candidates'])}\nConfidence: {result['confidence']}\n{result['reason']}")
            return 0
        if args.command in ("crack", "brute-force"):
            return _audit(args)
        if args.command == "dashboard":
            if not 1024 <= args.port <= 65535:
                raise ValueError("Choose a local port between 1024 and 65535.")
            from interface.dashboard import serve_dashboard
            serve_dashboard(database_path=args.database, port=args.port)
            return 0
        from database.database import Database
        db = Database(args.database)
        if args.command == "delete":
            print(f"Deleted {db.delete(None if args.all else args.session)} audit record(s).")
        elif args.command == "history":
            records = [{k: v for k, v in row.items() if k != "recovered_candidate"} for row in db.history(args.limit)]
            if args.json:
                print(json.dumps(records, ensure_ascii=True))
            else:
                for row in records:
                    print(f"{row['session_id']} | {row['algorithm']:6} | {row['status']:10} | {row['candidates_tested']:>9,} tested | {row['created_at']}")
                if not records:
                    print("No audit history yet.")
        elif args.command == "report":
            from reports.report_generator import generate_report
            records = [db.get(args.session)] if args.session else db.history(10000)
            if records == [None]:
                raise ValueError("No audit exists with that session ID.")
            output = args.output or OUTPUT_DIR / f"audit-report.{args.format}"
            if output.exists():
                raise ValueError("Report destination exists. Choose a new --output filename.")
            generated = generate_report(records, output, args.format, include_candidates=args.include_candidates)
            print(f"Report saved: {generated}" + (" (includes recovered passwords — handle as sensitive)" if args.include_candidates else ""))
        return 0
    except (ValueError, FileNotFoundError, PermissionError) as exc:
        print(f"Error: {ascii(str(exc))[1:-1]}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, sqlite3.Error):
        print("Error: the local operation failed. Check dependencies, file permissions, and available disk space.", file=sys.stderr)
        return 4
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130
