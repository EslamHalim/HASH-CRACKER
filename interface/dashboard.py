"""Loopback-only, authenticated dashboard for authorized offline hash audits."""

from __future__ import annotations

import copy
import ipaddress
import re
import secrets
import threading
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from uuid import UUID

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from config import (
    ALGORITHMS,
    DEFAULT_BATCH_SIZE,
    DEFAULT_DATABASE,
    MAX_BATCH_SIZE,
    MAX_BRUTE_CANDIDATES,
    MAX_BRUTE_LENGTH,
    MAX_BRUTE_SECONDS,
    MAX_WORKERS,
    WORDLIST_DIR,
)
from core.brute_force import run_brute_force, search_space_size
from core.dictionary_attack import run_dictionary
from core.hash_identifier import identify_hash
from core.models import ProgressSnapshot
from database.database import Database
from reports.report_generator import generate_report

_BASE = Path(__file__).resolve().parent.parent
_HOST = re.compile(r"(localhost|127\.0\.0\.1)(?::([0-9]{1,5}))?", re.IGNORECASE)
_MUTATIONS = {"POST", "PUT", "PATCH", "DELETE"}


class _APIError(Exception):
    def __init__(self, message: str, status: int = 400):
        self.message = message
        self.status = status


class _AuditState:
    def __init__(self):
        self.lock = threading.Lock()
        self.active = False
        self.job_id = None
        self.status = "idle"
        self.wordlist = None
        self.progress = None
        self.result = None
        self.session_id = None
        self.error = None
        self.cancel_event = None
        self.thread = None

    def snapshot(self):
        with self.lock:
            return copy.deepcopy({
                "active": self.active,
                "job_id": self.job_id,
                "status": self.status,
                "wordlist": self.wordlist,
                "progress": self.progress,
                "result": self.result,
                "session_id": self.session_id,
                "error": self.error,
            })


def _integer(data, name, default, low, high):
    value = data.get(name, default)
    if type(value) is not int or not low <= value <= high:
        raise _APIError(f"{name} must be an integer from {low} to {high}.")
    return value


def _boolean(data, name, default=False):
    value = data.get(name, default)
    if type(value) is not bool:
        raise _APIError(f"{name} must be a boolean.")
    return value


def _valid_session_id(value):
    try:
        normalized = str(UUID(value))
        if normalized != value.lower():
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise _APIError("Invalid session identifier.") from None
    return normalized


def _wordlists(root: Path):
    """Map selectable basenames to regular text files contained in the root."""
    available = {}
    try:
        entries = list(root.iterdir())
    except OSError:
        return available
    for entry in entries:
        if entry.suffix.lower() != ".txt" or any(c in entry.name for c in ("/", "\\", ":")):
            continue
        try:
            resolved = entry.resolve(strict=True)
            resolved.relative_to(root)
            if resolved.is_file():
                available[entry.name] = resolved
        except (OSError, ValueError, RuntimeError):
            continue
    return dict(sorted(available.items(), key=lambda item: item[0].casefold()))


def _public_record(record, *, include_candidate=False):
    record = dict(record)
    if not include_candidate:
        record.pop("recovered_candidate", None)
    if record.get("wordlist"):
        record["wordlist"] = str(record["wordlist"]).replace("\\", "/").rsplit("/", 1)[-1]
    return record


def create_app(*, database_path=DEFAULT_DATABASE, wordlist_dir=WORDLIST_DIR,
               access_token: str | None = None) -> Flask:
    app = Flask(__name__, template_folder=str(_BASE / "templates"),
                static_folder=str(_BASE / "static"), static_url_path="/static")
    if access_token is None:
        access_token = secrets.token_urlsafe(32)
    if (not isinstance(access_token, str) or not access_token
            or not access_token.isascii() or any(c.isspace() for c in access_token)):
        raise ValueError("The access token must be a nonempty ASCII token without whitespace.")
    app.config.update(ACCESS_TOKEN=access_token, MAX_CONTENT_LENGTH=32 * 1024)
    root = Path(wordlist_dir).resolve()
    database = Database(database_path)
    state = _AuditState()
    app.extensions["audit_state"] = state

    @app.before_request
    def boundary():
        try:
            remote = ipaddress.ip_address(request.remote_addr or "")
            if not remote.is_loopback:
                raise ValueError
        except ValueError:
            raise _APIError("Local access only.", 403)
        host = request.headers.get("Host", "")
        match = _HOST.fullmatch(host)
        if not match:
            raise _APIError("Invalid host.", 403)
        if match.group(2):
            port = int(match.group(2))
            own_port = app.config.get("DASHBOARD_PORT", request.environ.get("SERVER_PORT", "80"))
            if not 1 <= port <= 65535 or port != int(own_port):
                raise _APIError("Invalid host.", 403)
        origin = request.headers.get("Origin")
        if origin is not None:
            try:
                parsed = urlsplit(origin)
                current = urlsplit(f"{request.scheme}://{host}")
                if (parsed.scheme != request.scheme or not _HOST.fullmatch(parsed.netloc)
                        or parsed.path or parsed.query or parsed.fragment
                        or parsed.hostname != current.hostname
                        or (parsed.port or (443 if parsed.scheme == "https" else 80))
                        != (current.port or (443 if current.scheme == "https" else 80))):
                    raise ValueError
            except ValueError:
                raise _APIError("Same-origin access required.", 403) from None
        if request.headers.get("Sec-Fetch-Site") == "cross-site":
            raise _APIError("Same-origin access required.", 403)
        if request.path == "/api" or request.path.startswith("/api/"):
            authorization = request.headers.get("Authorization", "")
            scheme, separator, supplied = authorization.partition(" ")
            # Compare bytes so malformed Unicode headers cannot raise TypeError.
            matches = secrets.compare_digest(supplied.encode("utf-8"),
                                             app.config["ACCESS_TOKEN"].encode("ascii"))
            if not separator or scheme.lower() != "bearer" or not matches:
                raise _APIError("A valid Bearer access token is required.", 401)
            if request.query_string:
                raise _APIError("API query parameters are not supported.")
            if request.method in _MUTATIONS:
                if not request.is_json:
                    raise _APIError("A JSON request body is required.", 415)
                if not isinstance(request.get_json(silent=True), dict):
                    raise _APIError("A JSON object is required.")

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self'; font-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
        )
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        if response.status_code == 401:
            response.headers["WWW-Authenticate"] = "Bearer"
        return response

    @app.errorhandler(_APIError)
    def api_error(error):
        return jsonify(error=error.message), error.status

    @app.errorhandler(Exception)
    def safe_error(error):
        if isinstance(error, HTTPException):
            messages = {404: "Not found.", 405: "Method not allowed.",
                        413: "Request body is too large.", 400: "Invalid request."}
            return jsonify(error=messages.get(error.code, "Request rejected.")), error.code
        # Never serialize or log worker, filesystem, database, or report exceptions.
        return jsonify(error="The operation could not be completed."), 500

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/config")
    def configuration():
        return jsonify(algorithms=list(ALGORITHMS), wordlists=list(_wordlists(root)),
                       max_workers=MAX_WORKERS, default_batch_size=DEFAULT_BATCH_SIZE,
                       max_batch_size=MAX_BATCH_SIZE,
                       brute_limits={"max_candidates": MAX_BRUTE_CANDIDATES,
                                     "max_seconds": int(MAX_BRUTE_SECONDS),
                                     "max_length": MAX_BRUTE_LENGTH})

    @app.post("/api/identify")
    def identify():
        value = request.get_json().get("target_hash")
        if not isinstance(value, str):
            raise _APIError("A hexadecimal target hash is required.")
        try:
            identified = identify_hash(value)
        except (TypeError, ValueError):
            raise _APIError("Enter a supported hexadecimal hash.") from None
        return jsonify(identified)

    @app.get("/api/job")
    def job():
        return jsonify(state.snapshot())

    def validate_start(data):
        if not _boolean(data, "authorized"):
            raise _APIError("Explicit authorization is required.")
        # Automatically log every recovered candidate to the local SQLite database by
        # default, matching standard offline-audit practice. Still overridable per
        # request (store_candidate: false) for anyone who wants an audit kept out of
        # storage entirely.
        store_candidate = _boolean(data, "store_candidate", True)
        target = data.get("target_hash")
        if not isinstance(target, str):
            raise _APIError("A hexadecimal target hash is required.")
        try:
            identified = identify_hash(target)
        except (TypeError, ValueError):
            raise _APIError("Enter a supported hexadecimal hash.") from None
        # The algorithm is never taken from the client: it is derived here from the hash itself,
        # so there is no manual algorithm selection. An ambiguous format (e.g. MD5/NTLM, both 32
        # hex characters) is resolved by testing every same-length candidate in one audit.
        algorithm, *extra_algorithms = identified["candidates"]
        target = identified["hash"]
        mode = data.get("mode", "dictionary")
        if mode not in ("dictionary", "brute_force"):
            raise _APIError("Select dictionary or brute_force mode.")
        workers = _integer(data, "workers", 4 if mode == "dictionary" else 1, 1, MAX_WORKERS)
        batch_size = _integer(data, "batch_size", DEFAULT_BATCH_SIZE, 1, MAX_BATCH_SIZE)
        kwargs = {"workers": workers, "batch_size": batch_size, "extra_algorithms": tuple(extra_algorithms)}
        wordlist_name = None
        total = None
        common = {"authorized", "store_candidate", "target_hash", "mode", "workers", "batch_size"}
        if mode == "dictionary":
            if set(data) - common - {"wordlist", "deduplicate"}:
                raise _APIError("Unsupported dictionary settings.")
            kwargs["deduplicate"] = _boolean(data, "deduplicate", True)
            wordlist_name = data.get("wordlist")
            if (not isinstance(wordlist_name, str) or not wordlist_name
                    or any(c in wordlist_name for c in ("/", "\\", ":", "\x00"))):
                raise _APIError("Select an available wordlist basename.")
            wordlist = _wordlists(root).get(wordlist_name)
            if wordlist is None:
                raise _APIError("The selected wordlist is unavailable.")
            worker, args = run_dictionary, (target, algorithm, wordlist)
        else:
            if set(data) - common - {"charset", "min_length", "max_length", "max_candidates",
                                     "max_seconds", "confirmed"}:
                raise _APIError("Unsupported brute-force settings.")
            if not _boolean(data, "confirmed"):
                raise _APIError("Explicit brute-force confirmation is required.")
            charset = data.get("charset")
            if not isinstance(charset, str) or not charset:
                raise _APIError("A nonempty character set is required.")
            kwargs.update(
                min_length=_integer(data, "min_length", 1, 0, MAX_BRUTE_LENGTH),
                max_length=_integer(data, "max_length", 3, 0, MAX_BRUTE_LENGTH),
                max_candidates=_integer(data, "max_candidates", 100000, 1, MAX_BRUTE_CANDIDATES),
                max_seconds=_integer(data, "max_seconds", 10, 1, int(MAX_BRUTE_SECONDS)),
            )
            try:
                total = search_space_size(charset, kwargs["min_length"], kwargs["max_length"],
                                          max_candidates=kwargs["max_candidates"],
                                          max_seconds=kwargs["max_seconds"])
            except (TypeError, ValueError):
                raise _APIError("Brute-force settings exceed the bounded search limits.") from None
            kwargs["confirmed"] = True
            worker, args = run_brute_force, (target, algorithm, charset)
        return worker, args, kwargs, store_candidate, wordlist_name, total

    @app.post("/api/start")
    def start():
        worker, args, kwargs, store_candidate, wordlist_name, total = validate_start(request.get_json())
        cancel_event = threading.Event()
        job_id = secrets.token_hex(16)
        last_progress = None

        def on_progress(snapshot):
            nonlocal last_progress
            progress = copy.deepcopy(snapshot.to_dict())
            with state.lock:
                if state.job_id == job_id and state.active:
                    last_progress = progress
                    state.progress = progress
                    if state.status != "cancelling" and progress["status"] in ("counting", "running"):
                        state.status = progress["status"]

        def execute():
            try:
                result = worker(*args, **kwargs, cancel_event=cancel_event, on_progress=on_progress)
                result = replace(result, wordlist=wordlist_name)
                public_result = _public_record(result.to_dict(), include_candidate=True)
                session_id = database.save(result, store_candidate=store_candidate)
                with state.lock:
                    state.result = public_result
                    state.session_id = session_id
                    state.status = result.status
                    previous = last_progress or {}
                    state.progress = ProgressSnapshot(
                        candidates_tested=result.candidates_tested,
                        duration_seconds=result.duration_seconds,
                        candidates_per_second=result.candidates_per_second,
                        total_candidates=result.total_candidates,
                        status=result.status,
                        duplicates_skipped=result.duplicates_skipped,
                        remaining_candidates=result.remaining_candidates,
                        completion_percent=result.completion_percent,
                        eta_seconds=result.eta_seconds,
                        current_candidates_per_second=previous.get("current_candidates_per_second", 0.0),
                        bytes_counted=previous.get("bytes_counted", 0),
                        total_bytes=previous.get("total_bytes"),
                    ).to_dict()
            except Exception:
                with state.lock:
                    state.status = "error"
                    state.error = "The audit could not be completed and saved. Check local setup and try again."
            finally:
                with state.lock:
                    state.active = False
                    state.cancel_event = None

        with state.lock:
            if state.active:
                raise _APIError("An audit is already active. Stop it or wait for completion.", 409)
            state.active = True
            state.job_id = job_id
            state.status = "counting" if wordlist_name is not None else "running"
            state.wordlist = wordlist_name
            state.error = state.result = state.session_id = None
            state.progress = ProgressSnapshot(
                0, 0.0, 0.0, total, state.status,
                remaining_candidates=total,
                completion_percent=0.0 if total is not None else None,
            ).to_dict()
            state.cancel_event = cancel_event
            state.thread = threading.Thread(target=execute, name="offline-audit", daemon=True)
            try:
                state.thread.start()
            except Exception:
                state.active = False
                state.cancel_event = None
                state.status = "error"
                state.error = "The audit could not be started."
                raise _APIError(state.error, 500) from None
        return jsonify(job_id=job_id, status="accepted"), 202

    @app.post("/api/stop")
    def stop():
        with state.lock:
            if not state.active or state.cancel_event is None:
                raise _APIError("There is no active audit to stop.", 409)
            state.cancel_event.set()
            state.status = "cancelling"
        return jsonify(status="cancelling"), 202

    @app.get("/api/history")
    def history():
        return jsonify(records=[_public_record(record) for record in database.history(limit=100)])

    @app.get("/api/history/<session_id>")
    def history_item(session_id):
        record = database.get(_valid_session_id(session_id))
        if record is None:
            raise _APIError("Session not found.", 404)
        return jsonify(_public_record(record))

    @app.delete("/api/history", defaults={"session_id": None})
    @app.delete("/api/history/<session_id>")
    def delete_history(session_id):
        if not _boolean(request.get_json(), "confirmed"):
            raise _APIError("Explicit deletion confirmation is required.")
        if session_id is not None:
            session_id = _valid_session_id(session_id)
        with state.lock:
            if state.active:
                raise _APIError("Wait for the active audit to finish before deleting history.", 409)
            deleted = database.delete(session_id=session_id)
            if session_id is not None and not deleted:
                raise _APIError("Session not found.", 404)
            if session_id is None or state.session_id == session_id:
                state.result = state.progress = state.session_id = state.job_id = state.error = None
                state.status = "idle"
        return jsonify(deleted=deleted)

    @app.post("/api/report/<report_format>", defaults={"session_id": None})
    @app.post("/api/report/<report_format>/<session_id>")
    def report(report_format, session_id):
        if report_format not in ("pdf", "csv"):
            raise _APIError("Select PDF or CSV format.")
        # Off by default: recovered candidates stay out of every export unless explicitly
        # requested for this one download, for data the operator owns or is authorized to audit.
        include_candidates = _boolean(request.get_json(), "include_candidates")
        if session_id is None:
            records = database.history(limit=100)
        else:
            record = database.get(_valid_session_id(session_id))
            if record is None:
                raise _APIError("Session not found.", 404)
            records = [record]
        records = [_public_record(record, include_candidate=include_candidates) for record in records]
        with TemporaryDirectory(prefix="offline-audit-report-") as temporary:
            output = Path(temporary) / f"audit-report.{report_format}"
            generate_report(records, output, report_format, include_candidates=include_candidates)
            content = output.read_bytes()
        response = Response(content, mimetype="application/pdf" if report_format == "pdf" else "text/csv")
        response.headers["Content-Disposition"] = f'attachment; filename="audit-report.{report_format}"'
        return response

    return app


def serve_dashboard(database_path=DEFAULT_DATABASE, port=8765):
    from waitress import serve

    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Port must be an integer from 1 to 65535.")
    app = create_app(database_path=database_path)
    app.config["DASHBOARD_PORT"] = port
    print(f"Local dashboard: http://127.0.0.1:{port}")
    print(f"Access token: {app.config['ACCESS_TOKEN']}")
    print("Paste the token into the dashboard. Keep this terminal open; press Ctrl+C to stop.")
    try:
        serve(app, host="127.0.0.1", port=port)
    finally:
        state = app.extensions["audit_state"]
        with state.lock:
            if state.cancel_event is not None:
                state.cancel_event.set()
            thread = state.thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=5)
