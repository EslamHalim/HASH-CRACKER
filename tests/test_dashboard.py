import json
import threading
from dataclasses import replace
from uuid import uuid4

import pytest

from config import DEFAULT_BATCH_SIZE, MAX_BATCH_SIZE, MAX_BRUTE_CANDIDATES, MAX_BRUTE_LENGTH, MAX_BRUTE_SECONDS
from core.hash_engine import compute_hash
from core.models import AttackResult, ProgressSnapshot
from database.database import Database
from interface.dashboard import create_app


TOKEN = "fictional-dashboard-test-token"


@pytest.fixture
def lab(tmp_path):
    wordlists = tmp_path / "wordlists"
    wordlists.mkdir()
    (wordlists / "lab.txt").write_text("first\nFictionalBrowserLab!27\nlast\n", encoding="utf-8")
    database = tmp_path / "audits.sqlite3"
    app = create_app(database_path=database, wordlist_dir=wordlists, access_token=TOKEN)
    app.config.update(TESTING=True)
    return app, app.test_client(), wordlists, Database(database)


def request(client, path, *, method="GET", body=None, headers=None, environ=None):
    return client.open(path, method=method, json=body, headers={"Authorization": "Bearer " + TOKEN, **(headers or {})}, environ_overrides=environ or {})


def settings(**changes):
    payload = {"target_hash": compute_hash("FictionalBrowserLab!27", "md5"), "wordlist": "lab.txt", "workers": 2, "authorized": True}
    payload.update(changes)
    return payload


def wait_job(app):
    state = app.extensions["audit_state"]
    thread = state.thread
    if thread is not None:
        thread.join(timeout=3)
        assert not thread.is_alive()
    return state.snapshot()


def result(**changes):
    record = AttackResult(str(uuid4()), "2026-11-20T12:00:00+00:00", "a" * 32, "md5", "dictionary", "lab.txt", 3, 0.1, 30.0, "found", "PrivateFictionalCandidate_27", None)
    return replace(record, **changes)


def test_selected_file_is_not_replaced_by_sample(lab):
    app, client, root, database = lab
    (root / "sample_passwords.txt").write_bytes(b"not-password\n")
    selected = root / "md5-five.txt"
    contents = b"admin123\nhello123\ntest123\npassword\nqwerty123\n"
    selected.write_bytes(contents)
    response = request(client, "/api/start", method="POST", body=settings(
        wordlist=selected.name, target_hash="5f4dcc3b5aa765d61d8327deb882cf99",
        workers=1, batch_size=1))
    assert response.status_code == 202
    job = wait_job(app)
    assert job["wordlist"] == selected.name
    result = job["result"]
    assert result["wordlist"] == selected.name
    assert result["wordlist_size_bytes"] == len(contents)
    assert result["status"] == "found"
    assert result["recovered_candidate"] == "password"
    assert result["total_candidates"] == 5
    assert result["candidates_tested"] == 4
    assert job["progress"]["total_bytes"] == len(contents)
    saved = database.get(job["session_id"])
    assert saved["wordlist_size_bytes"] == len(contents)
    assert saved["recovered_candidate"] == "password"
    assert str(root) not in json.dumps(request(client, "/api/job").json)
    assert selected.read_bytes() == contents
    assert (root / "sample_passwords.txt").read_bytes() == b"not-password\n"
    rejected = request(client, "/api/start", method="POST", body=settings(wordlist="missing.txt"))
    assert rejected.status_code == 400
    assert len(database.history()) == 1


def test_public_shell_and_headers(lab):
    app, client, _, _ = lab
    page = client.get("/")
    assert page.status_code == 200
    assert TOKEN.encode() not in page.data
    assert b"/static/js/dashboard.js" in page.data
    for path in ("/", "/static/js/dashboard.js", "/static/css/style.css"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Referrer-Policy"] == "no-referrer"


@pytest.mark.parametrize("path", ["/api/config", "/api/job", "/api/history", "/api/report/pdf", "/api/report/csv", "/api/unknown"])
def test_api_requires_authentication(lab, path):
    _, client, _, _ = lab
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get(path, headers={"Authorization": "Basic " + TOKEN}).status_code == 401


@pytest.mark.parametrize("method,path", [("POST", "/api/start"), ("POST", "/api/stop"), ("POST", "/api/identify"), ("DELETE", "/api/history")])
def test_mutations_require_authentication(lab, method, path):
    _, client, _, _ = lab
    assert client.open(path, method=method, json={}).status_code == 401


@pytest.mark.parametrize("host", ["attacker.example", "127.0.0.1.attacker.example", "localhost.attacker", "localhost:65536", "localhost:8765", "user@localhost", "[::1]"])
def test_host_boundary(lab, host):
    _, client, _, _ = lab
    assert request(client, "/api/config", headers={"Host": host}).status_code == 403


@pytest.mark.parametrize("remote", ["192.168.1.1", "10.0.0.1", "203.0.113.1", "invalid", ""])
def test_remote_boundary(lab, remote):
    _, client, _, _ = lab
    assert request(client, "/api/config", environ={"REMOTE_ADDR": remote}).status_code == 403


@pytest.mark.parametrize("origin", ["https://localhost", "http://attacker.example", "http://localhost:9999", "null", "http://localhost/path", "http://localhost?x=1", "http://127.0.0.1"])
def test_origin_boundary(lab, origin):
    _, client, _, _ = lab
    assert request(client, "/api/config", headers={"Origin": origin}).status_code == 403


def test_same_origin_and_port(lab):
    app, client, _, _ = lab
    assert request(client, "/api/config", headers={"Origin": "http://localhost"}).status_code == 200
    app.config["DASHBOARD_PORT"] = 8765
    assert request(client, "/api/config", headers={"Host": "127.0.0.1:8765", "Origin": "http://127.0.0.1:8765"}).status_code == 200
    assert request(client, "/api/config", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_no_query_tokens_or_form_csrf(lab):
    _, client, _, _ = lab
    assert client.get("/api/config?token=" + TOKEN).status_code == 401
    assert request(client, "/api/config?x=1").status_code == 400
    assert client.post("/api/start", data={"authorized": "true"}, headers={"Authorization": "Bearer " + TOKEN}).status_code == 415
    assert client.post("/api/start", data="{broken", content_type="application/json", headers={"Authorization": "Bearer " + TOKEN}).status_code == 400
    assert request(client, "/api/start", method="POST", body=[]).status_code == 400
    assert request(client, "/api/start", method="POST", body={"large": "a" * 33000}).status_code == 413


def test_wordlist_allowlist(lab):
    _, client, root, _ = lab
    (root / "not-words.bin").write_bytes(b"hello")
    (root / "directory.txt").mkdir()
    assert request(client, "/api/config").json["wordlists"] == ["lab.txt"]
    for name in ("../outside.txt", "..\\outside.txt", "/tmp/outside.txt", "C:\\outside.txt", "missing.txt", "directory.txt", "lab.txt\x00"):
        response = request(client, "/api/start", method="POST", body=settings(wordlist=name))
        assert response.status_code == 400


def test_escaping_symlink_is_not_selectable(lab, tmp_path):
    _, client, root, _ = lab
    outside = tmp_path / "outside.txt"
    outside.write_text("fictional\n", encoding="utf-8")
    try:
        (root / "escape.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("OS does not permit symlink creation for this account")
    assert "escape.txt" not in request(client, "/api/config").json["wordlists"]
    assert request(client, "/api/start", method="POST", body=settings(wordlist="escape.txt")).status_code == 400


@pytest.mark.parametrize("changes", [
    {"authorized": False}, {"authorized": "yes"}, {"store_candidate": "true"},
    {"workers": True}, {"workers": 0}, {"workers": 33}, {"workers": 1.5},
    {"algorithm": "bcrypt"}, {"target_hash": "invalid"}, {"algorithm": "sha512"},
    {"mode": "online"}, {"unknown": "setting"}, {"wordlist": None},
])
def test_start_validation(lab, changes):
    app, client, _, db = lab
    assert request(client, "/api/start", method="POST", body=settings(**changes)).status_code == 400
    assert app.extensions["audit_state"].thread is None
    assert db.history() == []


def test_identify_is_ambiguous(lab):
    _, client, _, _ = lab
    response = request(client, "/api/identify", method="POST", body={"target_hash": "a" * 32})
    assert response.status_code == 200 and response.json["candidates"] == ["md5", "ntlm"]
    assert request(client, "/api/identify", method="POST", body={"target_hash": "invalid"}).status_code == 400


@pytest.mark.parametrize("retain", [False, True])
def test_real_dictionary_and_privacy(lab, retain):
    app, client, _, db = lab
    assert request(client, "/api/start", method="POST", body=settings(store_candidate=retain)).status_code == 202
    job = wait_job(app)
    assert job["status"] == "found"
    assert job["result"]["recovered_candidate"] == "FictionalBrowserLab!27"
    saved = db.get(job["session_id"])
    assert saved["recovered_candidate"] == ("FictionalBrowserLab!27" if retain else None)
    assert b"FictionalBrowserLab!27" not in request(client, "/api/history").data
    assert "recovered_candidate" not in request(client, "/api/history/" + saved["session_id"]).json
    response = request(client, "/api/report/csv/" + saved["session_id"], method="POST", body={})
    assert response.status_code == 200 and b"FictionalBrowserLab!27" not in response.data
    assert request(client, "/api/job").json["result"]["recovered_candidate"] == "FictionalBrowserLab!27"


def test_report_include_candidates_is_explicit_opt_in(lab):
    app, client, _, db = lab
    assert request(client, "/api/start", method="POST", body=settings()).status_code == 202
    session_id = wait_job(app)["session_id"]
    default_csv = request(client, "/api/report/csv/" + session_id, method="POST", body={})
    assert default_csv.status_code == 200 and b"FictionalBrowserLab!27" not in default_csv.data
    included_csv = request(client, "/api/report/csv/" + session_id, method="POST",
                           body={"include_candidates": True})
    assert included_csv.status_code == 200 and b"FictionalBrowserLab!27" in included_csv.data
    included_pdf = request(client, "/api/report/pdf/" + session_id, method="POST",
                           body={"include_candidates": True})
    assert included_pdf.status_code == 200 and included_pdf.data.startswith(b"%PDF-")
    bulk = request(client, "/api/report/csv", method="POST", body={"include_candidates": True})
    assert bulk.status_code == 200 and b"FictionalBrowserLab!27" in bulk.data


def test_brute_match_and_empty_candidate(lab):
    app, client, _, _ = lab
    body = {"target_hash": compute_hash("ba", "md5"), "mode": "brute_force", "charset": "ab", "max_length": 2, "max_candidates": 6, "max_seconds": 2, "confirmed": True, "authorized": True}
    assert request(client, "/api/start", method="POST", body=body).status_code == 202
    assert wait_job(app)["result"]["recovered_candidate"] == "ba"
    body.update(target_hash=compute_hash("", "md5"), min_length=0, max_length=0)
    assert request(client, "/api/start", method="POST", body=body).status_code == 202
    assert wait_job(app)["result"]["recovered_candidate"] == ""


@pytest.mark.parametrize("changes", [{"confirmed": False}, {"max_length": 13}, {"charset": "aa"}, {"max_candidates": 1}, {"max_seconds": MAX_BRUTE_SECONDS + 1}, {"max_seconds": True}, {"min_length": 4}, {"max_candidates": MAX_BRUTE_CANDIDATES + 1}])
def test_brute_limits(lab, changes):
    app, client, _, _ = lab
    body = {"target_hash": "a" * 32, "mode": "brute_force", "charset": "ab", "max_length": 2, "max_candidates": 6, "max_seconds": 2, "confirmed": True, "authorized": True, **changes}
    assert request(client, "/api/start", method="POST", body=body).status_code == 400
    assert app.extensions["audit_state"].thread is None


def test_stop_conflict_and_single_active_job(lab, monkeypatch):
    app, client, _, db = lab
    entered = threading.Event()

    def waiting(*args, cancel_event, on_progress, **kwargs):
        entered.set()
        assert cancel_event.wait(timeout=3)
        return result(status="cancelled", recovered_candidate=None)

    monkeypatch.setattr("interface.dashboard.run_dictionary", waiting)
    assert request(client, "/api/stop", method="POST", body={}).status_code == 409
    assert request(client, "/api/start", method="POST", body=settings()).status_code == 202
    assert entered.wait(timeout=1)
    try:
        assert request(client, "/api/start", method="POST", body=settings()).status_code == 409
        assert request(client, "/api/history", method="DELETE", body={"confirmed": True}).status_code == 409
        assert request(client, "/api/job").json["active"] is True
    finally:
        assert request(client, "/api/stop", method="POST", body={}).status_code == 202
    assert wait_job(app)["status"] == "cancelled"
    assert len(db.history()) == 1


def test_worker_error_is_sanitized_and_can_restart(lab, monkeypatch):
    app, client, _, db = lab

    def failing(*args, **kwargs):
        raise RuntimeError("PRIVATE-CANDIDATE PRIVATE-SERVER-PATH")

    with monkeypatch.context() as patch:
        patch.setattr("interface.dashboard.run_dictionary", failing)
        assert request(client, "/api/start", method="POST", body=settings()).status_code == 202
        assert wait_job(app)["status"] == "error"
        assert b"PRIVATE" not in request(client, "/api/job").data
        assert db.history() == []
    assert request(client, "/api/start", method="POST", body=settings()).status_code == 202
    assert wait_job(app)["status"] == "found"


def test_history_reports_and_confirmed_deletion(lab):
    app, client, _, db = lab
    audit = result()
    db.save(audit, store_candidate=True)
    for extension in ("pdf", "csv"):
        response = request(client, "/api/report/" + extension, method="POST", body={})
        assert response.status_code == 200
        assert "attachment" in response.headers["Content-Disposition"]
        if extension == "pdf":
            assert response.data.startswith(b"%PDF-")
    for path in ("/api/history/not-uuid", "/api/report/pdf/not-uuid"):
        assert request(client, path, method="POST" if "report" in path else "GET", body={} if "report" in path else None).status_code == 400
    assert request(client, "/api/history/" + str(uuid4())).status_code == 404
    assert request(client, "/api/history", method="DELETE", body={}).status_code == 400
    assert request(client, "/api/history/" + audit.session_id, method="DELETE", body={"confirmed": True}).json == {"deleted": 1}
    assert db.history() == []
    assert request(client, "/api/history", method="DELETE", body={"confirmed": True}).json == {"deleted": 0}


def test_database_failure_is_sanitized(lab, monkeypatch):
    _, client, _, _ = lab
    def failing(*args, **kwargs):
        raise RuntimeError("PRIVATE DATABASE PATH")
    monkeypatch.setattr(Database, "history", failing)
    response = request(client, "/api/history")
    assert response.status_code == 500 and b"PRIVATE" not in response.data


def test_generated_token_is_not_in_html(tmp_path):
    app = create_app(database_path=tmp_path / "test.sqlite3", wordlist_dir=tmp_path)
    assert len(app.config["ACCESS_TOKEN"]) >= 32
    assert app.config["ACCESS_TOKEN"].encode() not in app.test_client().get("/").data


def test_batch_configuration(lab):
    _, client, _, _ = lab
    config = request(client, "/api/config").json
    assert config["default_batch_size"] == DEFAULT_BATCH_SIZE == 1024
    assert config["max_batch_size"] == MAX_BATCH_SIZE == 8192
    assert config["brute_limits"] == {"max_candidates": MAX_BRUTE_CANDIDATES, "max_length": MAX_BRUTE_LENGTH, "max_seconds": int(MAX_BRUTE_SECONDS)}
    assert TOKEN not in json.dumps(config)


@pytest.mark.parametrize("mode", ["dictionary", "brute_force"])
@pytest.mark.parametrize("value", [True, False, 0, -1, 8193, 1.5, "1024", None])
def test_batch_request_validation(lab, mode, value):
    app, client, _, db = lab
    body = settings(batch_size=value) if mode == "dictionary" else {
        "target_hash": "a" * 32, "mode": mode,
        "charset": "ab", "max_length": 2, "confirmed": True, "authorized": True,
        "batch_size": value,
    }
    response = request(client, "/api/start", method="POST", body=body)
    assert response.status_code == 400
    assert response.json["error"] == "batch_size must be an integer from 1 to 8192."
    assert app.extensions["audit_state"].thread is None
    assert db.history() == []


@pytest.mark.parametrize("value", [None, "true", "false", 1, 0, [], {}])
def test_deduplicate_requires_boolean(lab, value):
    app, client, _, _ = lab
    response = request(client, "/api/start", method="POST", body=settings(deduplicate=value))
    assert response.status_code == 400
    assert response.json["error"] == "deduplicate must be a boolean."
    assert app.extensions["audit_state"].thread is None


@pytest.mark.parametrize("mode,extra", [
    ("dictionary", {"max_candidates": 1}), ("dictionary", {"count_limit": 1}),
    ("dictionary", {"max_file_bytes": 1}), ("dictionary", {"batch_bytes": 1024}),
    ("dictionary", {"dedupe_window": 100}), ("dictionary", {"on_progress": "callback"}),
    ("brute_force", {"deduplicate": True}), ("brute_force", {"deduplicate": False}),
    ("brute_force", {"wordlist": "lab.txt"}), ("brute_force", {"batch_bytes": 1024}),
])
def test_new_settings_preserve_mode_allowlists(lab, mode, extra):
    app, client, _, _ = lab
    body = settings(batch_size=1024, deduplicate=True) if mode == "dictionary" else {
        "target_hash": "a" * 32, "mode": mode,
        "charset": "ab", "max_length": 2, "confirmed": True, "authorized": True,
        "batch_size": 1024,
    }
    body.update(extra)
    response = request(client, "/api/start", method="POST", body=body)
    assert response.status_code == 400
    assert "Unsupported" in response.json["error"]
    assert app.extensions["audit_state"].thread is None


@pytest.mark.parametrize("mode,batch,deduplicate", [
    ("dictionary", None, None), ("dictionary", 1, True), ("dictionary", 8192, False),
    ("brute_force", None, None), ("brute_force", 1, None), ("brute_force", 8192, None),
])
def test_request_forwarding_and_complete_fallback_metrics(lab, monkeypatch, mode, batch, deduplicate):
    app, client, _, db = lab
    captured = {}
    audit = result(attack_type=mode, status="cancelled", recovered_candidate=None,
                   total_candidates=20, duplicates_skipped=2 if mode == "dictionary" else 0,
                   remaining_candidates=15 if mode == "dictionary" else 17,
                   completion_percent=25.0 if mode == "dictionary" else 15.0, eta_seconds=None)

    def fake(*args, **kwargs):
        captured.update(kwargs)
        return audit

    monkeypatch.setattr("interface.dashboard.run_dictionary" if mode == "dictionary" else "interface.dashboard.run_brute_force", fake)
    body = settings() if mode == "dictionary" else {
        "target_hash": "a" * 32, "mode": mode,
        "charset": "ab", "max_length": 2, "confirmed": True, "authorized": True,
    }
    if batch is not None:
        body["batch_size"] = batch
    if deduplicate is not None:
        body["deduplicate"] = deduplicate
    assert request(client, "/api/start", method="POST", body=body).status_code == 202
    job = wait_job(app)
    assert captured["batch_size"] == (DEFAULT_BATCH_SIZE if batch is None else batch)
    assert callable(captured["on_progress"]) and isinstance(captured["cancel_event"], threading.Event)
    if mode == "dictionary":
        assert captured["deduplicate"] is (True if deduplicate is None else deduplicate)
    else:
        assert "deduplicate" not in captured and captured["confirmed"] is True
    for key in ("candidates_tested", "duration_seconds", "candidates_per_second", "total_candidates",
                "status", "duplicates_skipped", "remaining_candidates", "completion_percent", "eta_seconds"):
        assert job["progress"][key] == audit.to_dict()[key]
    assert job["progress"]["current_candidates_per_second"] == 0.0
    assert job["progress"]["bytes_counted"] == 0
    assert job["progress"]["total_bytes"] is None
    saved = db.get(job["session_id"])
    for key in ("duplicates_skipped", "remaining_candidates", "completion_percent", "eta_seconds"):
        assert saved[key] == job["result"][key]


@pytest.mark.parametrize("status", ["found", "not_found", "cancelled", "time_limit"])
def test_terminal_callback_keeps_every_metric(lab, monkeypatch, status):
    app, client, _, _ = lab
    terminal = ProgressSnapshot(3, 1.0, 3.0, 10, status, 2, 5, 50.0, None, 1.5, 123, 123)

    def fake(*args, on_progress, **kwargs):
        on_progress(terminal)
        return result(status=status, total_candidates=10, duration_seconds=1.0,
                      candidates_per_second=3.0, duplicates_skipped=2,
                      remaining_candidates=5, completion_percent=50.0, eta_seconds=None)

    monkeypatch.setattr("interface.dashboard.run_dictionary", fake)
    assert request(client, "/api/start", method="POST", body=settings()).status_code == 202
    job = wait_job(app)
    assert job["progress"] == terminal.to_dict()
    assert request(client, "/api/job").json["progress"] == terminal.to_dict()


def test_counting_then_running_updates_state(lab, monkeypatch):
    app, client, _, _ = lab
    counted = threading.Event()
    run = threading.Event()
    running = threading.Event()
    finish = threading.Event()
    preflight = ProgressSnapshot(0, 0.2, 0.0, None, "counting", bytes_counted=50, total_bytes=100)
    live = ProgressSnapshot(3, 1.0, 3.0, 10, "running", 2, 5, 50.0, 2.5, 2.0, 100, 100)

    def fake(*args, on_progress, **kwargs):
        on_progress(preflight)
        counted.set()
        assert run.wait(timeout=3)
        on_progress(live)
        running.set()
        assert finish.wait(timeout=3)
        return result(status="cancelled", recovered_candidate=None, total_candidates=10,
                      duplicates_skipped=2, remaining_candidates=5, completion_percent=50.0)

    monkeypatch.setattr("interface.dashboard.run_dictionary", fake)
    assert request(client, "/api/start", method="POST", body=settings()).status_code == 202
    try:
        assert counted.wait(timeout=1)
        job = request(client, "/api/job").json
        assert job["status"] == "counting" and job["progress"] == preflight.to_dict()
        assert job["progress"]["total_candidates"] is None
        run.set()
        assert running.wait(timeout=1)
        job = request(client, "/api/job").json
        assert job["status"] == "running" and job["progress"] == live.to_dict()
    finally:
        run.set()
        finish.set()
        wait_job(app)
    final = request(client, "/api/job").json["progress"]
    assert final["bytes_counted"] == final["total_bytes"] == 100
    assert final["eta_seconds"] is None and final["remaining_candidates"] == 5


def test_counting_cancellation_is_not_overwritten_by_callback(lab, monkeypatch):
    app, client, _, db = lab
    entered = threading.Event()
    after_stop = threading.Event()
    finish = threading.Event()
    preflight = ProgressSnapshot(0, 0.1, 0.0, None, "counting", bytes_counted=25, total_bytes=100)
    terminal = replace(preflight, status="cancelled", bytes_counted=50)

    def fake(*args, cancel_event, on_progress, **kwargs):
        on_progress(preflight)
        entered.set()
        assert cancel_event.wait(timeout=3)
        on_progress(replace(preflight, bytes_counted=50))
        after_stop.set()
        assert finish.wait(timeout=3)
        on_progress(terminal)
        return result(status="cancelled", recovered_candidate=None, candidates_tested=0,
                      total_candidates=None, candidates_per_second=0.0)

    monkeypatch.setattr("interface.dashboard.run_dictionary", fake)
    assert request(client, "/api/start", method="POST", body=settings()).status_code == 202
    try:
        assert entered.wait(timeout=1)
        assert request(client, "/api/stop", method="POST", body={}).status_code == 202
        assert after_stop.wait(timeout=1)
        job = request(client, "/api/job").json
        assert job["status"] == "cancelling"
        assert job["progress"]["bytes_counted"] == 50
    finally:
        app.extensions["audit_state"].cancel_event.set()
        finish.set()
        job = wait_job(app)
    assert job["status"] == "cancelled" and job["active"] is False
    assert job["progress"] == terminal.to_dict()
    assert db.get(job["session_id"])["status"] == "cancelled"


def test_dashboard_new_controls_and_security_selectors(lab):
    import re
    _, client, _, _ = lab
    html = client.get("/").get_data(as_text=True)
    script = client.get("/static/js/dashboard.js").get_data(as_text=True)
    ids = set(re.findall(r'id="([^"\s]+)"', html))
    assert set(re.findall(r'\$\("([^"\s]+)"\)', script)) <= ids
    for selector in ("batch-size", "deduplicate", "stat-total", "stat-remaining", "stat-eta",
                     "stat-percent", "stat-duplicates", "rate-label", "count-progress", "brute-cardinality"):
        assert selector in ids
    assert 'id="deduplicate" type="checkbox" checked' in html
    assert 'id="store-candidate" type="checkbox" checked' in html
    assert 'id="export-include-candidates" type="checkbox" disabled' in html
    assert "additional streaming pass" in html and "raw records" in html
    assert "localStorage" not in script and "sessionStorage" not in script and "innerHTML" not in script
    assert 'mode: "same-origin"' in script and 'credentials: "omit"' in script


def test_browser_bigint_preflight_and_live_metrics(lab):
    """Exercise the existing browser script without adding a JS dependency."""
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is unavailable for the dependency-free browser-script check")
    _, client, _, _ = lab
    source = client.get("/static/js/dashboard.js").get_data(as_text=True)
    marker = "  updateBrutePreflight();\n  controls();\n})();"
    assert marker in source
    source = source.replace(marker, "  globalThis.testUI = { updateBrutePreflight, renderJob };\n" + marker)
    harness = r'''
const assert = require("node:assert/strict");
const vm = require("node:vm");
const elements = new Map();
function element(id) {
  if (!elements.has(id)) elements.set(id, {
    value: "", max: "", textContent: "", className: "", validityMessage: "",
    addEventListener() {},
    setCustomValidity(message) { this.validityMessage = message; },
    removeAttribute(name) { delete this[name]; },
  });
  return elements.get(id);
}
const radios = [{ value: "dictionary", addEventListener() {} }, { value: "brute_force", addEventListener() {} }];
const context = {
  document: {
    getElementById: element,
    querySelector() { return radios[0]; },
    querySelectorAll(selector) { return selector.includes('input[name="mode"]') ? radios : []; },
  },
  window: { addEventListener() {} },
  Intl,
};
vm.createContext(context);
'''
    harness += "\nvm.runInContext(" + json.dumps(source) + ", context);\n"
    harness += r'''
const { updateBrutePreflight, renderJob } = context.testUI;
const format = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 });
element("charset").value = "\u{1D11E}a";
element("min-length").value = "0";
element("max-length").value = "2";
element("max-length").max = "12";
element("max-candidates").value = "100000";
element("max-candidates").max = "1000000";
assert.equal(updateBrutePreflight(), 7n);
assert.ok(element("brute-cardinality").textContent.includes("2 literal Unicode characters"));
element("max-length").value = "0";
assert.equal(updateBrutePreflight(), 1n);
element("charset").value = "aa";
assert.equal(updateBrutePreflight(), null);
assert.ok(element("charset").validityMessage.includes("duplicate"));
element("charset").value = "ab";
element("charset").value = Array.from({ length: 128 }, (_, i) => String.fromCodePoint(0x100 + i)).join("");
element("min-length").value = "12";
element("max-length").value = "12";
assert.equal(updateBrutePreflight(), null);
assert.ok(element("brute-cardinality").textContent.includes(format.format(128n ** 12n)));
assert.ok(element("max-candidates").validityMessage.includes("exceeds"));
const progress = {
  candidates_tested: 3, total_candidates: 10, duration_seconds: 1,
  candidates_per_second: 3, current_candidates_per_second: 2,
  duplicates_skipped: 2, remaining_candidates: 5, completion_percent: 50,
  eta_seconds: 2.5, status: "running",
};
renderJob({ active: true, status: "running", progress, result: null });
assert.equal(element("stat-rate").textContent, format.format(2));
assert.ok(element("rate-label").textContent.startsWith("Current"));
assert.equal(element("job-progress").value, 50);
assert.equal(element("stat-percent").textContent, "50.0%");
assert.equal(element("stat-remaining").textContent, format.format(5));
assert.equal(element("stat-eta").textContent, "2.5");
assert.ok(element("stat-duplicates").textContent.includes(format.format(2)));
renderJob({ active: true, status: "running", progress: { ...progress, current_candidates_per_second: 0 }, result: null });
assert.equal(element("stat-eta").textContent, "2.5");
renderJob({ active: true, status: "running", progress: { ...progress, eta_seconds: null }, result: null });
assert.equal(element("stat-eta").textContent, "Unknown");
renderJob({ active: true, status: "counting", progress: {
  ...progress, status: "counting", total_candidates: null, completion_percent: null,
  remaining_candidates: null, bytes_counted: 25, total_bytes: 100,
}, result: null });
assert.equal(element("stat-total").textContent, "Unknown");
assert.equal(element("stat-remaining").textContent, "Unknown");
assert.equal(element("stat-percent").textContent, "Unknown");
assert.equal(element("stat-eta").textContent, "Unknown");
assert.equal(element("count-progress").hidden, false);
assert.ok(element("count-progress").textContent.includes(`${format.format(25)} / ${format.format(100)} bytes`));
assert.equal("value" in element("job-progress"), false);
renderJob({ active: false, status: "cancelled", progress: { ...progress, status: "cancelled" },
  result: { algorithm: "md5", attack_type: "dictionary", status: "cancelled", recovered_candidate: null } });
assert.equal(element("stat-rate").textContent, format.format(3));
assert.ok(element("rate-label").textContent.startsWith("Average"));
assert.equal(element("stat-eta").textContent, "Unknown");
assert.equal(element("job-progress").value, 50);
renderJob({ active: false, status: "found", wordlist: "backend-selected.txt", progress: {
  ...progress, status: "found", total_candidates: 5, remaining_candidates: 1, completion_percent: 80,
}, result: { wordlist: "backend-selected.txt", wordlist_size_bytes: 45,
  algorithm: "md5", attack_type: "dictionary", status: "found", recovered_candidate: "password" } });
assert.equal(element("count-progress").hidden, false);
assert.ok(element("count-progress").textContent.includes("Backend wordlist: backend-selected.txt"));
assert.ok(element("count-progress").textContent.includes("File size: 45 bytes"));
assert.ok(element("count-progress").textContent.includes("Raw records: 5"));
'''
    checked = subprocess.run([node], input=harness, text=True, capture_output=True, timeout=10, check=False)
    assert checked.returncode == 0, checked.stderr
