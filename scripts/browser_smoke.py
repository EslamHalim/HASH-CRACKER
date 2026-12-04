import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.hash_engine import compute_hash
from database.database import Database


def installed_browser():
    custom = os.environ.get("HASHSCOPE_BROWSER")
    if custom and Path(custom).is_file():
        return custom
    candidates = [
        Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "Google/Chrome/Application/chrome.exe",
        Path(os.environ.get("PROGRAMFILES(X86)", "C:/Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    for name in ("chromium", "chromium-browser", "google-chrome", "microsoft-edge"):
        executable = shutil.which(name)
        if executable:
            return executable
    raise RuntimeError("Install Chrome/Edge/Chromium or set HASHSCOPE_BROWSER to its executable path.")


def main():
    from playwright.sync_api import sync_playwright

    executable = installed_browser()
    directory = ROOT / "output" / ("browser-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    directory.mkdir(parents=True)
    database = directory / "browser.sqlite3"
    browser_wordlist = ROOT / "wordlists" / (directory.name + "-fictional.txt")
    md5_wordlist = ROOT / "wordlists" / (directory.name + "-md5-five.txt")
    with md5_wordlist.open("xb") as stream:
        stream.write(b"admin123\nhello123\ntest123\npassword\nqwerty123\n")
    with browser_wordlist.open("x", encoding="utf-8", newline="\n") as stream:
        for index in range(100000):
            candidate = f"FictionalBrowser-{index:08d}!\n"
            stream.write(candidate)
            stream.write(candidate)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-u", str(ROOT / "main.py"), "dashboard", "--database", str(database), "--port", str(port)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", cwd=ROOT,
    )
    output = queue.Queue()

    def read_startup():
        for line in process.stdout:
            output.put(line)

    threading.Thread(target=read_startup, daemon=True).start()
    token = None
    outcomes = []
    errors = []
    console_errors = []
    external = []
    try:
        while token is None:
            line = output.get(timeout=15)
            if line.startswith("Access token: "):
                token = line.partition(": ")[2].strip()
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=executable, headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 1100}, accept_downloads=True)
            page = context.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("console", lambda message: console_errors.append(message.text) if message.type == "error" else None)
            page.on("request", lambda request: external.append(request.url) if not request.url.startswith(url + "/") and not request.url.startswith("blob:") else None)
            page.goto(url, wait_until="networkidle")
            assert page.locator("#start-button").is_disabled()
            assert token not in page.content()
            response = context.request.get(url + "/api/history")
            assert response.status == 401
            page.locator("#access-token").fill("deliberately-invalid-lab-token")
            page.locator("#connect-button").click()
            page.wait_for_function("() => document.getElementById('notice').classList.contains('error')")
            assert page.locator("#start-button").is_disabled()
            page.locator("#access-token").fill(token)
            page.locator("#connect-button").click()
            page.wait_for_function("() => document.getElementById('connection-badge').textContent.includes('connected')")
            assert page.locator("#access-token").input_value() == ""
            assert context.cookies() == []
            assert page.evaluate("localStorage.length + sessionStorage.length") == 0
            outcomes.append("locked controls, rejected invalid token, valid in-memory unlock, no cookies/storage")

            def configure(target, algorithm, retain=False):
                page.locator('.mode-switch label').nth(0).click()
                page.locator("#target-hash").fill(target)
                page.locator("#algorithm").select_option(algorithm)
                page.locator("#wordlist").select_option("sample_passwords.txt")
                page.locator("#workers").fill("4")
                page.locator("#authorized").check()
                page.locator("#store-candidate").set_checked(retain)

            def finish(status):
                page.wait_for_function("() => document.getElementById('stat-status').textContent === " + json.dumps(status), timeout=20000)
                page.wait_for_function("() => !document.getElementById('audit-fields').disabled", timeout=20000)

            configure("a" * 32, "md5")
            page.locator("#identify-button").click()
            page.wait_for_function("() => document.getElementById('identification').textContent.includes('ambiguous')")
            assert "MD5 / NTLM" in page.locator("#identification").inner_text()
            page.locator("#target-hash").fill("invalid")
            page.locator("#start-button").click()
            page.wait_for_function("() => document.getElementById('notice').textContent.includes('does not match')")
            assert Database(database).history() == []
            outcomes.append("ambiguous MD5/NTLM identification and invalid target rejection")

            records = json.loads((ROOT / "data" / "sample_hashes.json").read_text(encoding="utf-8"))["records"]
            for index, record in enumerate(records):
                configure(record["hash"], record["algorithm"], retain=index == 0)
                page.locator("#start-button").click()
                finish("found")
                page.wait_for_function("() => Number(document.getElementById('history-count').textContent) >= " + str(index + 1))
                assert page.locator("#recovered-candidate").inner_text() == record["password"]
                saved = Database(database).history(1)[0]
                assert saved["recovered_candidate"] == (record["password"] if index == 0 else None)
            outcomes.append("7 real dictionary matches across MD5/SHA-1/SHA-256/SHA-512/NTLM including Arabic and supplementary Unicode; opt-in persistence")
            page.evaluate("() => { document.activeElement?.blur(); window.scrollTo({top: 0, behavior: 'instant'}); }")
            page.screenshot(path=str(directory / "dashboard-desktop.png"), full_page=True)

            configure(compute_hash("FictionalAbsentCandidate!", "sha256"), "sha256")
            page.locator("#start-button").click()
            finish("not found")
            page.wait_for_function("() => Number(document.getElementById('history-count').textContent) === 8")
            assert "does not prove" in page.locator("#job-message").inner_text()
            source_text = page.locator("#count-progress").inner_text()
            assert "Backend wordlist: sample_passwords.txt" in source_text
            assert f"File size: {(ROOT / 'wordlists' / 'sample_passwords.txt').stat().st_size} bytes" in source_text
            outcomes.append("no-match result without a false security conclusion; backend-selected file name and actual size remain visible")

            def brute(charset, length, target, algorithm, seconds=10):
                page.locator('.mode-switch label').nth(1).click()
                page.locator("#target-hash").fill(target)
                page.locator("#algorithm").select_option(algorithm)
                page.locator("#charset").fill(charset)
                page.locator("#min-length").fill("1")
                page.locator("#max-length").fill(str(length))
                page.locator("#max-candidates").fill("1000000")
                page.locator("#max-seconds").fill(str(seconds))
                page.locator("#authorized").check()
                page.locator("#brute-confirmed").check()

            page.on("dialog", lambda dialog: dialog.accept())
            brute("ab", 2, compute_hash("ba", "md5"), "md5")
            assert "6 candidates" in page.locator("#brute-cardinality").inner_text()
            page.locator("#start-button").click()
            finish("found")
            assert page.locator("#recovered-candidate").inner_text() == "ba"
            brute("abcde", 8, "a" * 32, "ntlm", 60)
            page.locator("#start-button").click()
            page.locator("#stop-button").click(timeout=10000)
            finish("cancelled")
            page.wait_for_function("() => Number(document.getElementById('history-count').textContent) === 10")
            assert Database(database).history(1)[0]["status"] == "cancelled"
            outcomes.append("explicit bounded brute-force confirmation, small match, live cancellation and saved partial result")

            page.locator("#history-body button").filter(has_text="View").first.click()
            page.locator("#session-dialog").wait_for(state="visible")
            assert "recovered_candidate" not in page.locator("#session-details").inner_text()
            page.locator("#close-dialog").click()
            for extension in ("csv", "pdf"):
                with page.expect_download() as download_event:
                    page.locator("#export-" + extension).click()
                download = download_event.value
                download.save_as(str(directory / ("browser-audit-report." + extension)))
                if extension == "pdf":
                    assert (directory / "browser-audit-report.pdf").read_bytes().startswith(b"%PDF-")
                else:
                    content = (directory / "browser-audit-report.csv").read_text(encoding="utf-8")
                    assert records[0]["password"] not in content and "recovered_candidate" not in content
            outcomes.append("session details redacted and real PDF/CSV downloads")
            page.locator("#history-body .delete-session").first.click()
            page.wait_for_function("() => Number(document.getElementById('history-count').textContent) === 9")
            page.locator("#clear-history").click()
            page.wait_for_function("() => document.getElementById('history-count').textContent === '0'")
            assert Database(database).history() == []
            outcomes.append("confirmed single-record and all-record deletion on isolated browser-test data")

            configure(compute_hash("FictionalBrowserAbsent!", "sha256"), "sha256")
            page.locator("#wordlist").select_option(browser_wordlist.name)
            page.locator("#start-button").click()
            finish("not found")
            saved = Database(database).history(1)[0]
            assert saved["total_candidates"] == 200000
            assert saved["candidates_tested"] == saved["duplicates_skipped"] == 100000
            assert saved["remaining_candidates"] == 0 and saved["completion_percent"] == 100
            assert "100.0%" in page.locator("#progress-label").inner_text()
            assert page.locator("#job-progress").get_attribute("value") == "100"
            assert page.evaluate("() => Number(document.getElementById('stat-tested').textContent.replace(/[^0-9]/g, ''))") == 100000
            assert page.locator("#stat-total").inner_text() == "200,000"
            assert page.locator("#stat-remaining").inner_text() == "0"
            assert page.locator("#stat-percent").inner_text() == "100.0%"
            assert page.locator("#stat-eta").inner_text() == "0.0"
            page.evaluate("() => { document.activeElement?.blur(); window.scrollTo({top: 0, behavior: 'instant'}); }")
            page.screenshot(path=str(directory / "dashboard-large-counts.png"), full_page=True)
            outcomes.append("real 200,000-record dictionary traversal with 100,000 hashes, separate duplicate skips and honest 100% completion")

            configure(compute_hash("FictionalBrowserAbsent!", "sha256"), "sha256")
            page.locator("#wordlist").select_option(browser_wordlist.name)
            page.locator("#batch-size").fill("8192")
            page.locator("#deduplicate").uncheck()
            page.locator("#start-button").click()
            finish("not found")
            saved = Database(database).history(1)[0]
            assert saved["total_candidates"] == saved["candidates_tested"] == 200000
            assert saved["duplicates_skipped"] == saved["remaining_candidates"] == 0
            assert saved["completion_percent"] == 100
            outcomes.append("real batch-size control and disabled deduplication hash all 200,000 records")
            page.locator("#deduplicate").check()
            page.locator("#batch-size").fill("1024")
            page.locator("#clear-history").click()
            page.wait_for_function("() => document.getElementById('history-count').textContent === '0'")

            configure("a" * 32, "ntlm")
            page.locator("#wordlist").select_option(browser_wordlist.name)
            page.locator("#workers").fill("1")
            page.locator("#start-button").click()
            page.locator("#stop-button").click(timeout=10000)
            finish("cancelled")
            saved = Database(database).history(1)[0]
            assert saved["status"] == "cancelled"
            assert saved["candidates_tested"] < 100000
            assert saved["eta_seconds"] is None
            outcomes.append("real dictionary Stop control cancels counting/hashing and retains only actual partial work")
            page.locator("#clear-history").click()
            page.wait_for_function("() => document.getElementById('history-count').textContent === '0'")

            configure("5f4dcc3b5aa765d61d8327deb882cf99", "md5")
            page.locator("#wordlist").select_option(md5_wordlist.name)
            page.locator("#workers").fill("1")
            page.locator("#batch-size").fill("1")
            page.locator("#start-button").click()
            finish("found")
            page.wait_for_function("() => document.getElementById('history-count').textContent === '1'")
            assert page.locator("#recovered-candidate").inner_text() == "password"
            saved = Database(database).history(1)[0]
            assert saved["wordlist"] == md5_wordlist.name
            assert saved["wordlist_size_bytes"] == 45
            assert saved["total_candidates"] == 5
            assert saved["candidates_tested"] == 4
            assert saved["recovered_candidate"] is None
            source_text = page.locator("#count-progress").inner_text()
            assert md5_wordlist.name in source_text and "File size: 45 bytes" in source_text
            assert "Raw records: 5" in source_text
            outcomes.append("required MD5 password recovered through real selected-file UI/backend with exactly 4 hashes, 5 records and 45 bytes")
            page.evaluate("() => { document.activeElement?.blur(); window.scrollTo({top: 0, behavior: 'instant'}); }")
            page.screenshot(path=str(directory / "dashboard-final.png"), full_page=True)
            page.set_viewport_size({"width": 390, "height": 844})
            page.evaluate("() => window.scrollTo({top: 0, behavior: 'instant'})")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path=str(directory / "dashboard-mobile.png"), full_page=True)
            outcomes.append("desktop and 390px mobile rendered screenshots without page overflow")
            page.locator("#lock-button").click()
            assert page.locator("#start-button").is_disabled()
            assert page.locator("#recovered-candidate").inner_text() == "No recovered candidate"
            page.reload(wait_until="networkidle")
            assert page.locator("#start-button").is_disabled()
            outcomes.append("lock clears rendered secrets and reload returns to locked state")
            expected_rejections = [message for message in console_errors if "Failed to load resource:" in message and any(status in message for status in ("status of 400", "status of 401"))]
            unexpected_console = [message for message in console_errors if message not in expected_rejections]
            assert errors == [], errors
            assert unexpected_console == [], unexpected_console
            assert external == [], external
            evidence = {
                "created_at": datetime.now(timezone.utc).isoformat(), "browser": browser.version,
                "browser_executable": Path(executable).name, "status": "passed", "checks": outcomes,
                "javascript_errors": errors, "external_requests": external,
                "unexpected_console_errors": unexpected_console, "expected_http_rejections": expected_rejections,
                "scope": "Only generated fictional local lab data; isolated database. Real browser DOM actions and downloaded reports.",
            }
            (directory / "browser-test-results.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
            context.close()
            browser.close()
    finally:
        token = None
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        if process.stdout:
            process.stdout.close()
        browser_wordlist.unlink(missing_ok=True)
        md5_wordlist.unlink(missing_ok=True)
    print(f"Browser smoke tests passed: {len(outcomes)} checks. Evidence: {directory}")


if __name__ == "__main__":
    main()
