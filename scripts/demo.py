import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.hash_engine import compute_hash


def main():
    run_dir = ROOT / "output" / ("demo-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    run_dir.mkdir(parents=True)
    database = run_dir / "demo.sqlite3"
    records = json.loads((ROOT / "data" / "sample_hashes.json").read_text(encoding="utf-8"))["records"]
    results = []

    def run(arguments, expected=0):
        result = subprocess.run([sys.executable, str(ROOT / "main.py"), *arguments], capture_output=True, text=True, encoding="utf-8", cwd=ROOT)
        if result.returncode != expected:
            raise RuntimeError(f"Demonstration failed with exit {result.returncode}: {result.stderr}")
        return result.stdout

    for record in records:
        result = json.loads(run(["crack", "--hash", record["hash"], "--algorithm", record["algorithm"], "--wordlist", str(ROOT / "wordlists" / "sample_passwords.txt"), "--workers", "4", "--authorized", "--database", str(database), "--quiet", "--json"]))
        if result["recovered_candidate"] != record["password"]:
            raise RuntimeError("Sample match differs from the fictional fixture.")
        results.append({key: value for key, value in result.items() if key != "recovered_candidate"})
    bounded = json.loads(run(["brute-force", "--hash", compute_hash("ba", "md5"), "--algorithm", "md5", "--charset", "ab", "--max-length", "2", "--max-candidates", "6", "--max-seconds", "2", "--authorized", "--confirm", "--database", str(database), "--quiet", "--json"]))
    results.append({key: value for key, value in bounded.items() if key != "recovered_candidate"})
    no_match = json.loads(run(["crack", "--hash", compute_hash("Absent-Fictional-Test-Only", "sha256"), "--algorithm", "sha256", "--wordlist", str(ROOT / "wordlists" / "sample_passwords.txt"), "--authorized", "--database", str(database), "--quiet", "--json"], expected=1))
    results.append({key: value for key, value in no_match.items() if key != "recovered_candidate"})
    for extension in ("pdf", "csv"):
        run(["report", "--database", str(database), "--format", extension, "--output", str(run_dir / f"example-audit-report.{extension}")])
    (run_dir / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Demonstrated {len(results)} audits (7 dictionary matches, 1 bounded match, 1 no-match); PDF and CSV written to {run_dir}")


if __name__ == "__main__":
    main()
