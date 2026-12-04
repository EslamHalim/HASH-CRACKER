import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.hash_engine import compute_hash


SAMPLES = (
    ("md5", "Lab-Orbit!27"),
    ("sha1", "CopperKite#42"),
    ("sha256", "CedarQuartz_73"),
    ("sha512", "SilverComet@19"),
    ("ntlm", "FictionalLab!58"),
    ("sha256", "\u0645\u062e\u062a\u0628\u0631-\u0646\u062c\u0645\u0629-27"),
    ("ntlm", "Labo-\u96ea-\U0001d11e"),
)


def main():
    records = [{"label": f"fictional-lab-{index}", "algorithm": algorithm, "password": password, "hash": compute_hash(password, algorithm)} for index, (algorithm, password) in enumerate(SAMPLES, 1)]
    (ROOT / "data").mkdir(exist_ok=True)
    (ROOT / "wordlists").mkdir(exist_ok=True)
    (ROOT / "data" / "sample_hashes.json").write_text(json.dumps({"notice": "Fictional offline lab examples only. Never real credentials.", "records": records}, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    candidates = ["DemoOnly-NoMatch", "PaperSatellite_06"] + [password for _, password in SAMPLES] + ["TrainingVector!88", "EndOfLab_09"]
    (ROOT / "wordlists" / "sample_passwords.txt").write_text("\n".join(candidates) + "\n", encoding="utf-8")
    print(f"Generated {len(records)} fictional records and {len(candidates)} dictionary candidates.")


if __name__ == "__main__":
    main()
