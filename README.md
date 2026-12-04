# HashScope — Offline Hash & Password Security Auditor

A complete Python application for academic demonstrations and authorized offline password audits. It identifies compatible hash formats, searches supplied dictionaries or a bounded candidate space, keeps local SQLite audit history, and produces redacted PDF/CSV reports. A token-protected Flask dashboard is served by Waitress on loopback only. All included datasets and retained demonstration results are fictional.

**Use only hashes you own or have explicit authorization to audit.** There are no remote authentication requests, proxy features, credential downloads, leaked wordlists, or network login integrations. Dependency installation is separate from offline application operation.

## Features

- MD5, SHA-1, SHA-256, SHA-512 using `hashlib`; NTLM using PyCryptodome MD4 over UTF-16LE.
- Honest format identification: 32 hex characters may be MD5 or NTLM. No length proves an algorithm.
- Bounded-memory UTF-8 dictionary streaming, 1–32 workers, recent-candidate deduplication, progress and graceful cancellation.
- Separate brute-force mode with explicit confirmation, candidate-count and monotonic time limits.
- Parameterized SQLite history, record deletion, and opt-in plaintext storage of **fictional lab candidates only**.
- Responsive dark local dashboard, live progress, safe wordlist selection, history and exports.
- Reports never include recovered candidates, even when persistence was enabled.
- Fictional reproducible samples, automated tests, end-to-end demonstration and actual measured benchmarks.

## Requirements

Python 3.11+ recommended (verified on Python 3.13.7, Windows 11). No GPU, administrator account, database server or internet access is needed at runtime. Dependencies: Flask, Waitress, PyCryptodome, ReportLab and pytest; their transitive dependencies are pinned in `requirements-lock.txt` from the tested Windows environment.

Do not install the unrelated obsolete `pycrypto` package. NTLM is **MD4 of UTF-16LE**, not MD5, not NetNTLMv1/v2 and not an NTLM challenge/response. `hashlib` MD4 availability is not assumed.

## Install on Windows (PowerShell)

Open a terminal in the `hash_cracker` directory:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe main.py --help
```

Activation is optional; using the interpreter path avoids changing PowerShell execution policies. If activation is already allowed, use `.\.venv\Scripts\Activate.ps1` and then `python` for the commands below. An isolated, installed `.venv` is present in the delivered working directory but is not portable to another computer.

## Install on Kali Linux

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-lock.txt
source .venv/bin/activate
python main.py --help
```

Linux instructions are provided but this delivery was tested on Windows, not a Kali host. Prefer a virtual environment rather than bypassing Kali's externally managed Python protections. Use `requirements.txt` for compatible dependency ranges if a platform cannot install the exact tested lock; rerun tests after changing dependencies. For an air-gapped machine, prepare a wheelhouse on a compatible connected machine with `pip download -r requirements-lock.txt -d wheels`, then install with `pip install --no-index --find-links wheels -r requirements-lock.txt`.

## Quick start

The following examples assume the virtual environment is activated. Every hash in this quick start represents a fictional test, never a real credential.

```bash
python scripts/generate_samples.py
python main.py identify --hash 8846f7eaee8fb117ad06bdd830b7586c
python main.py crack --hash 455259336df9db3baefea670bc68e410 --algorithm md5 --wordlist wordlists/sample_passwords.txt --workers 4 --authorized
python main.py brute-force --hash 07159c47ee1b19ae4fb9c40d480856c4 --algorithm md5 --charset ab --max-length 2 --max-candidates 6 --max-seconds 2 --authorized --confirm
python scripts/demo.py
python main.py history
python main.py report --format pdf --output output/my-audit.pdf
python main.py report --format csv --output output/my-audit.csv
python main.py dashboard --port 8765
```

### Expand a wordlist for larger dictionary audits

```bash
python scripts/expand_wordlist.py --input your_base_list.txt --target-count 5000000
```

Takes a base wordlist you own or are authorized to use and multiplies it with case/leetspeak/reversal/numeric-suffix mutations, writing straight into `wordlists/` so it is immediately selectable from the CLI `--wordlist` flag or the dashboard dropdown. It never downloads or embeds any third-party password list itself — see `scripts/expand_wordlist.py --help` for the available rule toggles.

The bounded example searches `a, b, aa, ab, ba, bb`; the target is MD5 of `ba`. `scripts/demo.py` exercises all seven generated samples, a bounded match, and a no-match case through real CLI subprocesses. It creates its own timestamped `output/demo-.../demo.sqlite3` rather than modifying the default history. PDF, CSV and structured results are placed beside that demonstration database.

For an exact dictionary audit of the fictional `Lab-Orbit!27` sample:

```bash
python main.py crack --hash 455259336df9db3baefea670bc68e410 --algorithm md5 --wordlist wordlists/sample_passwords.txt --workers 4 --authorized
```

For other samples, take a hash and its **known** algorithm from `data/sample_hashes.json`. To exercise every algorithm without copying values, use `python scripts/demo.py`.

`sample_passwords.txt` is an eleven-record fictional fixture, not a general password dictionary; it does not contain `password`. MD5 `5f4dcc3b5aa765d61d8327deb882cf99` can only be recovered when the selected file actually contains that candidate. The engine does not substitute another wordlist. Audit results, history and reports include the actual selected basename, file size captured from the opened file, and exact raw count; legacy file sizes remain unknown. The dashboard keeps these backend-reported source details visible after counting.

### Dashboard

Run `python main.py dashboard`. Open the loopback address printed in the terminal and paste the newly generated access token into the dashboard unlock form. The token is not in the URL, page source, database or a cookie. The page keeps it only in JavaScript memory; reloading requires unlocking again. Restarting the server rotates the token. Never publish or reverse-proxy this application.

Choose a wordlist from the dropdown, supply the hash and selected algorithm, tick the ownership/authorization confirmation, then start. Wordlists must be UTF-8 `.txt` files directly inside `wordlists/`; lock and unlock the workspace to reload the dropdown after adding a file. A server restart is not required. Brute force additionally requires explicit bounded-search confirmation. Stop requests cooperatively terminate the job. The UI shows current results and redacted persisted history and can export PDF/CSV reports.

### Persistence and deletion

Default database: `data/audits.sqlite3`, anchored to the project directory regardless of your shell's working directory. Use `--database PATH` **after** `crack`, `brute-force`, `history`, `report`, `delete`, or `dashboard` to choose another database.

```bash
python main.py history --database output/demo-REPLACE/demo.sqlite3 --json
python main.py report --database output/demo-REPLACE/demo.sqlite3 --format pdf --output output/demo-copy.pdf
python main.py delete --session AUDIT_UUID --confirm
python main.py delete --all --confirm
```

Recovered candidates are returned in the current audit output but not stored by default. `--store-candidate` or the dashboard's explicit opt-in permits plaintext storage **only for fictional lab matches**. History display and exports redact them. Protect the database, wordlists, backups and screenshots using OS permissions/full-disk encryption. SQL deletion is not guaranteed forensic secure erasure, including journal pages and backups. Never use this option with a real person's password.

### CLI exit codes

| Code | Meaning |
|---|---|
| 0 | Successful command or found match |
| 1 | Search exhausted without a match |
| 2 | Invalid input, missing authorization/confirmation, or inaccessible input |
| 3 | Brute-force time limit reached |
| 4 | Local dependency, I/O, runtime or database failure |
| 130 | User cancellation |

Use `--json` for structured identify/audit/history output and `--quiet` to suppress progress. Progress goes to stderr; JSON goes to stdout. `Ctrl+C` requests cancellation and saves a cancelled audit when the engine has started. Multithreaded in-flight hashes may complete before shutdown, so an early-found result need not have the same count every run. Candidate output is JSON-escaped to avoid terminal control-sequence injection.

## Limits and interpretation

- Raw unsalted hexadecimal digests only; no bcrypt/Argon2/scrypt verification, salts, usernames, dumps, hash chains or encrypted archives.
- Dictionary: UTF-8 (optional first-line BOM), LF/CRLF records, leading/trailing spaces preserved, a blank line tests the empty string, an empty file tests zero candidates. Malformed UTF-8 and lines longer than 16,384 bytes fail clearly. No Unicode normalization is applied.
- No dictionary record-count or file-size ceiling: the 11-entry sample is only a fictional fixture. More than one billion records use the same streaming path; runtime and available disk space still matter. The physically executed stress-test scale is documented separately, not claimed to be a billion-entry run.
- A cancellable binary pre-count reads 1 MiB blocks before hashing. It counts raw LF-delimited records (including duplicates and a final unterminated record), without loading the file or pretending to know global uniqueness. This extra full pass costs disk I/O. Total stays unknown until counting completes; counting cancellation saves zero tested with an unknown total. Do not modify the file during an audit: identity/size/mtime changes are rejected.
- Configure `--batch-size 1..8192` (default 1024) in either audit mode. Each batch additionally has a 256 KiB accounted-memory budget; at most two batches per worker are queued. Cancellation is checked per candidate, not just per batch. Tested counts include only completed primary hashes, never queued entries or duplicate skips; a match is independently reverified before reporting.
- Deduplication remembers at most 8,192 distinct values within a 4 MiB accounted cache budget, not the whole file. A repeated value beyond either budget can be hashed again. Use `--no-deduplicate` to hash every record. Budgets control retained candidate objects; total process RSS also includes Python, libraries and allocator overhead.
- Remaining records = total minus tested minus skipped duplicates. Completion uses those accounted records, so exhausting a file with duplicates correctly reaches 100% without counting duplicates as tested. Live speed is an observed approximately two-second window; saved speed is whole-run average including counting/startup/shutdown. ETA uses observed accounted-record rate and remains unknown without a rate/total or after an incomplete terminal run. It is an estimate, not a guarantee.
- Brute force defaults: 100,000 candidates, 10 seconds. Hard ceilings: 7,000,000 candidates, 300 seconds, 12 characters, 128 unique charset characters, 32 workers. Length zero can explicitly test the empty string. Oversized spaces are **rejected**, not silently truncated.
- Deadlines and stop requests are checked cooperatively between candidates and queue waits. A hash already executing and OS scheduling can slightly exceed a wall-clock deadline; this is not a real-time scheduler.
- A found match means a candidate produces the supplied digest under the operator-selected algorithm; it does not establish algorithm provenance or a unique original password. A no-match, cancellation or timeout never establishes password strength.
- MD5/SHA-1 weaknesses and fast SHA-2/NTLM computation make these unsuitable for new password storage. Use salted, cost-tuned Argon2id or scrypt and appropriate MFA in real systems.

## Tests, benchmarks and examples

```bash
python -m pytest -q
python -m pytest --junitxml=output/test-results-new.xml
python scripts/benchmark.py --candidates 10000 --repeats 3 --batch-size 1024 --output output/benchmark-new.json
python scripts/benchmark.py --stress --batch-size 1024
python scripts/demo.py
```

The optional stress run physically generates 100,000 and 5,000,000 paired fictional records (large file: 1.08 GB); allow approximately 1.2 GB free disk. Seven fresh-process cases check full traversal, final-candidate recovery, counting/hashing cancellation, actual progress, thread cleanup and OS-measured memory. Only its own generated TXT files are individually removed after size/hash checks; JSON evidence remains in a new `output/upgrade-stress-.../` folder. This is not a billion-record execution or a universal memory guarantee.

Optional real-browser checks use an installed Chrome/Edge/Chromium executable, not automatically downloaded browser binaries:

```bash
python -m pip install -r requirements-browser.txt
python scripts/browser_smoke.py
```

Set `HASHSCOPE_BROWSER` to its executable path if automatic local detection fails. This separate test script starts its own loopback server, uses a new fictional-data database, saves desktop/mobile screenshots and downloaded reports under `output/browser-.../`, and cleans up its own server process. Playwright is not a runtime requirement.

`output/benchmark-upgrade.json` contains current measured results, including environment, raw durations and medians; `output/benchmark_results.json` is historical pre-upgrade evidence. Extra threads were not universally faster; consult `TESTING_REPORT.md`. The benchmark uses unique synthetic candidates and an absent target, includes pre-count/queue/startup/shutdown costs, and makes no GPU-performance claims. The recorded upgraded run overlapped part of the stress test, so shared-machine load prevents a controlled before/after speedup claim.

## Architecture

```text
hash_cracker/
  main.py, config.py, requirements.txt, requirements-lock.txt, pytest.ini
  core/          hash identification, hashing, validation, models, progress,
                 shared bounded worker runner, dictionary and brute-force engines
  database/      validated transactional SQLite repository
  interface/     argparse CLI and protected Flask/Waitress dashboard
  reports/       redacted PDF and CSV exports
  templates/     dashboard HTML
  static/        local-only CSS and JavaScript
  wordlists/     fictional sample dictionary
  data/          generated sample hashes and default local audit database
  scripts/       sample generation, actual benchmark, end-to-end demonstration,
                 wordlist mutation/expansion
  tests/         automated engine, persistence, reporting, CLI and web tests
  output/        measured benchmarks, test evidence, demos, reports, screenshots
```

Further documentation: `TECHNICAL_DOCUMENTATION.md`, `USER_GUIDE.md`, `PROJECT_REPORT.md` and `TESTING_REPORT.md`.

## Troubleshooting

- **Module not found:** invoke the `.venv` Python used to install dependencies, not the global interpreter. Reinstall from the requirements file.
- **32-character hash ambiguity:** select the algorithm from authorized source information, not length. NTLM and MD5 cannot be distinguished by format alone.
- **No match:** verify the selected algorithm, encoding, case and candidate list. No automatic text normalization or salt handling is performed.
- **Invalid UTF-8:** convert an authorized wordlist to UTF-8 explicitly. The tool never silently skips undecodable entries.
- **Dashboard locked / expired token:** use the token printed by the current server process; do not reuse a token after restart. Requests from other hosts, origins or non-loopback addresses are rejected.
- **Address already in use:** choose another port with `--port 8766`. Do not expose a public bind address.
- **Wordlist not listed:** ensure it is a regular `.txt` file directly inside `wordlists/`. Escaping symlinks and arbitrary paths are rejected.
- **Output already exists:** choose a fresh report or benchmark filename. The CLI avoids silently overwriting existing reports.
- **Database locked / read-only:** stop competing writers, choose a writable local database location, and avoid network filesystems. Back up the file before manual maintenance.
- **More workers slower:** benchmark on the actual host; interpreter locks, queue contention and small hash inputs can dominate performance.

## Authorized-use policy

Only offline, consented auditing and fictional educational data are supported. The software is not a production password-storage system and does not harden a workstation against another process with the same OS account. Tokens are local access controls, not protection from a compromised host. Do not share screenshots of real audit inputs or recovered values. Reports apply only to the supplied offline test data, not to remote accounts or systems.
