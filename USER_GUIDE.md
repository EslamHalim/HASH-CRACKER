# HashScope — User Guide

## Start safely

Use only hashes you own or have explicit permission to audit. The provided sample wordlist contains fictional lab strings, not leaked or real credentials. The application works offline and never logs in to any service. You do not need a real account, personal information or an online target.

In a terminal inside `hash_cracker`, install once and run using the virtual environment:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe main.py --help
```

On Linux, replace the interpreter path with `.venv/bin/python`; see README for Kali setup. The commands below assume activation; otherwise replace `python` with your virtual-environment interpreter.

## Easiest academic demonstration

```bash
python scripts/generate_samples.py
python scripts/demo.py
```

This runs seven dictionary examples, a six-candidate brute-force example and a dictionary no-match example. It creates a fresh timestamped folder under `output/` containing `demo.sqlite3`, `results.json`, `example-audit-report.pdf` and `example-audit-report.csv`. It does not overwrite default history or existing demo folders.

Known passwords and their generated hashes are listed in `data/sample_hashes.json`. The sample has one record for each required algorithm plus Arabic and supplementary-Unicode cases. Known samples intentionally make results verifiable. Treat them only as fictional test data.

## Command-line workflow

### 1. Inspect a hash format

```bash
python main.py identify --hash 8846f7eaee8fb117ad06bdd830b7586c
```

This returns MD5 and NTLM as compatible possibilities. The format is ambiguous: never assume the selected algorithm solely from the number of characters. In this reference example the source is a known NTLM test vector, but format identification cannot establish that.

### 2. Run a dictionary audit

Run the exact fictional MD5 sample below, or select another sample and its known algorithm from the generated JSON:

```bash
python main.py crack --hash 455259336df9db3baefea670bc68e410 --algorithm md5 --wordlist wordlists/sample_passwords.txt --workers 4 --authorized
```

This matches fictional `Lab-Orbit!27`. For an exact all-algorithm demonstration use `python scripts/demo.py`.

An owned dictionary must be UTF-8, one candidate per line. Spaces are preserved. A blank line represents the empty string. An empty file yields a normal no-match result. Missing files, malformed UTF-8 and excessively long candidates produce errors. The dashboard accepts only `.txt` files in the project wordlist folder; the CLI additionally allows an explicitly supplied local path.

The CLI first counts raw records in a cancellable streaming pass; no candidates are hashed during this stage and total stays unknown until it finishes. It then shows actual tested hashes, skipped duplicates, total/remaining records, observed live speed, elapsed time, estimated remaining time, percentage and status. Completion counts tested plus skipped records, not only hashes. ETA is unknown during counting and after an incomplete terminal result. `Ctrl+C` cancels either stage. A recovered candidate is reverified, JSON-escaped and not automatically saved.

There is no 11-candidate or dictionary-size cap. Large inputs require time and disk capacity, not RAM proportional to the file. Add `--batch-size 1024` to either audit mode (range 1–8192); batches also have a 256 KiB accounted-memory budget. Deduplication is practical, not global: up to 8,192 recent distinct values within a 4 MiB accounted budget. Add `--no-deduplicate` for dictionary mode if every input record must be hashed. Keep the selected file unchanged during counting and hashing.

### 3. Demonstrate bounded brute force

```bash
python main.py brute-force --hash 07159c47ee1b19ae4fb9c40d480856c4 --algorithm md5 --charset ab --min-length 1 --max-length 2 --max-candidates 6 --max-seconds 2 --authorized --confirm
```

This fictional MD5 target matches `ba`. The whole space contains exactly `a`, `b`, `aa`, `ab`, `ba`, `bb`. Brute-force spaces grow exponentially. Oversized settings are rejected before starting; time limits may stop an otherwise valid space early. Without `--confirm`, an interactive terminal requires typing `CONFIRM`. Non-interactive use must include the flag.

The hard ceilings are 7,000,000 candidates, 300 seconds, maximum length 12, 128 unique charset characters and 32 workers. Smaller limits are recommended. The character set is literal: `abc` means those three characters, not a range or regex. Duplicate charset characters are rejected. Minimum and maximum length zero can intentionally test only the empty string.

### 4. Read history and export

```bash
python main.py history
python main.py history --json
python main.py report --format pdf --output output/my-first-audit.pdf
python main.py report --format csv --output output/my-first-audit.csv
```

Default history is in `data/audits.sqlite3`. The demonstration script uses a separate database. To inspect or export that history, pass `--database` followed by the exact `demo.sqlite3` path printed by the script. This flag follows the command name.

Reports exclude recovered candidates even if fictional candidate retention was enabled. They show selected algorithm, possible format identification, counts, timings, result status, recommendations and the supplied-offline-data disclaimer. CSV includes a metadata preamble before the main table; locate the `session_id` header for programmatic importing. Existing CLI report filenames are not silently overwritten: choose another name.

### 5. Delete records

```text
python main.py delete --session <actual-audit-UUID> --confirm
```

```bash
python main.py delete --all --confirm
```

Deletion changes only the selected local database, not remote systems. It cannot guarantee forensic erasure of old filesystem pages, journals or backups. Protect audit files with the host's permissions and disk encryption. Never put a real user's password into plaintext candidate history.

## Dashboard workflow

### Launch and unlock

```bash
python main.py dashboard --port 8765
```

Open the loopback address printed by the program. Copy the access token from that same terminal into the Unlock field. The token stays only in the tab's memory, not a URL/cookie/browser storage. Keep the terminal open. The interface starts locked; a restart rotates the token, and a reload requires unlocking again.

The server is restricted to 127.0.0.1. There is no public bind-address option. Do not publish it, tunnel it to another user, enable debugging, or reverse-proxy it as a shared service.

### Configure

1. Paste a fictional sample hash.
2. Click **Identify format** for possible algorithms, then choose the algorithm based on your known source.
3. Set workers within 1–32; use one worker first and benchmark before increasing it.
4. Choose **Dictionary** and a local wordlist, or **Bounded brute force** and a small literal charset/length/count/time.
5. Tick ownership/authorization. Brute force additionally requires its explicit checkbox and confirmation dialog.
6. Leave candidate storage unchecked. Enable it only when a demonstration specifically requires persisting fictional lab strings.
7. Click **Start authorized audit**.

The wordlist dropdown lists contained regular `.txt` files in `wordlists/`. It never uploads files, downloads data, accepts arbitrary server paths or follows symlinks outside the allowed directory. Add your authorized UTF-8 wordlist locally and refresh/re-unlock configuration to reload the dropdown.

### Monitor and stop

Statistics show the current session, not cumulative totals. Dictionaries show byte-counting progress first, then exact raw totals and duplicate-aware completion. Cards show total, tested, remaining, observed speed, elapsed, ETA, completion and status; skipped duplicates are separately labeled. A completed search can reach 100% while tested is below total because duplicates were excluded. Brute-force settings show exact search-space cardinality before starting. Set batch size in either mode and enable/disable recent dictionary deduplication as needed. **Stop current audit** cancels counting or hashing and saves the actual partial metadata. Only one active job is allowed; another start or history deletion while active is rejected.

A match appears in **Recovered candidate** for the current job. The corresponding saved history does not reveal candidate values through the interface. Locking clears displayed inputs/results and stops polling; it does not cancel an engine behind your back. Unlock and use Stop if you want cancellation.

### History and reports

- **View** opens redacted session details.
- **PDF** in a row exports that audit only.
- **Export PDF / Export CSV** downloads reports for the latest 100 records displayed by the dashboard.
- **Delete** asks for confirmation for one record.
- **Clear history** asks for confirmation and removes all records in the chosen database, not merely the displayed 100.

Downloads require the same authenticated local tab. Sensitive data is not put into report URLs. Don't share screenshots of real audit targets or recovered values.

## Interpret outcomes correctly

| Status | Meaning |
|---|---|
| Found | A tested candidate produces the supplied digest under the selected algorithm |
| Not found | The supplied candidate set was exhausted without a match |
| Cancelled | Stop was requested; only a partial search was performed |
| Time limit | The bounded deadline ended an incomplete search |
| Error | Invalid settings or a local operation failed; no successful result is invented |

No match, cancellation and timeout are **not** proof of a strong password. A format match is **not** proof of the algorithm, and a recovered digest match is not guaranteed to be a unique original plaintext. New production password storage should use salted, tuned Argon2id or scrypt rather than these fast legacy/raw digests.

## Verify your installation

```bash
python -m pytest -q
python scripts/benchmark.py --batch-size 1024 --output output/my-benchmark.json
```

Optional large-file reliability verification:

```bash
python scripts/benchmark.py --stress --batch-size 1024
```

Allow approximately 1.2 GB free disk. This writes real 100,000/5,000,000-record fictional files and tests full traversal, late match, cancellation and actual OS process memory in fresh child processes. It removes only its own generated TXT files after size/hash checks and keeps JSON evidence in a new output folder. No external wordlist is downloaded, no existing history is used, and this is not a claim of testing one billion physical records.

For optional real-browser verification using an already installed browser:

```bash
python -m pip install -r requirements-browser.txt
python scripts/browser_smoke.py
```

If needed, set `HASHSCOPE_BROWSER` to a Chrome/Edge/Chromium executable path. The smoke script uses fictional samples, a fresh isolated database and a temporary localhost server; it never modifies the user's existing audit database. It saves screenshots, report downloads and structured evidence under a new `output/browser-.../` directory. No browser binaries are downloaded automatically by the script.

See `TESTING_REPORT.md` for the actual delivered test results, and README for installation problems and exit codes.
