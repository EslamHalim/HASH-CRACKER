# HashScope — Testing and Verification Report

## Selected-wordlist investigation — 2026-11-21

### Root cause and actual selected source

The reported MD5 `5f4dcc3b5aa765d61d8327deb882cf99` was independently verified as MD5 of the fictional test candidate `password`. The actual selected fixture does not contain that candidate. Its 11-record no-match result was reproduced directly before any edits; the required five-record test already recovered `password` before edits. This was a fixture-content/selection mismatch, not an eleven-candidate engine cap, truncation or broken MD5 implementation. No hashing limits were removed because no dictionary record-count limit exists.

Configured backend directory, from `config.WORDLIST_DIR`:

```text
E:\Hach Cracker\hash_cracker\wordlists
```

Actual resolved selected file:

```text
E:\Hach Cracker\hash_cracker\wordlists\sample_passwords.txt
```

Actual size: **186 bytes**. Actual records: **11**, each terminated by CRLF; no BOM, valid UTF-8, no truncation. Contents:

```text
DemoOnly-NoMatch
PaperSatellite_06
Lab-Orbit!27
CopperKite#42
CedarQuartz_73
SilverComet@19
FictionalLab!58
مختبر-نجمة-27
Labo-雪-𝄞
TrainingVector!88
EndOfLab_09
```

The frontend submits the selected basename. The backend maps that exact name through its contained regular-TXT allowlist to the resolved file. No missing selection substitutes the sample; invalid/missing/escaping paths are rejected. `scripts/generate_samples.py` explicitly creates this fixture from seven fictional examples plus four distractors; those eleven values are not a runtime processing limit. The binary engine counts LF through EOF, rewinds the same open file, removes LF/CR terminators, accepts first-line BOM, decodes UTF-8 strictly and streams bounded batches through the entire input unless matched/cancelled/errored.

The sample was left unchanged. Its SHA-256 before/after verification is `146a83e3a9e7dd9028d9bd4c87a210151128aae418815be2106b1ef5b46ecd5e`. No external wordlist was downloaded or substituted. Running localhost processes were inspected without stopping them; new browser/server verification used an isolated server/database. Existing server processes need restarting to load Python-source changes; no reload of an active user audit was forced.

### Backend changes and exact modified files

File size is now obtained from the actual opened dictionary handle (`os.fstat`) and returned as `wordlist_size_bytes` in `AttackResult`. The dashboard job records the backend-selected basename. Size is validated, saved by additive SQLite migration, and included in redacted history/reports. Legacy sizes remain NULL rather than being reconstructed. CLI and dashboard show the actual basename/size/count; frontend display does not substitute counts or inspect a different file. Existing streaming, bounded batch/cache memory, independent match verification, path restrictions, authentication and offline-only behavior remain intact.

Modified existing files for this investigation (16):

- Backend: `core/dictionary_attack.py`, `core/models.py`, `database/database.py`, `reports/report_generator.py`, `interface/cli.py`, `interface/dashboard.py`.
- Display integration: `static/js/dashboard.js`.
- Regression tests: `tests/test_dictionary_attack.py`, `tests/test_database.py`, `tests/test_reports.py`, `tests/test_cli.py`, `tests/test_dashboard.py`.
- Browser verification: `scripts/browser_smoke.py`.
- Existing documentation: `README.md`, `TECHNICAL_DOCUMENTATION.md`, `TESTING_REPORT.md`.

The sample, configuration, hash calculation, shared runner, HTML and CSS were not modified in this investigation. A reproducible local verification harness was created at `output/verify-wordlist-20261121.py`; isolated JSON/TXT/SQLite evidence was created under the directories below.

### Mandatory MD5 execution

The actual temporary five-record file is:

```text
E:\Hach Cracker\hash_cracker\output\wordlist-investigation-20261121T004025169413Z\md5-five.txt
```

It contains exactly **5 LF-delimited records / 45 bytes**:

```text
admin123
hello123
test123
password
qwerty123
```

The exact supplied MD5 was executed through the real engine, real CLI subprocess, authenticated Flask API and real Chrome UI. Each recovered **`password`**, reported **found**, **4 completed primary hashes**, **5 raw records**, **1 remaining**, **80% completion**, **0 duplicate skips** and actual size **45 bytes**. A single worker and batch size 1 were chosen to guarantee the requested deterministic four-hash count; parallel early-match counts may otherwise vary because genuinely in-flight hashes can finish. The engine independently verifies a recovered digest. Successful early termination is honestly 80% traversal, not fabricated 100%.

The API fixture used an explicit isolated allowed directory, not a frontend arbitrary-path override. The real browser harness also created its own uniquely named five-record file inside the default wordlist directory, selected it through the dropdown, then removed only its own temporary files. API/CLI databases persisted no candidate plaintext by default. The small 45-byte input and isolated evidence remain available for inspection.

### Physical 100,000-record verification

Executed:

```powershell
.venv/Scripts/python.exe output/verify-wordlist-20261121.py
```

Evidence: `output/wordlist-investigation-20261121T004025169413Z/summary.json`, with per-case JSON and isolated CLI/API databases. The harness physically generated **100,000 unique UTF-8/ASCII records, 216 bytes each including LF: 21,600,000 bytes**. A 1,000-record file with identical record width supplied a fresh-process comparison. No fake iterator, mock digest or fabricated total was used.

Five child-process cases passed. A wrapper counted calls to the real MD5 hasher after they completed without retaining candidates; callback snapshots were checked against actual totals, counters, byte progress, remaining and percentages. This instrumentation adds overhead, so timings are not pure hash benchmarks.

| Physical records | Workers | Case | Actual completed MD5 calls | Wall seconds | Kernel process peak bytes |
|---|---:|---|---:|---:|---:|
| 1,000 | 1 | absent target | 1,000 | 0.051 | 24,850,432 |
| 1,000 | 4 | absent target | 1,000 | 0.038 | 24,383,488 |
| 100,000 | 1 | absent target | 100,000 | 0.571 | 28,741,632 |
| 100,000 | 4 | absent target | 100,000 | 0.554 | 28,950,528 |
| 100,000 | 4 | final-record match | 100,000 | 0.556 | 29,024,256 |

Each large case counted and processed **all 100,000 records**, skipped none, left zero remaining and reached 100%. The late-match case recovered and independently verified the actual final generated candidate, proving traversal beyond eleven records. The absent-target cases used the supplied password MD5 against a file deliberately containing only distinct fictional prefixed candidates; no-match there is correct.

Windows `GetProcessMemoryInfo` measured process PeakWorkingSet, not merely Python allocation tracking. Maximum peak was **27.68 MiB**, excluding OS file cache. Input grew 100 times; observed full-scan peaks increased by **3,891,200 bytes** with one worker and **4,567,040 bytes** with four. These exact deltas passed an explicit 8 MiB comparison tolerance. Memory includes interpreter/libraries and the bounded dedupe cache; this is evidence for the executed machine/files/settings, not a universal hard RAM guarantee. Generator and verification rehashing use bounded streaming. All workers were joined. Generated large files were SHA-256 checked before deleting only those test inputs; JSON evidence remains.

### Regression and browser execution

- Full suite: **729 passed, zero failures/errors/skips**, **22.23 seconds** console / **21.582 seconds** JUnit. Evidence: `output/test-results-wordlist-investigation.xml`, timestamp `2026-11-21T02:37:34.123860+02:00`.
- Added exact-four-hash tests with LF and BOM/CRLF and batch sizes 1/1,024/8,192; real 100,000-record scans with one/four workers; source metadata, no sample fallback, migration, validation, privacy and report tests.
- Installed Chrome **157.0.8103.79**: **13 grouped checks passed**. Evidence: `output/browser-20261121T003921502910Z/browser-test-results.json`.
- Browser tests include the mandatory MD5 selection/recovery with exactly four hashes, visible backend filename/45-byte size/5 records, original algorithm/privacy/download/delete/cancel workflows and real 200,000-record traversal with deduplication enabled/disabled.
- Desktop/mobile rendered screenshots were reviewed: actual `password` recovery, 4 tested / 5 total / 1 remaining / 80%, selected source details visible, no page overflow. JavaScript exceptions, unexpected console errors and external requests: **0**. Deliberate HTTP 400/401 rejections were recorded separately.
- Dependency check, Python compilation and JavaScript syntax checks passed.

## Historical upgrade execution summary — 2026-11-20

The existing project was inspected before upgrade edits. Results in the historical sections below were actually executed on **2026-11-20**, using fictional local lab data only.

- Runtime: project virtual environment, Python **3.13.7**, Windows 11 **10.0.26200**, x64.
- Pre-upgrade baseline rerun: **431 passed in 9.95 seconds**.
- Final upgraded automated suite: **690 passed, 0 failures, 0 errors, 0 skipped**; console duration **14.78 seconds**, JUnit duration **14.447 seconds**.
- Installed **Chrome 157.0.8103.79**: **12 grouped browser checks passed**, including actual full-file traversal, batch/deduplication controls and cancellation.
- Browser JavaScript exceptions, unexpected console errors and external requests: **0**. Deliberate HTTP 401/400 rejections are recorded separately.
- CLI demo: **9 saved sessions**, database integrity **ok**, **0** persisted recovered candidates. Actual PDF **6 pages**, CSV **9 records**; both contain the new progress metrics.
- Large-file reliability: **7 fresh-process cases passed**, physically generating **100,000 and 5,000,000 records**. Large input: **1,080,000,000 bytes**, not one billion records.
- Maximum measured process peak WorkingSet across those seven cases: **30,765,056 bytes (29.34 MiB)**. This excludes the OS file cache and is not a universal RAM guarantee.

## Exact automated execution

From the workspace parent:

```powershell
hash_cracker/.venv/Scripts/python.exe -m pytest hash_cracker/tests -q --junitxml=hash_cracker/output/test-results-upgrade-final.xml
```

JUnit timestamp: `2026-11-20T23:34:06.242774+02:00`. Its 690 tests, zero failures/errors/skips and 14.447 seconds were parsed from the actual XML. Console and JUnit durations use different timing boundaries. The earlier upgraded run also passed 690 tests in 16.04 seconds; its separate `output/test-results-upgrade.xml` remains untouched.

From the project directory, activate the virtual environment or use its interpreter explicitly:

```bash
python -m pytest -q --junitxml=output/test-results-new.xml
```

## Automated coverage inventory

| Test module | Executed cases | Verified behavior |
|---|---:|---|
| `test_hash_identifier.py` | 19 | Supported formats, honest MD5/NTLM ambiguity, normalization and invalid input |
| `test_hash_engine.py` | 24 | hashlib/reference NTLM vectors, UTF-8/UTF-16LE, Arabic/supplementary Unicode and generated fixtures |
| `test_dictionary_attack.py` | 62 | All algorithms, exact raw totals, spaces/BOM/CRLF/blank/unterminated records, full traversal, bounded batches/cache, deduplication toggle, counting/hash cancellation, source changes, independent match verification, thread cleanup and progress arithmetic |
| `test_brute_force.py` | 31 | Exact space/cardinality, length/charset/count/time/confirmation limits, batch sizes, actual counts and cooperative cancellation |
| `test_database.py` | 212 | Validation, metric round-trip, additive legacy/partial-schema migration, rollback/idempotence/concurrency, opt-in privacy and deletion |
| `test_reports.py` | 204 | Real PDFs, multipage layout, new metric fields, redaction, CSV/XML/formula defenses and atomic/concurrent export |
| `test_cli.py` | 26 | Actual entrypoint/workflows, batch/deduplication settings, progress/unknown totals, ETA, exit codes, history/reports and cancellation |
| `test_dashboard.py` | 112 | Existing access/Host/Origin/CSRF/path boundaries, strict settings, real audits, counting/running/terminal metrics, stop/restart, reports/deletion and actual JavaScript cardinality/rendering logic |
| **Total** | **690** | **All passed** |

The escaping-symlink test ran on this account without skipping. Defensive adversarial-string tests never contact an external service. Counter arithmetic beyond one billion is explicitly tested as arithmetic, not presented as physical billion-record execution.

## Actual large-file reliability test

Executed with the project virtual-environment interpreter:

```bash
python scripts/benchmark.py --stress --batch-size 1024
```

Primary evidence: `output/upgrade-stress-20261120T212638246917Z/summary.json`, with per-case JSON, generation manifests, source fingerprint and cleanup records beside it. The summary records the actual interpreter invocation and benchmark-script SHA-256.

The script physically writes LF-delimited fictional records, exactly 216 bytes including LF. Each candidate occurs twice consecutively. Generation uses blocks no larger than 884,736 bytes; files are not synthesized through a fake iterator or fabricated total.

| Input | Physical records | Bytes | Distinct candidates | Adjacent duplicates |
|---|---:|---:|---:|---:|
| Small | 100,000 | 21,600,000 | 50,000 | 50,000 |
| Large | 5,000,000 | 1,080,000,000 | 2,500,000 | 2,500,000 |

Each case runs in a fresh Python process. SHA-256 targets and candidates are fictional; evidence deliberately excludes their values. Wall times include exact binary pre-count and worker startup/shutdown, but exclude file generation and parent process startup. OS caches may be warm. The ordinary benchmark ran concurrently during the beginning of this stress execution; these are shared-machine observations, not controlled cross-version comparisons.

| Input/case | Workers | Outcome | Actual primary hashes | Skipped records | Wall seconds | Process peak bytes |
|---|---:|---|---:|---:|---:|---:|
| Small / absent target | 1 | not_found | 50,000 | 50,000 | 0.326 | 29,298,688 |
| Small / absent target | 4 | not_found | 50,000 | 50,000 | 0.341 | 29,327,360 |
| Large / absent target | 1 | not_found | 2,500,000 | 2,500,000 | 14.726 | 29,896,704 |
| Large / absent target | 4 | not_found | 2,500,000 | 2,500,000 | 14.093 | 29,945,856 |
| Large / final candidate | 4 | found | 2,500,000 | 2,500,000 | 15.347 | 30,765,056 |
| Large / hashing cancellation | 4 | cancelled | 18,837 | 19,224 | 1.541 | 28,651,520 |
| Large / counting cancellation | 4 | cancelled | 0 | 0 | 0.002 | 25,792,512 |

Both large absent-target cases report exactly 5,000,000 raw records, 0 remaining and 100% completion. Their actual primary hashes per wall second were **169,772.78** (one worker) and **177,390.03** (four workers), not five million hashes divided by time.

The late match recovered the actual final fictional candidate and verified candidate equality plus digest equality. Hashing cancellation retained only completed work, leaving **4,961,939** records unaccounted and terminal ETA unknown. Counting cancellation occurred after **1,048,576 actual bytes**, reported unknown total/remaining/percentage and never started hashing.

Every observed progress snapshot was checked for monotonic completed-hash/skip/byte counters, exact known totals, tested-plus-skipped remaining/percentage, finite nonnegative actual rates and matching final counters. Every case checked that no new/audit worker threads remained alive.

### Memory measurement and cleanup

Windows `GetProcessMemoryInfo` measured actual process WorkingSet and PeakWorkingSet, including an engine-import baseline; this was not merely `tracemalloc`. With 50 times more physical input, absent-target peaks grew by **598,016 bytes** for one worker and **618,496 bytes** for four workers (about **0.57/0.59 MiB**). The explicit comparison tolerance is 64 MiB; both exact deltas are recorded so readers need not rely only on a pass flag. The conclusion is bounded scaling observed for these files, batches, workers and machine, not arbitrary inputs or a hard process-RAM ceiling.

Files were rehashed and size-checked before individually removing only the script's own generated synthetic TXT files. Generation and pre-cleanup SHA-256 values agree:

- Small: `940ec5d7e4db38b30668e29c40f150c0383712605367b9781a0f825a65bf5ba8`
- Large: `16dd5a04683debbe96d8fa389cdc6ab452a452b0bba237a0199465a7f22b3ab4`

Evidence remains. No user wordlist or default audit database was deleted or replaced. A rerun needs an existing output parent, a fresh evidence directory and approximately 1.2 GB of free disk space; its timings will vary.

## Real browser verification

Executed:

```bash
python scripts/browser_smoke.py
```

Latest evidence: `output/browser-20261120T212501946362Z/`.

The harness starts its own protected loopback server and isolated database, generates its own fictional wordlist, uses real visible DOM actions, downloads actual reports and stops only its server subprocess. It does not bypass CSP or modify the default audit history.

Twelve completed grouped checks:

1. Locked controls, invalid-token rejection, valid in-memory unlock and no cookies/browser storage.
2. MD5/NTLM ambiguity and invalid target rejection.
3. Seven real dictionary matches covering all algorithms, Arabic and supplementary Unicode, with explicit fictional retention opt-in.
4. Honest dictionary no-match interpretation.
5. Exact six-candidate brute-force preflight/confirmation/match, live cancellation and saved partial result.
6. Redacted session details and actual PDF/CSV downloads.
7. Confirmed one/all deletion confined to the test database.
8. Real 200,000-record full traversal: 100,000 primary hashes, 100,000 separate skips, zero remaining and honest 100% completion.
9. Actual batch-size 8,192 control with deduplication disabled: all 200,000 records hashed and zero skipped.
10. Actual dictionary Stop control, cancellation and only completed partial work persisted.
11. Desktop and 390-pixel mobile rendering without document-level horizontal overflow.
12. Lock clears rendered secrets; reload returns to locked state.

`browser-test-results.json` records all checks and zero JavaScript exceptions, unexpected console errors or external requests; expected 401/400 rejection messages remain visible in evidence. `dashboard-large-counts.png` and `dashboard-mobile.png` were visually reviewed: the dark design is preserved, the larger totals are readable, and an early match shows 27.3% with remaining records rather than fake 100%. Desktop/final screenshots and downloaded `browser-audit-report.pdf/csv` also remain beside the evidence.

## Real command-line demonstration and reports

Executed:

```bash
python scripts/demo.py
```

Latest isolated evidence: `output/demo-20261120T212347680549Z/`, containing `demo.sqlite3`, `results.json` and `example-audit-report.pdf/csv`.

Actual entrypoint subprocesses verified seven fixture matches, the bounded `ba` match and no-match exit code 1, with explicit authorization/confirmation. Dictionary totals are 11 raw sample records, not an engine ceiling. The no-match result tested all 11, left zero remaining and reached 100%; early matches retained actual partial percentages.

The database was opened read-only for verification: `PRAGMA integrity_check` returned **ok**, the `audit_results` table contained **9 records**, and **0** had a retained candidate. The new CSV is **4,354 bytes**, contains nine rows after its metadata/header and includes skipped/remaining/completion/ETA fields. The actual PDF is **13,292 bytes**, **6 pages**; PDFium found every session UUID, progress fields and recommendations. PDF pages were rendered for visual review. PDFium is an optional verification renderer, not a runtime dependency. Poppler is not installed, so native PDF-reader rendering is not claimed.

## Actual upgraded performance benchmark

Executed with the project interpreter:

```bash
python scripts/benchmark.py --candidates 10000 --repeats 3 --batch-size 1024 --output output/benchmark-upgrade.json
```

Evidence timestamp: `2026-11-20T21:26:45.892740+00:00`. Each of the 12 algorithm/worker configurations traverses 10,000 unique synthetic records with an absent target, three times. Measured rates include pre-count, streaming, deduplication, batching/queue waits, hashing and worker startup/shutdown.

| Algorithm | 1 worker | 2 workers | 4 workers | 8 workers |
|---|---:|---:|---:|---:|
| MD5 | 139,626 | 162,209 | 159,458 | 161,659 |
| SHA-256 | 162,997 | 159,851 | 146,252 | 162,030 |
| NTLM | 71,430 | 37,225 | 23,720 | 22,802 |

Values are median actual primary hashes/second rounded to the nearest integer; raw durations and unrounded medians remain in JSON. This ran concurrently with part of the large-file stress test. Warm caches, shared-machine load, GIL/native-hashing behavior and contention matter. More threads are not universally faster, especially NTLM here. No controlled before/after speedup, GPU comparison or universal throughput is claimed.

Historical pre-upgrade evidence (`output/benchmark_results.json`, `output/test-results-final.xml` and older demo/browser folders) remains untouched and is not substituted for current execution. The earlier portable ZIP is not an upgraded archive.

## Implementation and modified-file inventory

The upgrade uses a cancellable exact binary pre-count and one stable file handle, then bounded UTF-8 batches. Batch count is configurable 1–8,192; each batch also has a 256 KiB accounted-object budget. Queue capacity is two batches per worker; recent deduplication has both an 8,192-value and 4 MiB budget. No dictionary count/file-size cap is imposed. Python/integer-range validation supports totals beyond one billion without RAM proportional to record count.

Only completed primary hashes count as tested; independent match verification, skipped duplicates and queued items do not inflate that count. Remaining/percentage include tested plus skipped. Live speed uses observed recent hashes, ETA uses observed accounted-record progress, and persisted speed includes full elapsed time. Unknown totals/ETAs remain unknown. Existing brute-force confirmation/count/time bounds and local-only security remain intact. SQLite migration adds metric columns transactionally without discarding legacy rows; unknown historical detail is not reconstructed.

Modified files (27):

- Engine/configuration: `config.py`, `core/models.py`, `core/progress_manager.py`, `core/validator.py`, `core/_runner.py`, `core/dictionary_attack.py`, `core/brute_force.py`.
- Persistence/reports: `database/database.py`, `reports/report_generator.py`.
- Interfaces: `interface/cli.py`, `interface/dashboard.py`, `templates/index.html`, `static/js/dashboard.js`, `static/css/style.css`.
- Tests: `tests/test_dictionary_attack.py`, `tests/test_brute_force.py`, `tests/test_database.py`, `tests/test_reports.py`, `tests/test_cli.py`, `tests/test_dashboard.py`.
- Verification scripts: `scripts/benchmark.py`, `scripts/browser_smoke.py`.
- Existing documentation: `README.md`, `USER_GUIDE.md`, `TECHNICAL_DOCUMENTATION.md`, `PROJECT_REPORT.md`, `TESTING_REPORT.md`.

Hash calculation/identification modules, original fixtures, dependency files, entrypoint and original ZIP were not changed by this upgrade. No new runtime dependency was added.

## Additional checks and validation limits

- `python -m pip check`: no broken dependency requirements.
- `python -m compileall` for core/database/interface/reports/scripts: successful.
- `node --check static/js/dashboard.js`: successful.
- Existing token, same-origin/loopback/path protections, opt-in retention, redacted history/reports and deletion were exercised again.
- No cloud calls, external dataset downloads, remote authentication or credential submission were introduced.

**One billion physical records were not executed.** The architecture has no dictionary count/file-size ceiling and the counter tests exceed that magnitude; actual reliability evidence is five million physical records (1.08 GB) with 2.5 million hashes and 2.5 million skips. It does not certify every billion-record dataset, input encoding, machine or disk condition.

Only this Windows/Python/Chrome environment was executed; Kali instructions were not run on Kali. Invalid UTF-8 or overlong candidates correctly stop with an error, not silent skipping. Source stability checks are not defense against hostile same-user metadata restoration. Stop/deadline guarantees are cooperative. OS cache memory, international PDF font coverage, compromised hosts and forensic secure deletion remain outside the stated guarantees.
