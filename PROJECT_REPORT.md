# HashScope — Academic Project Report

## Abstract

HashScope is an offline Python hash-analysis and password-security auditing application for consented academic laboratory demonstrations. It combines format-compatible algorithm identification, streaming dictionary verification, strictly bounded brute-force verification, local audit persistence, two user interfaces and privacy-aware reporting. The implementation deliberately separates hash format from proven algorithm identity and treats incomplete or negative searches as limited evidence, not security certifications.

The delivered software implements all five requested algorithms: MD5, SHA-1, SHA-256, SHA-512 and NTLM. NTLM is correctly computed as MD4 of UTF-16LE text using PyCryptodome. The project includes generated fictional test fixtures, automated verification, a real end-to-end CLI demonstration and actual worker-count benchmarks.

## Problem statement

Fast raw password digests allow an attacker who already has a hash to test guesses without contacting a login service. An authorized laboratory can demonstrate this risk offline using fictional data. A suitable educational tool must nevertheless avoid misleading hash identification, uncontrolled candidate growth, memory-heavy file reading, unsafe web exposure, accidental plaintext retention and fabricated performance/test claims.

HashScope therefore focuses on supplied raw digest verification under a known selected algorithm. It does not provide remote authentication, production exploitation, leaked datasets or public deployment features.

## Objectives and acceptance criteria

1. Identify possible supported raw hexadecimal formats and clearly report ambiguity.
2. Verify dictionary candidates using correct algorithm-specific encodings and streaming input.
3. Support configurable bounded local workers, progress, early stop and cancellation.
4. Permit only small explicitly confirmed brute-force spaces under hard count/time limits.
5. Store validated local audit metadata with recovered fictional candidate retention off by default.
6. Provide a complete argparse CLI and a protected responsive local web dashboard.
7. Produce readable PDF/CSV reports that exclude candidate plaintext and interpret results honestly.
8. Supply original generated examples, executable tests, real benchmark data and practical installation/use documentation.

## System design

The project uses a layered architecture: immutable result models and validation; hash identification/calculation; a shared bounded worker runner with separate dictionary and brute-force input generators; SQLite persistence; CLI/Flask interfaces; redacted report generation. The database and web dashboard each have explicit system-boundary input checks. Pure hashing and candidate iteration remain independent of storage and web delivery.

Only libraries needed by the requested features were added. Python's standard library provides hashlib, threading, queues, itertools, argparse, timekeeping and sqlite3. PyCryptodome supplies portable MD4 for NTLM. Flask plus Waitress provide local serving without debug mode. ReportLab renders actual PDFs, and pytest verifies the application. Optional Playwright and PDFium tools support additional visual verification but are not required at runtime.

## Implementation decisions

### Format identification is not provenance

A 32-character hexadecimal digest can be MD5 or NTLM among the supported algorithms. Longer supported lengths may also be shared by unsupported or truncated digests. Identification returns compatible possibilities with explicit uncertainty; a supplied source or operator must select the verification algorithm.

### Efficient dictionary reading

The dictionary uses a cancellable bounded-block pre-count followed by streamed batched hashing, with no record-count/file-size ceiling. Configurable batch counts also have byte-accounting limits; pending batches and recent deduplication are bounded independently of wordlist size. Totals count raw records, tested counts only completed hashes, and skipped duplicates remain separate. Remaining/percentage use tested plus skipped records; live speed and ETA derive from measured work. Leading/trailing spaces and Unicode are preserved; malformed UTF-8 is not silently skipped. Every recovered candidate is independently reverified before reporting.

### Controlled search, not unrestricted brute force

The exact brute-force space is calculated before execution. Explicit confirmation, a maximum of 1,000,000 candidates, a 60-second ceiling and a maximum length of 12 enforce an educational scale. Cooperative cancellation/time checks avoid runaway workers while preserving cleanup. Settings that exceed the selected candidate cap are rejected rather than silently truncated.

### Local privacy and security

Candidate persistence requires explicit per-audit opt-in for fictional lab data. The database defaults to storing only audit metadata and the supplied digest. History displays and reports omit recovered candidates even when a lab value was explicitly retained. All queries are parameterized and all operation connections are short-lived transactional SQLite connections.

The dashboard binds only loopback, authenticates every API request with a locally generated Bearer token, rejects foreign hosts/origins, requires JSON mutations and uses a strict self-only CSP. Wordlists are chosen from a contained local allowlist. No external assets, remote login adapters or public-host controls are included.

## Experimental dataset

`data/sample_hashes.json` is generated from seven original fictional strings using the real hashing engine. The records cover all five algorithms plus Arabic text and supplementary Unicode. `wordlists/sample_passwords.txt` contains those fictional strings and original distractors, eleven entries in total. There are no leaked databases, account identifiers or real credential dumps.

`scripts/demo.py` invokes actual CLI subprocesses for seven dictionary matches, one bounded brute-force match and one dictionary no-match. It checks expected exit status and recovered fixture value, then generates real PDF/CSV reports in a new isolated timestamped folder. These results are directly reproducible; no fixed invented timings are embedded in the scripts.

## Performance evaluation

The upgraded benchmark processes 10,000 unique synthetic candidates per run, repeats each configuration three times and compares 1, 2, 4 and 8 workers with batch size 1,024. It measures whole-engine wall-clock throughput including pre-count, startup, queueing, disk reading, deduplication, hashing and shutdown. An absent target requires full traversal.

Actual upgraded median primary hashes/second recorded on Python 3.13.7, Windows 11:

| Algorithm | 1 worker | 2 workers | 4 workers | 8 workers |
|---|---:|---:|---:|---:|
| MD5 | 139,626 | 162,209 | 159,458 | 161,659 |
| SHA-256 | 162,997 | 159,851 | 146,252 | 162,030 |
| NTLM | 71,430 | 37,225 | 23,720 | 22,802 |

Raw durations and environment metadata are in `output/benchmark-upgrade.json`. This run overlapped part of the large-file stress test; shared-machine load and warm caches matter. More threads were not universally faster, particularly NTLM. Historical measurements remain in `output/benchmark_results.json`, but the different execution conditions do not establish a controlled before/after speedup, GPU comparison or universal throughput.

The actual reliability test physically generated 100,000 and 5,000,000 paired fictional records; the large file occupied 1,080,000,000 bytes. Seven fresh-process cases passed: small/large full no-match scans with one/four workers, final-candidate recovery, hashing cancellation and counting cancellation. Both large no-match scans completed 2,500,000 primary hashes plus 2,500,000 separately counted skips, with zero remaining and honest 100% completion. Their wall times were 14.726 and 14.093 seconds. Windows kernel-observed peak WorkingSet across all cases remained at or below 29.34 MiB, excluding OS cache. With 50 times more input, full-scan peaks increased only 0.57/0.59 MiB for one/four workers on this machine. Exact measurements, source fingerprint and cleanup evidence are in `output/upgrade-stress-20261120T212638246917Z/summary.json`.

There is no dictionary record-count/file-size cap and billion-scale counter arithmetic is tested, but **one billion physical records were not run**. These observations support bounded scaling for the executed inputs and configuration, not a guarantee for every larger dataset or machine.

## Verification approach

Automated tests cover algorithm vectors/encoding, format ambiguity, invalid input, dictionary success/failure/empty/missing files, spaces/BOM/CRLF/Unicode, duplicate-window behavior, cancellation after hashing begins, worker cleanup on exceptions, brute-force count/time/confirmation limits, SQLite insertion/retrieval/rollback/concurrent operations/deletion, report layout/privacy/injection handling, CLI exit codes and dashboard authorization/host/origin/CSRF/path/job controls.

Browser verification additionally uses the real HTML/CSS/JavaScript in an installed browser with an isolated server/database, not a screenshot mockup. The smoke script verifies normal and edge workflows, report downloads, responsive rendering, lock behavior and network/error monitoring. The final execution evidence and exact counts are documented in `TESTING_REPORT.md`, not guessed here.

## Ethical considerations

The application requires offline owned or explicitly authorized inputs, but cannot independently verify legal permission. The supplied samples are fictional. It neither discovers targets nor submits passwords to live services. Successful digest verification establishes a candidate match only; negative and partial results do not prove strong secrets. Reports recommend modern salted, tuned Argon2id/scrypt storage and appropriate defensive remediation through authorized procedures.

Plaintext SQLite storage is deliberately optional and must never be used for real users' passwords. The host user is responsible for permissions, disk encryption, backups and screenshot privacy. Loopback/token controls cannot secure a compromised workstation against another process with the same account.

## Limitations

- Only raw unsalted supported digests are accepted; no salted/KDF/hash-dump/archive/challenge-response auditing.
- Format identification is heuristic, not algorithm confirmation.
- Candidate deduplication is bounded-window, not globally unique.
- Exact dictionary totals require an extra cancellable I/O pass; global uniqueness is not calculated. Totals remain unknown until counting completes.
- Timing and cancellation are cooperative, not hard real-time guarantees.
- CPU threads may be slower as contention increases; no GPU or process-pool acceleration is claimed.
- SQLite data is not encrypted and logical deletion is not forensic erasure.
- Default PDF fonts do not promise complete international filename glyph coverage; CSV preserves UTF-8 metadata.
- Windows execution is verified; Kali installation instructions are provided but not claimed to have been executed on Kali.
- This is a local single-user academic tool, not a shared public dashboard or production password-management system.

## Conclusion

HashScope turns the requested concept into a complete offline auditing workflow with verifiable fictional datasets, constrained execution, local persistence and defensible reporting. Its most important educational result is not simply that a candidate can match a digest, but that encoding, uncertainty, resource limits, negative-result interpretation and data privacy must be handled correctly throughout the workflow. See README for installation and the user/technical/testing documents for operation, internals and actual execution evidence.
