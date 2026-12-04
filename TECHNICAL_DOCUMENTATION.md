# HashScope — Technical Documentation

## Scope and deployment assumptions

HashScope verifies candidate strings against user-supplied raw digests entirely offline. It never attempts authentication or sends candidate data to a remote service. The host user must own or have explicit authorization for the supplied test material. CLI `--authorized` and dashboard consent are explicit confirmations, not a mechanism that independently establishes ownership.

Python 3.13.7 and Windows 11 were used for validation. The runtime requirements are standard-library hashing/threading/argparse/sqlite3 plus PyCryptodome, ReportLab, Flask and Waitress. Optional Playwright is used only by the separate browser smoke script with an already installed Chrome/Edge/Chromium executable. There is no application-time dependency or dataset download.

## Component boundaries

| Component | Responsibility |
|---|---|
| `config.py` | Project-anchored defaults and hard resource ceilings |
| `core/validator.py` | External input validation and normalization |
| `core/hash_identifier.py` | Supported format candidates and honest confidence |
| `core/hash_engine.py` | Per-algorithm candidate encoding and digest computation |
| `core/models.py` | Immutable progress and result data classes |
| `core/progress_manager.py` | Lock-protected counters and monotonic elapsed time |
| `core/_runner.py` | Bounded queue, worker lifecycle, cancellation and result arbitration |
| `core/dictionary_attack.py` | Streaming UTF-8 dictionary reader |
| `core/brute_force.py` | Candidate-space preflight and lazy Cartesian generation |
| `database/database.py` | Validated short-lived SQLite transactions |
| `interface/cli.py` | argparse commands, SIGINT cancellation and exit status |
| `interface/dashboard.py` | Protected same-origin HTTP API and one-job coordinator |
| `reports/report_generator.py` | Candidate-redacted, atomically written PDF/CSV exports |
| `scripts/` | Reproducible samples, CLI demo, benchmarks, browser verification |

The suggested separate database model module was not duplicated: `core/models.py` is the common result schema consumed by persistence and interfaces. The internal runner is shared by two distinct public audit engines, so their cancellation/counting behavior remains consistent.

## Hash calculation and identification

MD5, SHA-1, SHA-256 and SHA-512 encode candidate text as UTF-8 and use `hashlib.new(..., usedforsecurity=False)`. NTLM uses `Crypto.Hash.MD4.new(data=candidate.encode('utf-16le'))`; it is not MD5. The implementation does not depend on OpenSSL exposing MD4. NTLM vectors cover the empty input, two ASCII reference inputs and supplementary Unicode encoded as UTF-16 surrogate pairs.

Input digests must contain ASCII hexadecimal characters and supported lengths. Surrounding whitespace is trimmed and hex case normalized. Possible supported algorithms are `{32: [md5, ntlm], 40: [sha1], 64: [sha256], 128: [sha512]}`. Even a single compatible algorithm is labeled **format-compatible**, not proven; unsupported/truncated digests may use identical formats. Verification uses the operator-selected algorithm and `hmac.compare_digest`. A match establishes digest equality for the candidate, not a unique original plaintext or proven provenance.

Salted hashes, bcrypt, Argon2, scrypt verification, LM hashes, NetNTLM challenge/response material and username/hash dump formats are not implemented. Recommendations to deploy modern salted password KDFs concern real production storage, not additional cracking capabilities.

## Dictionary streaming and concurrency

The reader opens a regular local file in binary mode and reads bounded lines. A first-line UTF-8 BOM is accepted; subsequent text is UTF-8 without normalization. LF and CRLF terminators are removed without stripping candidate spaces. An empty line is a valid empty-string candidate, whereas a zero-byte file yields no candidates. Malformed encoding or a candidate exceeding 16,384 bytes raises a sanitized validation error with a line number, never the candidate itself.

Before workers start, a cancellable pass counts LF bytes in 1 MiB binary blocks and adds a final unterminated record. This gives exact raw record totals, including duplicates, without decoding or retaining all candidates. Total remains NULL until the full pass finishes. UTF-8 and candidate-size validation happen during the hashing pass; a raw record total does not certify valid input. A file identity/size/mtime signature is checked after counting and at termination; changes reject the result. Windows creation-time fields are excluded because handle/path queries can disagree. This check is not a guarantee against a hostile same-user process restoring metadata.

The controller creates 1–32 named, non-daemon hashing workers and `Queue(maxsize=workers * 2)` containing batches. Batch size is configurable from 1 to 8,192 (default 1,024), additionally capped by a 256 KiB accounted retained-object budget using `sys.getsizeof(candidate) + 64`. Workers check cancellation/deadlines before each candidate, not only at batch boundaries. Completed hashes are added in groups of at most 64 or around 50 ms, with the exact unfinished counter flushed in `finally`; queued and unexecuted records are never counted as tested. Recent deduplication uses both an 8,192-distinct-value ceiling and a 4 MiB accounted budget. Evicted repeats can be hashed again; disabling deduplication hashes every record.

For N records, work is O(N) counting plus O(N) traversal/hashing; memory is independent of N. Pending batches, active worker batches and the producer batch account for approximately `(3 * workers + 1) * 256 KiB`, plus the dedupe budget and a counting block (which is released before hashing). These are candidate budgets, not total RSS guarantees: interpreter/libraries/allocator overhead are measured separately. There is no dictionary record-count/file-size cap; the sample's eleven entries are unrelated to engine capacity. Signed-64-bit SQLite counters support more than one billion records. Physical large-file validation is reported at its actual executed scale.

A hash match is independently recomputed by `compute_hash` against the normalized original target before `found` is allowed. Verification is not counted as another tested candidate. In-flight primary hashes may finish, so early-found counts can differ by scheduling. All successfully started workers are joined in `finally`, including on thread-start, producer and callback failures. Callbacks are throttled around 100 ms, with forced initial/counting/terminal updates. CLI Ctrl+C cancels either counting or hashing. Errors raise to the interface's sanitized error boundary and never create a successful audit record.

## Bounded brute force

Search-space preflight computes `sum(len(charset) ** n for n in range(min_length, max_length + 1))`. The charset must contain 1–128 unique, valid Unicode characters. Candidate enumeration is lazy using `itertools.product`, with shorter lengths first and charset order preserved. Explicit confirmation is mandatory in the engine, CLI and dashboard.

Defaults are 100,000 candidates and 10 seconds. Hard limits are 7,000,000 candidates, 300 seconds and maximum length 12. Minimum length zero explicitly permits testing the empty string. Spaces exceeding the selected candidate cap are rejected before workers start; the engine does not silently run a truncated search. The time deadline uses `time.monotonic`, and cooperative checks occur between candidates/queue waits. A computation already in progress or OS scheduling can cause a small overrun; no hard real-time guarantee is claimed. The dashboard accepts whole-second time settings; the CLI/engine permit a positive fractional number within the same hard ceiling.

## Result and persistence schema

`AttackResult` has these fields:

| Field | Meaning |
|---|---|
| `session_id` | Canonical UUID for a completed/partial audit |
| `created_at` | ISO 8601 UTC start timestamp |
| `target_hash` | Normalized supplied hexadecimal digest |
| `algorithm` | Explicitly operator-selected supported algorithm |
| `attack_type` | `dictionary` or `brute_force` |
| `wordlist` | Basename only, or NULL for brute force |
| `candidates_tested` | Actual completed digest computations |
| `duration_seconds` | Monotonic wall-clock elapsed time |
| `candidates_per_second` | Completed count divided by elapsed time |
| `status` | `found`, `not_found`, `cancelled`, or `time_limit` |
| `recovered_candidate` | Current result value; SQLite NULL unless explicitly enabled |
| `total_candidates` | Exact brute-force cardinality or raw dictionary records; NULL if counting was cancelled |
| `duplicates_skipped` | Records omitted by the practical bounded recent cache, not primary hashes |
| `remaining_candidates` | Total minus tested minus skipped; NULL if total is unknown |
| `completion_percent` | Accounted records / total; empty exhausted file is 100%; NULL if unknown |
| `eta_seconds` | 0 for exhausted search; NULL for incomplete terminal results |
| `wordlist_size_bytes` | Size from the same binary file handle used for counting/hashing; NULL for brute force or legacy records |

The engine obtains file size through `os.fstat` immediately after opening the selected source. This size is returned in `AttackResult`, validated/persisted with an additive nullable SQLite column, and exported beside the basename and raw count. The job also publishes the backend-selected basename before completion. Neither frontend selection changes nor later filesystem lookups invent the saved size. Absolute paths remain excluded from API results/history/reports. Source identity/size/mtime checks still reject a changed file; no missing selection falls back to the sample.

Live `ProgressSnapshot` additionally carries `current_candidates_per_second`, `bytes_counted` and `total_bytes`. Its observed trailing approximately two-second speed counts completed primary hashes. Live ETA divides remaining records by observed tested-plus-skipped rate, so deduplication is included honestly. The persisted rate remains tested / full elapsed time including pre-count. ETA is unknown during counting, without a total/rate, or after an incomplete terminal outcome; it is never a claimed deadline.

SQLite uses the `audit_results` table and a descending timestamp index. Initialization acquires `BEGIN IMMEDIATE`, inspects existing columns and transactionally adds only missing metric columns. Existing rows and candidate retention are preserved; legacy remaining/percentage/ETA stay NULL, and the legacy skipped value defaults to 0 (not a reconstructed historical dedupe count). Tests exercise migration, concurrency, idempotence and rollback on isolated databases. Input validation covers supported statuses/methods, hash syntax and length, canonical UUIDs, real UTC timestamps, nonnegative finite numbers, SQLite integer range and candidate encoding/size. Timestamps are normalized to fixed microsecond precision so chronological ordering is correct. Queries are parameterized; dynamic field lists are internal constants. Each operation owns a new connection with a 10-second busy timeout and context-managed transaction; connections are not shared between threads. Duplicate UUIDs fail without replacing existing audits. On-disk deletion does not guarantee forensic secure erasure of journal pages, filesystem snapshots or backups.

The default database location is anchored to the project. `Database.save(result, store_candidate=False)` defaults to no plaintext retention. Current CLI/dashboard results display the recovered lab candidate, but history responses and reports remove that field even when a fictional candidate was explicitly retained. Database files themselves are not encrypted. Access controls and encryption at rest must be provided by the host OS. No unrelated operator/account information is stored.

## Local dashboard security boundary

The public shell and static assets contain no token or audit data. Every `/api` endpoint requires a Bearer token from the Authorization header, compared in constant time. A cryptographically random token is generated at server start, printed to the local terminal, and held by JavaScript only in closure memory. It is never placed in URL parameters, localStorage, sessionStorage or cookies. Unlocking empties the password input. Reload/restart requires a fresh unlock; locking clears displayed inputs, results and dialogs and aborts in-flight fetches. Locking the UI does not silently cancel an active engine: unlock to stop it explicitly.

Waitress binds only `127.0.0.1`; there is no public bind flag, debugger or reloader. Requests are rejected if the remote address is not loopback, Host is not localhost/127.0.0.1 at the expected port, Origin is not same-origin, or Fetch Metadata declares cross-site access. API mutations require a JSON object, authorization and action-specific confirmations. Query parameters are disallowed. A 32 KiB request-body limit prevents unbounded JSON input.

Wordlist selection is limited to resolved regular `.txt` files inside the configured root; separators, drive notation, NULs, missing files and escaping symlinks are rejected. This is not protection against a malicious process with the same OS account replacing files after validation; the local account and root directory are trusted deployment boundaries.

CSP permits only self-hosted scripts/styles/fonts/images/connections and disallows frames, objects and foreign base URIs. No CDN or online font is referenced. Headers include no-store, nosniff, no-referrer and DENY framing. User values are rendered with `textContent`/DOM nodes; they are not interpolated into HTML. Flask's general error boundary and worker error state return generic messages rather than tracebacks, candidate content or private paths. The application does not create sensitive request logs; users should not enable third-party logging of bodies or Authorization headers.

## Job coordinator and HTTP API

Only one audit can be active per app instance, protected by a lock. A background coordinator thread owns the engine call and saves the terminal result. Progress/result snapshots are deep-copied under the lock. Concurrent starts and history deletion while active return 409. Stop sets an event and returns immediately while the UI polls for final persistence. Shutdown requests cancellation; Waitress cleanup joins the coordinator for up to five seconds. The tool is not a multi-tenant server or a distributed queue.

| Method and route | Purpose |
|---|---|
| `GET /` | Public locked HTML shell |
| `GET /api/config` | Supported algorithms, safe wordlist names, hard limits |
| `POST /api/identify` | Possible format identification |
| `POST /api/start` | Validated authorized dictionary/brute-force request |
| `POST /api/stop` | Cooperative cancellation |
| `GET /api/job` | Live job, progress and current-result state |
| `GET /api/history` | Latest 100 redacted records |
| `GET /api/history/<uuid>` | One redacted record |
| `DELETE /api/history[/<uuid>]` | Confirmed all/one record deletion |
| `GET /api/report/<pdf-or-csv>[/<uuid>]` | Redacted report download |

Mutation error codes: 400 invalid settings, 401 missing/wrong token, 403 boundary violation, 409 active-job conflict, 413 oversized request, 415 wrong content type, 500 sanitized local operation failure. Unknown resources/methods retain 404/405.

## Reports

CSV has a metadata preamble (title, UTC generation time, scope, algorithm interpretation, privacy note and recommendations), then the audit table header and rows. It is not a header-only flat file; CSV readers should locate the row beginning `session_id`. Every cell with dangerous spreadsheet formula prefixes is prefixed with an apostrophe, including leading-whitespace variants and metadata. Unknown fields and candidates are excluded using a whitelist before conversion.

PDF is rendered by real ReportLab with A4 pages, readable tables, wrapped long digest tokens, repeatable headers and page numbers. XML-sensitive values are escaped and invalid control characters sanitized before Paragraph construction. Values are not treated as ReportLab markup. The default Helvetica font is sufficient for ASCII hashes/identifiers but does not guarantee all international filename glyphs; CSV preserves UTF-8 metadata. Recovered Unicode candidates never enter reports.

Reports distinguish operator-selected algorithm from possible syntax/length candidates and state that results apply only to supplied offline data. No-match/timeout/cancellation do not certify security. Export writes a temporary file in the destination directory and atomically replaces it only after success. The CLI refuses existing report destinations before calling the exporter; programmatic exporter users intentionally get atomic replacement semantics. Dashboard exports use a private temporary directory, read finished bytes, and clean the directory before responding.

## Reproducibility and limitations

`generate_samples.py` creates original fictional candidate/hash pairs programmatically. `demo.py` runs real CLI subprocesses and writes its own isolated database and reports. `benchmark.py` measures whole dictionary-engine throughput on synthetic unique inputs with absent targets; it compares 1/2/4/8 workers and writes actual median/raw measurements, including pre-count time. These results are not pure hash primitive, GPU or production-workload benchmarks.

`python scripts/benchmark.py --stress --batch-size 1024` physically generates 100,000 and 5,000,000 paired records, 216 bytes each including LF. Fresh child processes verify full scans, final-candidate recovery, counting/hashing cancellation, progress accounting and worker cleanup. Windows memory comes from kernel `GetProcessMemoryInfo` WorkingSet/PeakWorkingSet; POSIX uses `resource.ru_maxrss`, with Linux current RSS from `/proc/self/statm`. The script records import baselines, per-process peaks and exact small/large deltas, excluding OS file cache. It rehashes generated files before individually deleting only its own synthetic inputs; structured evidence retains no target or candidate values. Require approximately 1.2 GB free disk and a fresh evidence directory. The actual scale is five million physical records, not one billion; billion-scale arithmetic is a separate test, not a physical-execution claim.

`pytest` covers validation, all algorithms, ambiguous detection, dictionary edge cases, live cancellation and worker cleanup, time/candidate limits, SQLite concurrency/rollback/privacy, report injection/privacy/layout, CLI exit codes and dashboard access controls. `browser_smoke.py` adds real DOM interactions, full traversal of its own 200,000-record fictional file, batch/deduplication settings, cancellation, downloaded PDF/CSV reports, screenshots, responsive-layout checks, JavaScript-error monitoring and absence of external requests. See `TESTING_REPORT.md` for execution evidence and honest environmental limits.
