"use strict";

(() => {
  let token = "";
  let generation = 0;
  let timer = null;
  let active = false;
  let submitting = false;
  let stopping = false;
  let lastCompletedJob = null;
  let jobSequence = 0;
  let historySequence = 0;
  const requests = new Set();
  const $ = (id) => document.getElementById(id);
  const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 });
  const statusName = (value) => String(value || "idle").replaceAll("_", " ");

  function notice(message, kind = "") {
    $("notice").textContent = message;
    $("notice").className = `notice ${kind}`;
  }

  function emptyHistory(message) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 6;
    cell.className = "empty-state";
    cell.textContent = message;
    row.append(cell);
    $("history-body").replaceChildren(row);
    $("history-count").textContent = "0";
  }

  function mode() {
    return document.querySelector('input[name="mode"]:checked').value;
  }

  function updateBrutePreflight() {
    const charset = $("charset");
    const minimum = $("min-length");
    const maximum = $("max-length");
    const cap = $("max-candidates");
    const output = $("brute-cardinality");
    [charset, minimum, maximum, cap].forEach((input) => input.setCustomValidity(""));
    // Array.from counts Unicode code points, like the engine, not UTF-16 units.
    const characters = Array.from(charset.value);
    const min = Number(minimum.value);
    const max = Number(maximum.value);
    let error = "";
    let invalidInput = charset;
    if (!characters.length || characters.length > 128 || characters.some((character) => {
      const point = character.codePointAt(0);
      return point >= 0xD800 && point <= 0xDFFF;
    })) {
      error = "Enter 1–128 valid literal Unicode characters.";
    } else if (new Set(characters).size !== characters.length) {
      error = "The literal character set must not contain duplicate characters.";
    } else if (!minimum.value || !maximum.value || !Number.isInteger(min) || !Number.isInteger(max)
      || min < 0 || max < min || max > Number(maximum.max)) {
      error = `Lengths must be integers with 0 ≤ minimum ≤ maximum ≤ ${maximum.max}.`;
      invalidInput = minimum;
    }
    if (error) {
      invalidInput.setCustomValidity(error);
      output.textContent = error;
      output.className = "preflight error";
      return null;
    }
    const base = BigInt(characters.length);
    let total = 0n;
    for (let length = min; length <= max; length += 1) total += base ** BigInt(length);
    const limit = Number(cap.value);
    const validCap = cap.value && Number.isInteger(limit) && limit >= 1 && limit <= Number(cap.max);
    const exceeds = validCap && total > BigInt(limit);
    if (exceeds) cap.setCustomValidity("The exact search space exceeds the candidate cap. Reduce charset or length.");
    output.textContent = `Exact search space: ${number.format(total)} candidates · ${characters.length} literal Unicode characters · lengths ${min}–${max}. ${exceeds ? "Exceeds candidate cap; reduce this search." : "Calculated locally with exact integer arithmetic."}`;
    output.className = `preflight${exceeds || !validCap ? " error" : ""}`;
    return validCap && !exceeds ? total : null;
  }

  function controls() {
    const locked = !token;
    $("audit-fields").disabled = locked || active || submitting;
    $("dictionary-settings").disabled = mode() !== "dictionary";
    $("dictionary-settings").hidden = mode() !== "dictionary";
    $("brute-settings").disabled = mode() !== "brute_force";
    $("brute-settings").hidden = mode() !== "brute_force";
    $("stop-button").disabled = locked || !active || stopping;
    $("stop-button").textContent = stopping ? "Stopping safely…" : "Stop current audit";
    $("copy-hash").disabled = locked;
    ["refresh-history", "export-csv", "export-pdf", "export-include-candidates"].forEach((id) => { $(id).disabled = locked; });
    $("clear-history").disabled = locked || active;
    document.querySelectorAll(".delete-session").forEach((button) => {
      button.disabled = locked || active;
    });
  }

  function lockWorkspace(message = "Workspace locked. Any active audit continues locally; unlock to stop it.") {
    token = "";
    generation += 1;
    jobSequence += 1;
    historySequence += 1;
    clearTimeout(timer);
    requests.forEach((controller) => controller.abort());
    requests.clear();
    active = submitting = stopping = false;
    lastCompletedJob = null;
    $("login-form").reset();
    $("audit-form").reset();
    $("access-token").disabled = false;
    $("access-token").required = true;
    $("access-token").closest(".field").hidden = false;
    $("connect-button").disabled = false;
    $("connect-button").hidden = false;
    $("lock-button").hidden = true;
    $("access-heading").textContent = "Unlock your workspace";
    $("connection-badge").textContent = "Locked";
    $("connection-badge").className = "badge";
    $("algorithm").replaceChildren(new Option("Detected automatically from the hash", ""));
    $("wordlist").replaceChildren(new Option("Unlock to load wordlists", ""));
    $("identification").textContent = "Format is detected automatically as you paste or type a complete hash — a hint, not proof of the algorithm.";
    $("copy-hash").disabled = true;
    $("copy-password").disabled = true;
    ["stat-tested", "stat-rate", "stat-time", "stat-total", "stat-remaining", "stat-eta", "stat-percent"].forEach((id) => { $(id).textContent = "—"; });
    $("stat-duplicates").textContent = "Duplicates skipped: —";
    $("rate-label").textContent = "Current candidates / second";
    $("count-progress").hidden = true;
    $("count-progress").textContent = "";
    updateBrutePreflight();
    $("stat-status").textContent = "Locked";
    $("job-badge").textContent = "Idle";
    $("job-badge").className = "badge subtle";
    $("job-progress").value = 0;
    $("progress-label").textContent = "Waiting for an audit";
    $("job-message").textContent = "Unlock the workspace to view local activity.";
    $("recovered-candidate").textContent = "No recovered candidate";
    $("recovered-candidate").classList.remove("found");
    $("found-badge").hidden = true;
    $("result-detail").textContent = "Stored locally in SQLite by default (uncheck the box above to opt out per audit).";
    $("session-dialog").close();
    $("session-details").textContent = "";
    emptyHistory("Unlock your workspace to view saved sessions.");
    controls();
    notice(message);
  }

  async function api(path, options = {}, download = false) {
    if (!token) throw new Error("Unlock the workspace first.");
    const requestGeneration = generation;
    const controller = new AbortController();
    requests.add(controller);
    const headers = new Headers({ Authorization: `Bearer ${token}` });
    if (options.body !== undefined) headers.set("Content-Type", "application/json");
    try {
      const response = await fetch(path, {
        method: options.method || "GET",
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        headers,
        signal: controller.signal,
        credentials: "omit",
        mode: "same-origin",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
      });
      if (requestGeneration !== generation) throw new Error("Workspace locked.");
      if (response.status === 401) {
        lockWorkspace("Access expired or the token was not accepted. Paste the token from your terminal.");
        throw new Error("A valid terminal access token is required.");
      }
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.error || "The local request could not be completed.");
      }
      const payload = await (download ? response.blob() : response.json());
      if (requestGeneration !== generation) throw new Error("Workspace locked.");
      return payload;
    } catch (error) {
      if (error.name === "AbortError" || requestGeneration !== generation) {
        throw new Error("Workspace locked. Unlock to continue.");
      }
      if (error instanceof TypeError) throw new Error("Cannot reach the local dashboard. Check that the terminal is still running.");
      throw error;
    } finally {
      requests.delete(controller);
    }
  }

  function loadConfiguration(config) {
    $("algorithm").replaceChildren(new Option("Detected automatically from the hash", ""));
    config.algorithms.forEach((algorithm) => $("algorithm").add(new Option(algorithm.toUpperCase(), algorithm)));
    $("wordlist").replaceChildren(new Option(config.wordlists.length ? "Select a local wordlist" : "No safe .txt wordlists found", ""));
    config.wordlists.forEach((name) => $("wordlist").add(new Option(name, name)));
    $("workers").max = String(config.max_workers);
    $("batch-size").max = String(config.max_batch_size);
    $("batch-size").defaultValue = $("batch-size").value = String(config.default_batch_size);
    $("batch-help").textContent = `Candidates per bounded worker batch. Default ${number.format(config.default_batch_size)}; maximum ${number.format(config.max_batch_size)}. Batch bytes remain bounded.`;
    $("max-length").max = $("min-length").max = String(config.brute_limits.max_length);
    $("max-candidates").max = String(config.brute_limits.max_candidates);
    $("max-seconds").max = String(config.brute_limits.max_seconds);
    updateBrutePreflight();
  }

  async function downloadReport(format, sessionId = null) {
    const path = `/api/report/${format}${sessionId ? `/${encodeURIComponent(sessionId)}` : ""}`;
    const includeCandidates = $("export-include-candidates").checked;
    const blob = await api(path, { method: "POST", body: { include_candidates: includeCandidates } }, true);
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = `audit-report.${format}`;
    link.hidden = true;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    notice(`${format.toUpperCase()} export downloaded. ${includeCandidates ? "Recovered passwords included — handle this file as sensitive." : "Reports omit recovered candidates."}`, "success");
  }

  function actionButton(label, handler, danger = false) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `button small ${danger ? "danger delete-session" : "secondary"}`;
    button.textContent = label;
    button.addEventListener("click", async () => {
      button.disabled = true;
      try { await handler(); } catch (error) { notice(error.message, "error"); }
      finally { button.disabled = danger ? !token || active : !token; }
    });
    return button;
  }

  function renderHistory(records) {
    if (!records.length) {
      emptyHistory("No saved sessions yet. Completed audits will appear here.");
      return;
    }
    const rows = records.map((record) => {
      const row = document.createElement("tr");
      const addCell = (text) => {
        const cell = document.createElement("td");
        if (text !== undefined) cell.textContent = String(text);
        row.append(cell);
        return cell;
      };
      const date = new Date(record.created_at);
      addCell(Number.isNaN(date.getTime()) ? "Unknown time" : date.toLocaleString());
      const algorithm = addCell(String(record.algorithm).toUpperCase());
      const method = document.createElement("span");
      method.className = "method";
      method.textContent = statusName(record.attack_type);
      algorithm.append(method);
      const hash = document.createElement("span");
      hash.className = "hash-preview";
      hash.textContent = record.target_hash;
      hash.title = record.target_hash;
      addCell().append(hash);
      addCell(statusName(record.status));
      addCell(number.format(record.candidates_tested));
      const actions = document.createElement("div");
      actions.className = "row-actions";
      actions.append(
        actionButton("View", async () => {
          const session = await api(`/api/history/${encodeURIComponent(record.session_id)}`);
          $("session-details").textContent = JSON.stringify(session, null, 2);
          $("session-dialog").showModal();
        }),
        actionButton("PDF", () => downloadReport("pdf", record.session_id)),
        actionButton("Delete", async () => {
          if (!window.confirm("Permanently delete this saved audit session?")) return;
          await api(`/api/history/${encodeURIComponent(record.session_id)}`, { method: "DELETE", body: { confirmed: true } });
          await Promise.all([refreshHistory(), refreshJob()]);
          notice("Session deleted.", "success");
        }, true),
      );
      addCell().append(actions);
      return row;
    });
    $("history-body").replaceChildren(...rows);
    $("history-count").textContent = String(records.length);
    controls();
  }

  async function refreshHistory() {
    const sequence = ++historySequence;
    const payload = await api("/api/history");
    if (sequence === historySequence) renderHistory(payload.records);
  }

  function renderJob(job) {
    active = job.active;
    stopping = active && job.status === "cancelling";
    const progress = job.progress || {};
    const tested = Number(progress.candidates_tested || 0);
    const total = progress.total_candidates;
    const counting = progress.status === "counting";
    const known = (value) => typeof value === "number" && Number.isFinite(value);
    const percent = !counting && known(progress.completion_percent)
      ? Math.max(0, Math.min(100, progress.completion_percent)) : null;
    const currentRate = Number(progress.current_candidates_per_second || 0);
    const speed = active ? currentRate : Number(progress.candidates_per_second || 0);
    const estimating = active && job.status === "running" && progress.status === "running";
    const complete = !active && job.result && percent === 100 && progress.remaining_candidates === 0;
    const eta = !counting && (estimating || complete) && known(progress.eta_seconds) ? progress.eta_seconds : null;
    $("stat-tested").textContent = number.format(tested);
    $("stat-duplicates").textContent = `Duplicates skipped: ${number.format(progress.duplicates_skipped || 0)}`;
    $("stat-rate").textContent = number.format(speed);
    $("rate-label").textContent = active ? "Current candidates / second · ~2 s" : "Average candidates / second";
    $("stat-time").textContent = Number(progress.duration_seconds || 0).toFixed(1);
    $("stat-total").textContent = !counting && known(total) ? number.format(total) : "Unknown";
    $("stat-remaining").textContent = !counting && known(progress.remaining_candidates) ? number.format(progress.remaining_candidates) : "Unknown";
    $("stat-percent").textContent = percent === null ? "Unknown" : `${percent.toFixed(1)}%`;
    $("stat-eta").textContent = eta === null ? "Unknown" : eta.toFixed(1);
    $("stat-status").textContent = statusName(job.status);
    $("job-badge").textContent = statusName(job.status);
    $("job-badge").className = `badge ${job.status === "error" ? "error" : active ? "running" : "subtle"}`;
    const sourceName = job.wordlist || (job.result && job.result.wordlist);
    const sourceBytes = job.result ? job.result.wordlist_size_bytes : progress.total_bytes;
    const source = sourceName
      ? `Backend wordlist: ${sourceName} · File size: ${known(sourceBytes) ? number.format(sourceBytes) : "unknown"} bytes · Raw records: ${known(total) ? number.format(total) : "unknown"}. ` : "";
    $("count-progress").hidden = !counting && !sourceName;
    $("count-progress").textContent = source + (counting
      ? `Counting raw records: ${number.format(progress.bytes_counted || 0)} / ${known(progress.total_bytes) ? number.format(progress.total_bytes) : "unknown"} bytes read. Record total, remaining, completion and ETA are unknown until counting finishes.` : "");
    if (percent !== null) {
      $("job-progress").value = percent;
      $("progress-label").textContent = `${percent.toFixed(1)}% · ${known(total) ? number.format(total) : "unknown"} raw records`;
    } else if (active) {
      $("job-progress").removeAttribute("value");
      $("progress-label").textContent = counting ? "Counting · record total unknown" : "Completion unknown";
    } else {
      $("job-progress").value = 0;
      $("progress-label").textContent = job.result ? `${number.format(tested)} tested · completion unknown` : "Waiting for an audit";
    }
    const messages = {
      idle: "Ready when you are. Configure an authorized local audit.",
      counting: "Preflight: counting exact raw dictionary records in an additional streaming pass. You can stop safely.",
      running: "Audit running locally. Progress updates automatically.",
      cancelling: "Stop requested. Waiting for workers to exit and save the session.",
      found: "A matching candidate was recovered. Session saved.",
      not_found: "No match in this search. This does not prove the hash is secure.",
      cancelled: "Audit cancelled. Partial results saved to history.",
      time_limit: "Time limit reached. Only a partial search was completed.",
      error: "The audit could not be completed and saved. Check local setup and try again.",
    };
    $("job-message").textContent = messages[job.status] || "Session updated.";
    const candidate = job.result && job.result.recovered_candidate;
    const hasCandidate = candidate !== null && candidate !== undefined;
    $("copy-password").disabled = !hasCandidate || !token;
    $("recovered-candidate").textContent = !hasCandidate
      ? "No recovered candidate" : candidate === "" ? "(empty string)" : candidate;
    $("recovered-candidate").classList.toggle("found", job.status === "found");
    $("found-badge").hidden = job.status !== "found";
    $("result-detail").textContent = job.result
      ? `${String(job.result.algorithm).toUpperCase()} / ${statusName(job.result.attack_type)} · ${statusName(job.result.status)}. Stored locally in SQLite by default; history and reports still omit it.`
      : "Stored locally in SQLite by default (uncheck the box above to opt out per audit).";
    controls();
  }

  async function refreshJob() {
    const sequence = ++jobSequence;
    const job = await api("/api/job");
    if (sequence !== jobSequence) return;
    renderJob(job);
    if (!job.active && job.job_id && lastCompletedJob !== job.job_id) {
      // Mark only after refresh succeeds, so a transient failure is retried.
      await refreshHistory();
      lastCompletedJob = job.job_id;
    }
  }

  async function tick() {
    clearTimeout(timer);
    const pollGeneration = generation;
    if (!token) return;
    try { await refreshJob(); }
    catch (error) { if (token) notice(error.message, "error"); }
    if (token && generation === pollGeneration) timer = setTimeout(tick, active ? 800 : 2500);
  }

  $("login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const supplied = $("access-token").value.trim();
    $("access-token").value = "";
    if (!supplied) return;
    token = supplied;
    generation += 1;
    $("connect-button").disabled = true;
    try {
      const config = await api("/api/config");
      loadConfiguration(config);
      $("access-token").disabled = true;
      $("access-token").required = false;
      $("access-token").closest(".field").hidden = true;
      $("connect-button").hidden = true;
      $("lock-button").hidden = false;
      $("access-heading").textContent = "Workspace unlocked";
      $("connection-badge").textContent = "Local · connected";
      $("connection-badge").className = "badge connected";
      notice("Connected to your local lab. Candidates are not saved unless you explicitly opt in.", "success");
      controls();
      await refreshHistory();
      await tick();
    } catch (error) {
      lockWorkspace();
      notice(error.message, "error");
    } finally {
      $("connect-button").disabled = false;
    }
  });

  $("lock-button").addEventListener("click", () => lockWorkspace());
  window.addEventListener("pagehide", () => lockWorkspace());
  document.querySelectorAll('input[name="mode"]').forEach((radio) => {
    radio.addEventListener("change", () => {
      $("workers").value = mode() === "brute_force" ? "1" : "4";
      $("brute-confirmed").checked = false;
      updateBrutePreflight();
      controls();
    });
  });
  ["charset", "min-length", "max-length", "max-candidates", "max-seconds"].forEach((id) => {
    $(id).addEventListener("input", () => {
      $("brute-confirmed").checked = false;
      updateBrutePreflight();
    });
  });
  async function identifyTarget(value) {
    try {
      const result = await api("/api/identify", { method: "POST", body: { target_hash: value } });
      $("identification").textContent = result.candidates.length === 1
        ? `${result.candidates[0].toUpperCase()} · ${result.confidence}. ${result.reason}`
        : `${result.candidates.map((item) => item.toUpperCase()).join(" / ")} · ${result.confidence}. ${result.reason} Testing as ${result.candidates[0].toUpperCase()} first; rerun with the other candidate if no match.`;
      $("algorithm").value = result.candidates[0];
      return result;
    } catch (error) {
      $("identification").textContent = `Not recognized: ${error.message} Check for a stray space, line break, or extra character copied along with the hash.`;
      return null;
    }
  }

  $("identify-button").addEventListener("click", async () => {
    const result = await identifyTarget($("target-hash").value);
    if (result) { $("target-hash").value = result.hash; }
    else { notice("Enter a supported hexadecimal hash.", "error"); }
  });
  let identifyTimer = null;
  $("target-hash").addEventListener("input", () => {
    clearTimeout(identifyTimer);
    const value = $("target-hash").value;
    if (!value.trim()) return;
    // Debounced so every keystroke doesn't trigger a request; fires once typing/pasting settles.
    identifyTimer = setTimeout(() => identifyTarget(value), 300);
  });

  $("audit-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submitting || active) return;
    if (!$("algorithm").value) { notice("Enter a full target hash first so the algorithm can be detected.", "error"); return; }
    const cardinality = mode() === "brute_force" ? updateBrutePreflight() : null;
    if (!$("audit-form").reportValidity() || (mode() === "brute_force" && cardinality === null)) return;
    const payload = {
      target_hash: $("target-hash").value,
      mode: mode(),
      workers: Number($("workers").value),
      batch_size: Number($("batch-size").value),
      authorized: $("authorized").checked,
      store_candidate: $("store-candidate").checked,
    };
    if (payload.mode === "dictionary") {
      payload.wordlist = $("wordlist").value;
      payload.deduplicate = $("deduplicate").checked;
    } else {
      payload.charset = $("charset").value;
      payload.min_length = Number($("min-length").value);
      payload.max_length = Number($("max-length").value);
      payload.max_candidates = Number($("max-candidates").value);
      payload.max_seconds = Number($("max-seconds").value);
      payload.confirmed = $("brute-confirmed").checked;
      if (!window.confirm(`Start this authorized bounded brute-force audit? Exact search space: ${number.format(cardinality)} candidates. Maximum ${payload.max_candidates.toLocaleString()} candidates and ${payload.max_seconds} seconds.`)) return;
    }
    submitting = true;
    controls();
    try {
      await api("/api/start", { method: "POST", body: payload });
      $("authorized").checked = $("brute-confirmed").checked = false;
      notice("Audit accepted. Follow live progress; use Stop to cancel safely.", "success");
      await refreshJob();
    } catch (error) { notice(error.message, "error"); }
    finally { submitting = false; controls(); }
  });

  $("stop-button").addEventListener("click", async () => {
    stopping = true;
    controls();
    try {
      await api("/api/stop", { method: "POST", body: {} });
      notice("Stop requested. Waiting for the active worker to finish safely.");
      await refreshJob();
    } catch (error) { stopping = false; controls(); notice(error.message, "error"); }
  });
  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      notice(`${label} copied to clipboard.`, "success");
    } catch (error) {
      notice(`Could not copy the ${label.toLowerCase()} — copy it manually.`, "error");
    }
  }
  $("copy-hash").addEventListener("click", () => copyText($("target-hash").value, "Hash"));
  $("copy-password").addEventListener("click", () => {
    const text = $("recovered-candidate").textContent;
    copyText(text === "(empty string)" ? "" : text, "Password");
  });
  $("refresh-history").addEventListener("click", () => refreshHistory().catch((error) => notice(error.message, "error")));
  ["csv", "pdf"].forEach((format) => {
    $(`export-${format}`).addEventListener("click", () => downloadReport(format).catch((error) => notice(error.message, "error")));
  });
  $("clear-history").addEventListener("click", async () => {
    if (!window.confirm("Permanently delete ALL saved sessions, including any stored candidates? This cannot be undone.")) return;
    try {
      const result = await api("/api/history", { method: "DELETE", body: { confirmed: true } });
      await Promise.all([refreshHistory(), refreshJob()]);
      notice(`${result.deleted} saved session(s) deleted.`, "success");
    } catch (error) { notice(error.message, "error"); }
  });
  $("close-dialog").addEventListener("click", () => $("session-dialog").close());
  $("session-dialog").addEventListener("close", () => { $("session-details").textContent = ""; });
  updateBrutePreflight();
  controls();
})();
