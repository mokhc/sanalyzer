"use strict";

/* ============================================================
   SAnalyzer — session controller, screens, report render, audit
   Vanilla ES2020. The nonce lives in memory only (URL query at load).
   ============================================================ */

const $ = (id) => document.getElementById(id);

const DEFAULT_REPORT_TITLE = "Untitled security review";

const S = {
  nonce: new URLSearchParams(location.search).get("nonce") || "",
  activeTab: "intake",
  gateReturnTab: "intake",
  status: null,
  providers: [],
  providerMeta: {},
  sources: [],
  manifest: null,
  findings: [],
  runMeta: null,
  sevFilter: "all",
  report: null,
  reportTitleSynced: null,
  views: { report: "preview" },
  auditStage: "all",
  auditRecords: [],
  progress: {},
  busy: false,
  abort: null,
  keyHash: null,
  currentStage: null,
  waitingCount: 0,
  waitingShownAt: 0,
  waitingHideTimer: null,
  noticeTimer: null,
  statusTimer: null,
};

/* ---------- waiting bar ---------- */

function waitingStart() {
  if (!S.waitingCount) {
    S.waitingShownAt = Date.now();
    if (S.waitingHideTimer) {
      clearTimeout(S.waitingHideTimer);
      S.waitingHideTimer = null;
    }
    const bar = $("waitingBar");
    if (bar) bar.hidden = false;
    document.body.setAttribute("aria-busy", "true");
  }
  S.waitingCount = (S.waitingCount || 0) + 1;
}

function waitingStop() {
  S.waitingCount = Math.max(0, (S.waitingCount || 0) - 1);
  if (S.waitingCount > 0) return;
  const elapsed = Date.now() - (S.waitingShownAt || 0);
  const delay = Math.max(0, 450 - elapsed); // keep the bar perceptible on fast local calls
  const hide = () => {
    if ((S.waitingCount || 0) > 0) return;
    const bar = $("waitingBar");
    if (bar) bar.hidden = true;
    document.body.removeAttribute("aria-busy");
    S.waitingHideTimer = null;
  };
  if (delay > 0) S.waitingHideTimer = setTimeout(hide, delay);
  else hide();
}

async function withWaiting(fn) {
  waitingStart();
  try {
    return await fn();
  } finally {
    waitingStop();
  }
}

/* ---------- small DOM helpers ---------- */

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const key of Object.keys(attrs)) {
      const value = attrs[key];
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") el.className = value;
      else if (key === "text") el.textContent = value;
      else if (key === "dataset") Object.assign(el.dataset, value);
      else if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value);
    }
  }
  children.flat().forEach((child) => {
    if (child === null || child === undefined || child === false) return;
    el.appendChild(typeof child === "string" || typeof child === "number" ? document.createTextNode(String(child)) : child);
  });
  return el;
}

function esc(value) {
  return String(value === null || value === undefined ? "" : value).replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

/* ---------- API client ---------- */

async function api(path, opts = {}) {
  const headers = Object.assign({ "X-SA-Nonce": S.nonce }, opts.headers || {});
  let body = opts.body;
  if (body !== undefined && opts.raw !== true && typeof body !== "string") {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, { method: opts.method || "GET", headers, body, signal: opts.signal });
  } catch (err) {
    if (err && err.name === "AbortError") throw err;
    throw new Error("Cannot reach the local server: " + (err && err.message ? err.message : err));
  }
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : {}; } catch (e) { data = null; }
  if (!res.ok || (data && data.ok === false)) {
    const msg = data && data.error ? data.error : ("Request failed (HTTP " + res.status + ")");
    throw new Error(msg);
  }
  return data || {};
}

async function withRequest(fn) {
  if (S.busy) {
    showNotice("A request is already running — wait for it or press Cancel on the Progress tab.", "warn");
    return null;
  }
  S.busy = true;
  S.abort = new AbortController();
  updateBusyUi();
  waitingStart();
  try {
    return await fn(S.abort.signal);
  } catch (err) {
    if (err && err.name === "AbortError") {
      showNotice("Request cancelled in the UI. The server may finish the step in the background.", "warn");
      if (S.currentStage && S.progress[S.currentStage] && S.progress[S.currentStage].state === "run") {
        setProgress(S.currentStage, "error", "cancelled in UI");
      }
    } else {
      showNotice(err && err.message ? err.message : String(err), "bad");
      if (S.currentStage && S.progress[S.currentStage] && S.progress[S.currentStage].state === "run") {
        setProgress(S.currentStage, "error", "failed — " + (err && err.message ? err.message : "unknown error").slice(0, 120));
      }
    }
    return null;
  } finally {
    S.busy = false;
    S.abort = null;
    updateBusyUi();
    waitingStop();
  }
}

function updateBusyUi() {
  ["ingestBtn", "analyzeBtn", "exportPdfBtn", "exportDocxBtn", "newVersionBtn", "auditPdfBtn"].forEach((id) => {
    const el = $(id);
    if (el) el.disabled = S.busy;
  });
  const rename = $("renameReportBtn");
  if (rename) rename.disabled = S.busy || !S.report;
  const cancel = $("cancelBtn");
  if (cancel) cancel.disabled = !S.busy;
}

/* ---------- notice ---------- */

function showNotice(text, kind) {
  const el = $("notice");
  el.textContent = text;
  el.className = "notice" + (kind ? " " + kind : "");
  el.hidden = false;
  if (S.noticeTimer) clearTimeout(S.noticeTimer);
  if (kind !== "bad") {
    S.noticeTimer = setTimeout(() => { el.hidden = true; }, 9000);
  }
  el.scrollIntoView({ block: "nearest" });
}

/* ---------- theme ---------- */

function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem("sa-theme"); } catch (e) { saved = null; }
  if (saved === "dark") document.documentElement.setAttribute("data-theme", "dark");
  const btn = $("themeToggle");
  const label = () => { btn.textContent = document.documentElement.getAttribute("data-theme") === "dark" ? "Light mode" : "Night mode"; };
  label();
  btn.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("sa-theme", next); } catch (e) { /* ignore */ }
    label();
  });
}

/* ---------- tabs ---------- */

function setTabHighlight(name) {
  document.querySelectorAll("#tabBar .tab").forEach((btn) => {
    btn.classList.toggle("on", btn.dataset.tab === name);
  });
}

function showTab(name) {
  S.activeTab = name;
  setTabHighlight(name);
  document.querySelectorAll("[data-panel]").forEach((panel) => {
    panel.hidden = panel.dataset.panel !== name;
  });
  if (name === "findings") renderFindings();
  if (name === "report") renderReport();
  if (name === "audit") refreshAudit();
  if (name === "session") refreshStatusSoon();
}

function bindTabs() {
  document.querySelectorAll("#tabBar .tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      if (tab === "gate") {
        openGateModal(false);
        return;
      }
      $("gateModal").hidden = true;
      showTab(tab);
    });
  });
}

/* ---------- secret gate (U1) ---------- */

function populateProviders(providers) {
  const sel = $("providerSelect");
  const current = sel.value;
  sel.textContent = "";
  S.providers = providers;
  S.providerMeta = {};
  providers.forEach((p) => {
    S.providerMeta[p.key] = p;
    sel.appendChild(h("option", { value: p.key, text: p.label }));
  });
  sel.appendChild(h("option", { value: "local", text: "Local endpoint · keyless" }));
  sel.appendChild(h("option", { value: "offline", text: "No key · offline (rule-based)" }));
  const values = Array.from(sel.options).map((o) => o.value);
  sel.value = values.indexOf(current) >= 0 ? current : "deepseek";
  updateEndpointDisplay();
}

function updateEndpointDisplay() {
  const val = $("providerSelect").value;
  const keyInput = $("apiKeyInput");
  let text = "—";
  if (val === "local") {
    text = "http://127.0.0.1:PORT/v1 — auto-probed (Xinference · LMDeploy · Ollama)";
    keyInput.disabled = true;
    keyInput.placeholder = "Not needed for a local keyless endpoint";
  } else if (val === "offline") {
    text = "(no endpoint) deterministic rule-based analyser — cascade level 3";
    keyInput.disabled = true;
    keyInput.placeholder = "Not needed offline";
  } else {
    const meta = S.providerMeta[val];
    text = meta ? (meta.endpoint + " · model " + meta.model) : "—";
    keyInput.disabled = false;
    keyInput.placeholder = "Paste API key (never written to disk)";
  }
  $("endpointDisplay").textContent = text;
}

function openGateModal(auto) {
  S.gateReturnTab = auto ? "intake" : (S.activeTab !== "gate" ? S.activeTab : "intake");
  setTabHighlight("gate");
  $("gateModal").hidden = false;
  $("apiKeyInput").value = "";
  $("gateMessage").hidden = true;
  updateEndpointDisplay();
  setTimeout(() => { try { $("providerSelect").focus(); } catch (e) { /* ignore */ } }, 30);
}

function closeGateModal() {
  $("gateModal").hidden = true;
  showTab(S.gateReturnTab || "intake");
}

function showGateMessage(text, kind) {
  const msg = $("gateMessage");
  msg.textContent = text;
  msg.className = "gate-msg" + (kind ? " " + kind : "");
  msg.hidden = false;
}

async function gateSubmit(payload) {
  waitingStart();
  try {
    const res = await api("/api/session/secret", { method: "POST", body: payload });
    let text = res.note || ("Cascade level " + res.tier + " ready" + (res.provider ? " · " + res.provider : "") + ".");
    if (res.tier === 1) text = "Cascade level 1 ready · " + res.provider + " — key held in RAM only.";
    if (res.tier === 2) text = "Cascade level 2 ready · local endpoint " + res.endpoint;
    if (res.tier === 3) text = res.note || "Cascade level 3 ready · offline rule-based analyser.";
    showGateMessage(text, "ok");
    await refreshStatus();
    closeGateModal();
  } catch (err) {
    showGateMessage(err.message, "bad");
  } finally {
    waitingStop();
  }
}

async function gateContinue() {
  const provider = $("providerSelect").value;
  const input = $("apiKeyInput");
  const key = input.value;
  input.value = ""; // clear immediately after reading
  if (provider === "local") return gateSubmit({ mode: "local" });
  if (provider === "offline") return gateSubmit({ mode: "offline" });
  if (!key.trim()) {
    showGateMessage("Enter an API key, or choose Local endpoint / Skip (offline).", "bad");
    return;
  }
  S.keyHash = await sha256Hex(key);
  return gateSubmit({ provider: provider, key: key });
}

async function sha256Hex(text) {
  try {
    if (window.crypto && crypto.subtle) {
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
      return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
  } catch (e) { /* ignore */ }
  return null;
}

async function clearClipboardIfKey() {
  if (!S.keyHash) return;
  try {
    if (navigator.clipboard && navigator.clipboard.readText) {
      const text = await navigator.clipboard.readText();
      if (text && (await sha256Hex(text.trim())) === S.keyHash) {
        await navigator.clipboard.writeText("");
        showNotice("Clipboard cleared — it held the API key.", "ok");
      }
    }
  } catch (e) { /* permission denied — ignore */ }
}

function bindGate() {
  $("gateContinueBtn").addEventListener("click", gateContinue);
  $("gateLocalBtn").addEventListener("click", () => gateSubmit({ mode: "local" }));
  $("gateOfflineBtn").addEventListener("click", () => gateSubmit({ mode: "offline" }));
  $("gateCloseBtn").addEventListener("click", closeGateModal);
  $("providerSelect").addEventListener("change", updateEndpointDisplay);
  $("apiKeyInput").addEventListener("keydown", (ev) => { if (ev.key === "Enter") gateContinue(); });
  $("gateModal").addEventListener("click", (ev) => { if (ev.target === $("gateModal")) closeGateModal(); });
}

/* ---------- status ---------- */

async function refreshStatus() {
  const data = await api("/api/session/status");
  S.status = data;
  if (data.providers && data.providers.length && !S.providers.length) {
    populateProviders(data.providers);
  }
  renderStatus();
}

async function refreshStatusSoon() {
  try { await refreshStatus(); } catch (e) { /* ignore */ }
}

/* Restore the latest composed report after a page reload so it can be renamed/exported again. */
async function hydrateReport() {
  try {
    const data = await api("/api/report/current");
    if (data && data.filename) {
      S.report = {
        version: data.version,
        filename: data.filename,
        url: data.url,
        report: data.report || {},
        report_html: data.report_html || "",
      };
      renderReport();
    }
  } catch (err) { /* no report to restore */ }
}

function scheduleStatusRefresh() {
  if (S.statusTimer) return;
  S.statusTimer = setTimeout(() => { S.statusTimer = null; refreshStatusSoon(); }, 500);
}

function renderStatus() {
  const st = S.status || {};
  const tier = st.tier || 3;
  const tierLabel = tier === 1 ? ("level 1 · " + (st.provider || "hosted key"))
    : tier === 2 ? "level 2 · local endpoint" : "level 3 · rule-based (offline)";
  $("statusTier").textContent = "Cascade: " + tierLabel;
  $("statusKey").textContent = st.key_held ? ("Key: held (" + (st.provider || "") + ")") : "Key: not held";
  $("statusNonce").textContent = "Nonce: " + (st.nonce_active ? "active" : "missing");
  $("sessKeyState").textContent = st.key_held ? "held" : "not held";
  $("sessTierChip").textContent = "level " + tier;
  if (st.key_held) {
    $("sessProvider").textContent = (st.provider || "") + (st.key_fingerprint ? " · " + st.key_fingerprint : "");
  } else if (tier === 2) {
    $("sessProvider").textContent = "local endpoint " + (st.local_endpoint || "");
  } else {
    $("sessProvider").textContent = "offline — deterministic analyser";
  }
  $("sessTempCount").textContent = String(st.temp_files || 0);
  $("sessEvidence").textContent = String(st.evidence_count || 0);
  $("sessAnalysis").textContent = st.analysis_done ? ((st.findings_count || 0) + " verified findings") : "no analysis yet";
  $("sessReport").textContent = st.report_version ? ("v" + st.report_version) : "none";
  $("sessNonce").textContent = "active";
}

/* ---------- intake (U2) ---------- */

function renderSources() {
  const list = $("sourceList");
  list.textContent = "";
  S.sources.forEach((src, idx) => {
    const chipText = src.type === "url" ? "URL" : src.type === "file" ? "FILE" : "DIR";
    const remove = h("button", { type: "button", class: "btn ghost remove-btn", text: "remove" });
    remove.addEventListener("click", () => {
      S.sources.splice(idx, 1);
      renderSources();
    });
    list.appendChild(h("div", { class: "row" },
      h("span", { class: "chip", text: chipText }),
      h("span", { class: "grow", text: src.label }),
      remove
    ));
  });
}

function addSource(src) {
  S.sources.push(src);
  renderSources();
}

function addUrl() {
  const input = $("urlInput");
  const raw = input.value.trim();
  if (!raw) return;
  if (!/^https?:\/\//i.test(raw)) {
    showNotice("Only http:// and https:// URLs are allowed.", "bad");
    return;
  }
  addSource({ type: "url", ref: raw, label: raw });
  input.value = "";
  input.focus();
}

function addDir() {
  const input = $("dirInput");
  const raw = input.value.trim();
  if (!raw) return;
  const tail = raw.split(/[\\/]/).filter(Boolean).pop() || raw;
  addSource({ type: "dir", ref: raw, label: "dir: " + tail });
  input.value = "";
}

async function uploadFiles(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  waitingStart();
  try {
    for (const file of files) {
      if (file.size > 25 * 1024 * 1024) {
        showNotice("Skipped " + file.name + " — exceeds the 25 MB upload cap.", "bad");
        continue;
      }
      try {
        const buf = await file.arrayBuffer();
        const res = await api("/api/upload", {
          method: "POST",
          raw: true,
          body: buf,
          headers: { "X-Filename": encodeURIComponent(file.name), "Content-Type": "application/octet-stream" },
        });
        addSource({ type: "file", ref: res.path, label: res.label });
      } catch (err) {
        showNotice("Upload failed for " + file.name + ": " + err.message, "bad");
      }
    }
  } finally {
    waitingStop();
  }
}

function renderIntakeResult(manifest) {
  const wrap = $("intakeResult");
  wrap.textContent = "";
  $("intakeResultCard").hidden = false;
  (manifest.sources || []).forEach((src) => {
    const ok = src.status === "ok";
    wrap.appendChild(h("div", { class: "row" },
      h("span", { class: "chip", text: src.source_id }),
      h("span", { class: "chip", text: (src.type || "").toUpperCase() }),
      h("span", { class: "grow", text: src.label }),
      h("span", { class: "chip", text: ok ? (src.evidence_count + " evidence chunks") : "skipped" }),
      ok ? null : h("span", { class: "small", text: src.reason || "" })
    ));
  });
  wrap.appendChild(h("p", { class: "small", text: "Total evidence in store: " + (manifest.total_evidence || 0) + " chunks." }));
}

async function ingest() {
  if (!S.sources.length) {
    showNotice("Add at least one URL, file or code directory before ingesting.", "warn");
    return;
  }
  const name = $("reviewName").value.trim();
  setProgress("intake", "run", "Ingest · " + S.sources.length + " source(s)");
  await withRequest(async (signal) => {
    const data = await api("/api/intake", {
      method: "POST",
      body: { sources: S.sources.map((s) => ({ type: s.type, ref: s.ref, label: s.label })) },
      signal: signal,
    });
    S.manifest = data.evidence_manifest;
    renderIntakeResult(S.manifest);
    const okCount = S.manifest.sources.filter((s) => s.status === "ok").length;
    setProgress("intake", okCount ? "done" : "error",
      okCount + "/" + S.manifest.sources.length + " sources ingested · " + S.manifest.total_evidence + " evidence chunks");
    if (name) { try { localStorage.setItem("sa-review-name", name); } catch (e) { /* ignore */ } }
    await refreshStatus();
    showNotice("Ingest complete — " + S.manifest.evidence.length + " evidence chunk(s) from " + okCount + "/" + S.manifest.sources.length + " source(s). Continue to Questions & lens.", okCount ? "ok" : "warn");
    if (okCount) showTab("questions");
    return data;
  });
}

function bindIntake() {
  $("addUrlBtn").addEventListener("click", addUrl);
  $("urlInput").addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); addUrl(); } });
  $("addDirBtn").addEventListener("click", addDir);
  $("dirInput").addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); addDir(); } });
  $("clearSourcesBtn").addEventListener("click", () => {
    S.sources = [];
    renderSources();
    $("intakeResultCard").hidden = true;
    $("intakeResult").textContent = "";
  });
  $("ingestBtn").addEventListener("click", ingest);

  const drop = $("dropZone");
  const input = $("fileInput");
  drop.addEventListener("click", () => input.click());
  drop.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); input.click(); } });
  input.addEventListener("change", () => { uploadFiles(input.files); input.value = ""; });
  ["dragenter", "dragover"].forEach((evt) => drop.addEventListener(evt, (ev) => { ev.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "dragend"].forEach((evt) => drop.addEventListener(evt, () => drop.classList.remove("over")));
  drop.addEventListener("drop", (ev) => {
    ev.preventDefault();
    drop.classList.remove("over");
    if (ev.dataTransfer && ev.dataTransfer.files) uploadFiles(ev.dataTransfer.files);
  });
}

/* ---------- questions & lens (U3) ---------- */

function collectQuestions() {
  return $("questionInput").value.split(/\n+/).map((s) => s.trim()).filter(Boolean);
}

function collectChecked(containerId) {
  return Array.from(document.querySelectorAll("#" + containerId + " input:checked")).map((i) => i.value);
}

async function analyze() {
  const questions = collectQuestions();
  const modes = collectChecked("lensChecks");
  const oversight = collectChecked("oversightChecks");
  if (!modes.length) {
    showNotice("Select at least one lens: Procedural, System or Code.", "warn");
    return;
  }
  if (!S.status || !S.status.evidence_count) {
    showNotice("No evidence ingested yet. Add sources on the Intake tab and click Ingest.", "warn");
    return;
  }
  try { localStorage.setItem("sa-questions", JSON.stringify(questions)); } catch (e) { /* ignore */ }
  const title = $("reviewName").value.trim();
  S.sevFilter = "all";
  setProgress("analysis", "run", "Agent 2 · Analysis (" + modes.join(", ") + ")");
  setProgress("report", "wait", "compose · cite · freeze — waiting");
  setProgress("export", "wait", "WPS → Spire → print cascade — waiting");
  await withRequest(async (signal) => {
    const data = await api("/api/analyze", {
      method: "POST",
      body: { questions: questions, modes: modes, oversight: oversight, title: title || undefined },
      signal: signal,
    });
    S.findings = data.findings || [];
    S.runMeta = data;
    renderFindings();
    await refreshStatus();
    setProgress("analysis", "done", S.findings.length + " findings · cascade level " + data.cascade_level);
    setProgress("report", "run", "Agent 3 · Reporting");
    const rep = await api("/api/report", { method: "POST", body: { title: title || undefined }, signal: signal });
    S.report = rep;
    S.views.report = "preview";
    renderReport();
    setProgress("report", "done", "Report v" + rep.version + " composed");
    await refreshStatus();
    showTab("findings");
    return data;
  });
}

function loadSavedQuestion() {
  try {
    const saved = JSON.parse(localStorage.getItem("sa-questions") || "[]");
    if (saved.length) {
      $("questionInput").value = saved.join("\n");
      showNotice("Loaded the last submitted question(s).", "ok");
    } else {
      showNotice("No saved question yet — submit an analysis first.", "warn");
    }
  } catch (e) { showNotice("No saved question could be read.", "warn"); }
}

function bindQuestions() {
  $("analyzeBtn").addEventListener("click", analyze);
  $("loadSavedBtn").addEventListener("click", loadSavedQuestion);
}

/* ---------- progress (U4) ---------- */

function defaultProgress() {
  return {
    intake: { state: "wait", detail: "parse · normalise · cite — waiting" },
    analysis: { state: "wait", detail: "retrieve · reason · verify — waiting" },
    report: { state: "wait", detail: "compose · cite · freeze — waiting" },
    export: { state: "wait", detail: "WPS → Spire → print cascade — waiting" },
  };
}

function setProgress(stage, state, detail) {
  if (!S.progress[stage]) S.progress[stage] = { state: "wait", detail: "" };
  S.progress[stage] = { state: state, detail: detail !== undefined ? detail : S.progress[stage].detail };
  if (state === "run") S.currentStage = stage;
  renderProgress();
}

function resetProgress() {
  S.progress = defaultProgress();
  renderProgress();
}

function renderProgress() {
  const map = { intake: "step-intake", analysis: "step-analysis", report: "step-report", export: "step-export" };
  Object.keys(map).forEach((stage) => {
    const row = $(map[stage]);
    if (!row) return;
    const p = S.progress[stage] || { state: "wait", detail: "waiting" };
    const dot = row.querySelector(".dot");
    dot.className = "dot " + p.state;
    const detail = row.querySelector(".step-detail");
    detail.textContent = p.detail || p.state;
  });
}

function handleProgressEvent(ev) {
  const stage = ev.stage;
  if (stage === "session" && ev.state === "reset") {
    resetProgress();
    return;
  }
  if (!S.progress[stage]) return;
  if (ev.state === "run") {
    if (stage === "intake") {
      ["analysis", "report", "export"].forEach((s) => { S.progress[s] = { state: "wait", detail: S.progress[s].detail }; });
    } else if (stage === "analysis") {
      ["report", "export"].forEach((s) => { S.progress[s] = { state: "wait", detail: S.progress[s].detail }; });
    } else if (stage === "report") {
      S.progress.export = { state: "wait", detail: S.progress.export.detail };
    }
  }
  S.progress[stage] = {
    state: ev.state === "run" ? "run" : (ev.state === "done" ? "done" : "error"),
    detail: ev.detail || ev.state,
  };
  renderProgress();
  if (ev.state === "done" || ev.state === "error") scheduleStatusRefresh();
  if (S.activeTab === "audit" && (ev.state === "done" || ev.state === "error")) refreshAudit();
}

function connectSSE() {
  if (!window.EventSource) return;
  try {
    const es = new EventSource("/api/stream?nonce=" + encodeURIComponent(S.nonce));
    es.addEventListener("progress", (ev) => {
      try { handleProgressEvent(JSON.parse(ev.data)); } catch (e) { /* ignore malformed event */ }
    });
  } catch (e) { /* SSE unavailable — progress still updates from responses */ }
}

function bindProgress() {
  $("cancelBtn").addEventListener("click", () => {
    if (S.abort) S.abort.abort();
  });
}

/* ---------- findings (U5) ---------- */

function sevLabel(sev) {
  const s = String(sev || "low");
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function formatLocator(loc) {
  if (!loc) return "";
  if (typeof loc === "string") return loc;
  const bits = [];
  if (loc.path) {
    let p = String(loc.path);
    if (loc.line_start) {
      p += ":" + loc.line_start + (loc.line_end && loc.line_end !== loc.line_start ? "-" + loc.line_end : "");
    }
    bits.push(p);
  }
  if (loc.page) bits.push("p." + loc.page);
  if (loc.section) bits.push("§" + loc.section);
  if (loc.part) bits.push("part " + loc.part);
  return bits.join(" · ");
}

function findingCard(f) {
  const card = h("div", { class: "finding " + f.severity });
  card.appendChild(h("div", { class: "finding-head" },
    h("span", { class: "sev " + f.severity, text: sevLabel(f.severity) }),
    h("b", { text: f.title || "Untitled finding" }),
    h("span", { class: "chip", text: f.id || "" })
  ));
  const meta = h("div", { class: "finding-meta" });
  if (f.control_ref) meta.appendChild(h("span", { class: "chip", text: "Control " + f.control_ref }));
  meta.appendChild(h("span", { class: "chip", text: "Lens " + String(f.mode || "").toUpperCase() }));
  meta.appendChild(h("span", { class: "chip", text: "Confidence " + String(f.confidence || "low").toUpperCase() }));
  meta.appendChild(h("span", { class: "chip", text: "Source " + (f.source || "rule") }));
  if (f.location) meta.appendChild(h("span", { class: "chip", text: "Location " + f.location }));
  card.appendChild(meta);

  const body = h("div", { class: "finding-body" });
  const evLine = h("p");
  evLine.appendChild(h("span", { class: "label", text: "Evidence: " }));
  (f.evidence || []).forEach((id) => {
    const cite = h("button", { type: "button", class: "cite", text: id });
    cite.addEventListener("click", () => openEvidence([id]));
    evLine.appendChild(cite);
  });
  body.appendChild(evLine);
  body.appendChild(h("p", null, h("span", { class: "label", text: "Rationale: " }), String(f.rationale || "")));
  body.appendChild(h("p", null, h("span", { class: "label", text: "Remediation: " }), String(f.remediation || "")));
  card.appendChild(body);
  return card;
}

function renderFindings() {
  const note = $("findingsNote");
  const filters = $("sevFilters");
  const list = $("findingsList");
  filters.textContent = "";
  list.textContent = "";
  if (!S.findings || !S.findings.length) {
    note.textContent = S.runMeta
      ? "Analysis finished with no verified findings for the selected lens and evidence."
      : "Run an analysis to see verified findings.";
    list.appendChild(h("div", { class: "empty-state", text: "No findings to display yet." }));
    return;
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  S.findings.forEach((f) => { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  const total = S.findings.length;
  const meta = S.runMeta || {};
  const bits = [];
  if (meta.cascade_level) {
    bits.push("Cascade level " + meta.cascade_level + (meta.provider ? " · " + meta.provider : " · rule-based"));
  }
  bits.push(total + " finding" + (total === 1 ? "" : "s"));
  if (meta.notes && meta.notes.length) bits.push(meta.notes.join(" "));
  note.textContent = bits.join(" · ");

  [["all", "All", total], ["critical", "Critical", counts.critical], ["high", "High", counts.high],
   ["medium", "Medium", counts.medium], ["low", "Low", counts.low]].forEach(([key, label, n]) => {
    const btn = h("button", { type: "button", class: "chip-btn" + (S.sevFilter === key ? " on" : ""), text: label + " " + n });
    btn.addEventListener("click", () => { S.sevFilter = key; renderFindings(); });
    filters.appendChild(btn);
  });

  const shown = S.findings.filter((f) => S.sevFilter === "all" || f.severity === S.sevFilter);
  if (!shown.length) {
    list.appendChild(h("div", { class: "empty-state", text: "No findings match this severity filter." }));
    return;
  }
  shown.forEach((f) => list.appendChild(findingCard(f)));
}

function bindFindings() {
  $("drawerCloseBtn").addEventListener("click", () => { $("evidenceDrawer").hidden = true; });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      $("evidenceDrawer").hidden = true;
      if (!$("confirmModal").hidden) closeConfirm(false);
    }
  });
}

async function openEvidence(ids) {
  const drawer = $("evidenceDrawer");
  const content = $("evidenceContent");
  content.textContent = "";
  content.appendChild(h("p", { class: "small", text: "Loading evidence…" }));
  drawer.hidden = false;
  try {
    const data = await api("/api/evidence?ids=" + encodeURIComponent(ids.join(",")));
    content.textContent = "";
    if (!data.evidence || !data.evidence.length) {
      content.appendChild(h("p", { class: "small", text: "No evidence found for: " + ids.join(", ") }));
      return;
    }
    data.evidence.forEach((rec) => {
      const card = h("div", { class: "ev-card" });
      card.appendChild(h("div", { class: "ev-meta", text: rec.id + " · " + (rec.source_label || rec.source_id || "") + " · " + formatLocator(rec.locator) }));
      card.appendChild(h("div", { class: "ev-meta", text: "hash " + (rec.hash || "") }));
      card.appendChild(h("pre", { text: rec.text || "" }));
      content.appendChild(card);
    });
  } catch (err) {
    content.textContent = "Could not load evidence: " + err.message;
  }
}

/* ---------- report (U6) ---------- */

function updateReportTabs() {
  document.querySelectorAll("#reportTabs .seg-btn").forEach((btn) => {
    btn.classList.toggle("on", btn.dataset.view === S.views.report);
  });
}

function renderReport() {
  const has = !!(S.report && S.report.filename);
  const titleInput = $("reportTitleInput");
  if (has) {
    if (S.reportTitleSynced !== S.report.filename) {
      titleInput.value = (S.report.report && S.report.report.title) || DEFAULT_REPORT_TITLE;
      S.reportTitleSynced = S.report.filename;
    }
  } else if (!titleInput.value.trim()) {
    titleInput.value = DEFAULT_REPORT_TITLE;
  }
  $("renameReportBtn").disabled = !has || S.busy;
  $("reportEmpty").hidden = has;
  $("reportPreviewWrap").hidden = !has || S.views.report !== "preview";
  $("reportVersionsWrap").hidden = !has || S.views.report !== "versions";
  $("reportVersionChip").textContent = has ? ("v" + S.report.version + " · " + S.report.filename) : "no report yet";
  updateReportTabs();
  if (has && S.views.report === "preview") {
    const src = "/api/reports/" + encodeURIComponent(S.report.filename) + "?nonce=" + encodeURIComponent(S.nonce);
    if ($("reportFrame").getAttribute("src") !== src) $("reportFrame").setAttribute("src", src);
    $("reportFrame").hidden = false;
  }
  if (has) loadVersions();
  else $("versionsList").textContent = "";
}

async function loadVersions() {
  const list = $("versionsList");
  try {
    const data = await api("/api/reports/list");
    list.textContent = "";
    if (!data.versions || !data.versions.length) {
      list.appendChild(h("div", { class: "empty-state", text: "No report versions yet." }));
      return;
    }
    data.versions.forEach((v) => {
      const row = h("div", { class: "row" });
      row.appendChild(h("span", { class: "chip", text: "v" + v.version }));
      row.appendChild(h("span", { class: "grow", text: v.filename }));
      const btn = h("button", { type: "button", class: "btn ghost", text: "Preview" });
      btn.addEventListener("click", () => {
        S.views.report = "preview";
        updateReportTabs();
        $("reportVersionsWrap").hidden = true;
        $("reportPreviewWrap").hidden = false;
        $("reportFrame").setAttribute("src", "/api/reports/" + encodeURIComponent(v.filename) + "?nonce=" + encodeURIComponent(S.nonce));
        $("reportVersionChip").textContent = "v" + v.version + " · " + v.filename + " (viewing)";
      });
      row.appendChild(btn);
      list.appendChild(row);
    });
  } catch (err) {
    list.textContent = "Could not load versions: " + err.message;
  }
}

function desiredReportTitle() {
  return ($("reportTitleInput").value || "").trim() || DEFAULT_REPORT_TITLE;
}

function currentReportTitle() {
  return (S.report && S.report.report && S.report.report.title) || "";
}

/* If the title field differs from the composed report, rebuild a new report version with it. */
async function syncReportTitle(signal) {
  const desired = desiredReportTitle();
  if (!S.report || desired === currentReportTitle()) return false;
  const rep = await api("/api/report", { method: "POST", body: { title: desired }, signal: signal });
  S.report = rep;
  S.views.report = "preview";
  renderReport();
  $("reviewName").value = desired;
  setProgress("report", "done", "Report v" + rep.version + " composed — \u201c" + desired + "\u201d");
  showNotice("Report title updated to \u201c" + desired + "\u201d (v" + rep.version + ").", "ok");
  return true;
}

async function renameReport() {
  if (!S.report) {
    showNotice("No report yet. Run Analyse first — Agent 3 composes the report automatically.", "warn");
    return;
  }
  const desired = desiredReportTitle();
  if (desired === currentReportTitle()) {
    showNotice("The report title is already \u201c" + desired + "\u201d.", "ok");
    return;
  }
  await withRequest(async (signal) => {
    setProgress("report", "run", "Agent 3 · Renaming report");
    const rep = await api("/api/report", { method: "POST", body: { title: desired }, signal: signal });
    S.report = rep;
    S.views.report = "preview";
    renderReport();
    $("reviewName").value = desired;
    setProgress("report", "done", "Report v" + rep.version + " composed — \u201c" + desired + "\u201d");
    await refreshStatus();
    showNotice("Report renamed to \u201c" + desired + "\u201d (v" + rep.version + "). Earlier versions are unchanged.", "ok");
    return rep;
  });
}

async function exportReport(fmt) {
  if (!S.report) {
    showNotice("No report yet. Run Analyse first — Agent 3 composes the report automatically.", "warn");
    return;
  }
  const engine = $("engineSelect").value;
  const note = $("exportNote");
  note.hidden = true;
  await withRequest(async (signal) => {
    // Any unapplied title change is composed as a new report version before exporting.
    await syncReportTitle(signal);
    setProgress("export", "run", "Export · " + fmt.toUpperCase() + " (engine " + engine + ")");
    const res = await api("/api/export", { method: "POST", body: { format: fmt, engine: engine }, signal: signal });
    handleExportResult(res, note);
    await refreshStatus();
    return res;
  });
}

function handleExportResult(res, note) {
  const engineText = res.engine_used + (res.fell_back ? " (fell back)" : "");
  let message = "";
  if (res.format === "docx") {
    if (res.download_url) downloadUrl(res.download_url, res.filename);
    message = "DOCX exported via " + engineText + " — download started (" + res.filename + ").";
  } else if (res.needs_print) {
    message = (res.fell_back ? "PDF engine fell back to browser print-to-PDF" : "PDF via browser print-to-PDF") + " — print dialog opening for " + res.filename + ". Choose \"Save as PDF\".";
    printHtmlFile(res.filename);
  } else {
    if (res.download_url) downloadUrl(res.download_url, res.filename);
    message = "PDF exported via " + engineText + " — download started (" + res.filename + ").";
  }
  if (note) {
    note.textContent = message;
    note.hidden = false;
  }
  return message;
}

async function downloadUrl(url, filename) {
  try {
    const blob = await withWaiting(async () => {
      const res = await fetch(url, { headers: { "X-SA-Nonce": S.nonce } });
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.blob();
    });
    triggerDownload(blob, filename);
  } catch (err) {
    showNotice("Download failed: " + err.message, "bad");
  }
}

function triggerDownload(blob, filename) {
  const a = document.createElement("a");
  const objectUrl = URL.createObjectURL(blob);
  a.href = objectUrl;
  a.download = filename || "download";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 5000);
}

function printHtmlFile(filename) {
  const frame = $("printFrame");
  frame.hidden = false;
  frame.onload = () => {
    try {
      frame.contentWindow.focus();
      frame.contentWindow.print();
    } catch (err) {
      showNotice("Could not open the print dialog automatically — press Print on the Report tab or download the file.", "warn");
    }
    setTimeout(() => { frame.hidden = true; frame.onload = null; }, 2000);
  };
  frame.setAttribute("src", "/api/download?file=" + encodeURIComponent(filename) + "&inline=1&nonce=" + encodeURIComponent(S.nonce));
}

async function newReportVersion() {
  if (!S.status || !S.status.analysis_done) {
    showNotice("Run an analysis before composing a report version.", "warn");
    return;
  }
  const title = ($("reportTitleInput").value || "").trim() || $("reviewName").value.trim() || DEFAULT_REPORT_TITLE;
  await withRequest(async (signal) => {
    setProgress("report", "run", "Agent 3 · Reporting");
    const rep = await api("/api/report", { method: "POST", body: { title: title }, signal: signal });
    S.report = rep;
    S.views.report = "preview";
    renderReport();
    $("reportFrame").setAttribute("src", "/api/reports/" + encodeURIComponent(rep.filename) + "?nonce=" + encodeURIComponent(S.nonce));
    await refreshStatus();
    showNotice("Report v" + rep.version + " composed — earlier versions are unchanged.", "ok");
    return rep;
  });
}

function bindReport() {
  document.querySelectorAll("#reportTabs .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      S.views.report = btn.dataset.view;
      renderReport();
    });
  });
  $("renameReportBtn").addEventListener("click", renameReport);
  $("reportTitleInput").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      renameReport();
    }
  });
  $("exportPdfBtn").addEventListener("click", () => exportReport("pdf"));
  $("exportDocxBtn").addEventListener("click", () => exportReport("docx"));
  $("newVersionBtn").addEventListener("click", newReportVersion);
  $("printBtn").addEventListener("click", async () => {
    if (!S.report) {
      showNotice("No report to print yet.", "warn");
      return;
    }
    if (desiredReportTitle() !== currentReportTitle()) {
      await withRequest(async (signal) => {
        await syncReportTitle(signal);
        return S.report;
      });
      if (!S.report || desiredReportTitle() !== currentReportTitle()) return;
    }
    try {
      const frame = $("reportFrame");
      frame.contentWindow.focus();
      frame.contentWindow.print();
    } catch (err) {
      showNotice("Could not open the print dialog — open the report preview and use the browser print function.", "warn");
    }
  });
  $("exportNote").hidden = true;
}

/* ---------- session & secrets (U7) ---------- */

let confirmResolver = null;

function confirmDialog(opts) {
  return new Promise((resolve) => {
    confirmResolver = resolve;
    $("confirmTitle").textContent = opts.title || "Confirm";
    $("confirmMsg").textContent = opts.message || "";
    const okBtn = $("confirmOkBtn");
    okBtn.textContent = opts.confirmLabel || "Confirm";
    okBtn.className = "btn " + (opts.danger === false ? "primary" : "danger");
    const wrap = $("confirmInputWrap");
    const input = $("confirmInput");
    input.value = "";
    if (opts.requireText) {
      wrap.hidden = false;
      okBtn.disabled = true;
    } else {
      wrap.hidden = true;
      okBtn.disabled = false;
    }
    $("confirmModal").hidden = false;
    setTimeout(() => { try { (opts.requireText ? input : okBtn).focus(); } catch (e) { /* ignore */ } }, 30);
  });
}

function closeConfirm(result) {
  $("confirmModal").hidden = true;
  const resolver = confirmResolver;
  confirmResolver = null;
  if (resolver) resolver(result);
}

function bindConfirm() {
  $("confirmOkBtn").addEventListener("click", () => closeConfirm(true));
  $("confirmCancelBtn").addEventListener("click", () => closeConfirm(false));
  $("confirmXBtn").addEventListener("click", () => closeConfirm(false));
  $("confirmModal").addEventListener("click", (ev) => { if (ev.target === $("confirmModal")) closeConfirm(false); });
  $("confirmInput").addEventListener("input", () => {
    if ($("confirmInputWrap").hidden) return;
    $("confirmOkBtn").disabled = $("confirmInput").value.trim() !== "RESET";
  });
  $("confirmInput").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !$("confirmOkBtn").disabled) closeConfirm(true);
  });
}

async function wipeKeyNow() {
  const ok = await confirmDialog({
    title: "Wipe API key now",
    message: "Zeroise the key buffer in RAM and remove any wrapped key copy. The reasoning cascade drops to offline (level 3) until you re-enter a key or choose a local endpoint.",
    confirmLabel: "Wipe key",
  });
  if (!ok) return;
  try {
    await withWaiting(() => api("/api/session/wipe", { method: "POST", body: { confirm: true } }));
    await clearClipboardIfKey();
    S.keyHash = null;
    await refreshStatus();
    showNotice("API key wiped from memory.", "ok");
  } catch (err) {
    showNotice(err.message, "bad");
  }
}

async function shredTempFiles() {
  const ok = await confirmDialog({
    title: "Shred temporary files",
    message: "Overwrite uploaded files and scratch copies with random bytes and delete them. Evidence already indexed stays in the evidence store.",
    confirmLabel: "Shred temp files",
  });
  if (!ok) return;
  try {
    const res = await withWaiting(() => api("/api/session/shred", { method: "POST", body: { confirm: true } }));
    await refreshStatus();
    showNotice("Shredded " + res.files_shredded + " temporary file(s)" + (res.wrapped_key_removed ? " and removed the wrapped key copy" : "") + ".", "ok");
  } catch (err) {
    showNotice(err.message, "bad");
  }
}

async function totalReset() {
  const ok = await confirmDialog({
    title: "Total reset",
    message: "This wipes the key, shreds uploads, reports and exports, clears the evidence store and audit log (the reset is recorded as the final entry), and restarts the secret gate from scratch.",
    confirmLabel: "Total reset",
    requireText: "RESET",
  });
  if (!ok) return;
  try {
    await withWaiting(() => api("/api/session/reset", { method: "POST", body: { confirm: "RESET" } }));
    await clearClipboardIfKey();
    S.keyHash = null;
    resetClientState();
    await refreshStatus();
    showNotice("Total reset complete — secret gate restarted.", "ok");
    openGateModal(true);
  } catch (err) {
    showNotice(err.message, "bad");
  }
}

function resetClientState() {
  S.sources = [];
  S.manifest = null;
  S.findings = [];
  S.runMeta = null;
  S.report = null;
  S.reportTitleSynced = null;
  S.sevFilter = "all";
  S.views.report = "preview";
  S.auditRecords = [];
  $("reportTitleInput").value = DEFAULT_REPORT_TITLE;
  resetProgress();
  renderSources();
  $("intakeResultCard").hidden = true;
  $("intakeResult").textContent = "";
  renderFindings();
  renderReport();
  $("reportFrame").removeAttribute("src");
  $("exportNote").hidden = true;
  renderAudit([]);
  $("auditVerifyResult").textContent = "";
  $("questionInput").value = "";
}

function bindSession() {
  $("wipeBtn").addEventListener("click", wipeKeyNow);
  $("shredBtn").addEventListener("click", shredTempFiles);
  $("totalResetBtn").addEventListener("click", totalReset);
}

/* ---------- audit log (U8) ---------- */

function formatAuditDetail(rec) {
  const d = rec.detail || {};
  if (!d || !Object.keys(d).length) return "";
  if (rec.action === "tool_acl") return (d.agent || "") + " → " + (d.tool || "") + (d.allowed === false ? " (denied)" : "");
  if (rec.action === "tool_call") return (d.tool || "") + (d.error ? " · " + d.error : "");
  if (rec.action === "secret_gate") {
    return [d.choice, d.provider, d.tier ? "tier " + d.tier : "", d.key_fingerprint || d.endpoint || d.result || ""].filter(Boolean).join(" · ");
  }
  if (rec.action && rec.action.indexOf("export_") === 0) {
    return [d.format, "engine " + (d.engine_used || "—"), d.fell_back ? "fell back" : "no fallback", d.filename || ""].filter(Boolean).join(" · ");
  }
  if (rec.action === "source_ingested") return [d.source_id, d.type, d.evidence + " chunks"].join(" · ");
  if (rec.action === "source_skipped") return [d.source_id, d.reason || ""].join(" · ");
  if (rec.action === "verify_failed") return ["attempt " + d.attempt, (d.errors || []).join("; ")].join(" · ");
  if (rec.action === "lens_complete") return [d.mode, "level " + d.level, d.findings + " findings"].join(" · ");
  if (rec.action === "analyze_complete") return [d.findings + " findings", "cascade level " + d.cascade_level, d.provider || "rule-based"].join(" · ");
  const text = JSON.stringify(d);
  return text.length > 150 ? text.slice(0, 149) + "…" : text;
}

function renderAudit(records) {
  const list = $("auditList");
  list.textContent = "";
  if (!records || !records.length) {
    list.appendChild(h("div", { class: "empty-state", text: "No audit records for this filter." }));
    return;
  }
  records.slice().reverse().slice(0, 400).forEach((rec) => {
    const when = String(rec.at || "").slice(11, 19) || "—";
    const detail = formatAuditDetail(rec);
    const row = h("div", { class: "row audit-row" },
      h("span", { class: "when", text: when }),
      h("span", { class: "chip stage", text: rec.stage || "" }),
      h("div", { class: "grow" },
        h("span", { class: "action", text: (rec.actor ? rec.actor + " · " : "") + (rec.action || "") }),
        detail ? h("div", { class: "detail", text: detail }) : null
      ),
      h("span", { class: "outcome " + (rec.outcome || "ok"), text: rec.outcome || "ok" })
    );
    list.appendChild(row);
  });
}

async function refreshAudit() {
  try {
    const query = S.auditStage !== "all" ? "?stage=" + encodeURIComponent(S.auditStage) : "";
    const data = await api("/api/audit" + query);
    S.auditRecords = data.records || [];
    renderAudit(S.auditRecords);
    const v = data.verify || {};
    const el = $("auditVerifyResult");
    el.textContent = v.ok
      ? ("Chain intact · " + v.records + " record" + (v.records === 1 ? "" : "s"))
      : ("Tampering detected at seq " + v.broken_at);
    el.style.color = v.ok ? "var(--ok-ink)" : "var(--bad)";
  } catch (err) {
    showNotice("Could not load the audit log: " + err.message, "bad");
  }
}

function buildAuditHtml(records) {
  const rows = records.map((r) => (
    "<tr><td>" + esc(r.seq) + "</td><td>" + esc(r.at) + "</td><td>" + esc(r.stage) + "</td><td>" +
    esc(r.actor) + "</td><td>" + esc(r.action) + "</td><td>" + esc(JSON.stringify(r.detail || {})) + "</td><td>" +
    esc(r.outcome) + "</td><td class=\"mono\">" + esc(String(r.hash || "").slice(0, 28)) + "…</td></tr>"
  )).join("");
  const css = [
    "body{font-family:system-ui,-apple-system,'Segoe UI','Noto Sans','PingFang SC','Microsoft YaHei',sans-serif;color:#3A2A26;background:#FAF3EF;margin:0;padding:28px 32px;font-size:12px}",
    "h1{font-size:20px;color:#6B2A1E;margin:0 0 4px}",
    "p.meta{color:#8E756C;margin:0 0 14px}",
    "table{width:100%;border-collapse:collapse;font-size:10.5px}",
    "th,td{border:1px solid #E8D8D0;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}",
    "th{background:#F3E5DE;color:#6B2A1E}",
    "tbody tr:nth-child(even){background:#FDF8F5}",
    ".mono{font-family:ui-monospace,Consolas,monospace;font-size:9px;color:#8E756C}",
    "@media print{body{background:#fff;padding:0}tr{break-inside:avoid}@page{size:A4 landscape;margin:12mm}}",
  ].join("");
  return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>SAnalyzer Audit Log</title><style>" + css +
    "</style></head><body><h1>SAnalyzer — Audit Log</h1><p class=\"meta\">Append-only, hash-chained · " + records.length +
    " records · generated " + esc(new Date().toISOString()) + " · secret material is never logged (provider + key fingerprint only)</p>" +
    "<table><thead><tr><th>#</th><th>UTC time</th><th>Stage</th><th>Actor</th><th>Action</th><th>Detail</th><th>Outcome</th><th>Hash</th></tr></thead><tbody>" +
    rows + "</tbody></table></body></html>";
}

async function auditSavePdf() {
  const engine = $("engineSelect").value || "auto";
  let records;
  try {
    const data = await api("/api/audit");
    records = data.records || [];
  } catch (err) {
    showNotice(err.message, "bad");
    return;
  }
  const html = buildAuditHtml(records);
  await withRequest(async (signal) => {
    setProgress("export", "run", "Export · audit log PDF");
    const res = await api("/api/export", { method: "POST", body: { format: "pdf", engine: engine, html: html, name: "sanalyzer-audit-log" }, signal: signal });
    const message = handleExportResult(res, null);
    showNotice("Audit log: " + message, "ok");
    await refreshStatus();
    return res;
  });
}

function bindAudit() {
  document.querySelectorAll("#auditFilters .chip-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#auditFilters .chip-btn").forEach((b) => b.classList.remove("on"));
      btn.classList.add("on");
      S.auditStage = btn.dataset.stage;
      refreshAudit();
    });
  });
  $("auditPdfBtn").addEventListener("click", auditSavePdf);
  $("auditJsonlBtn").addEventListener("click", () => downloadUrl("/api/audit?format=jsonl", "sanalyzer-audit.jsonl"));
  $("auditRefreshBtn").addEventListener("click", refreshAudit);
  $("auditVerifyBtn").addEventListener("click", async () => {
    try {
      const v = await withWaiting(() => api("/api/audit/verify"));
      const el = $("auditVerifyResult");
      el.textContent = v.ok ? ("Chain verified · " + v.records + " record" + (v.records === 1 ? "" : "s") + " intact") : ("Tampering detected at seq " + v.broken_at);
      el.style.color = v.ok ? "var(--ok-ink)" : "var(--bad)";
    } catch (err) {
      showNotice(err.message, "bad");
    }
  });
}

/* ---------- boot ---------- */

async function init() {
  initTheme();
  S.progress = defaultProgress();
  renderProgress();
  bindTabs();
  bindGate();
  bindIntake();
  bindQuestions();
  bindProgress();
  bindFindings();
  bindReport();
  bindConfirm();
  bindSession();
  bindAudit();
  updateBusyUi();

  try {
    const savedName = localStorage.getItem("sa-review-name");
    if (savedName) $("reviewName").value = savedName;
  } catch (e) { /* ignore */ }

  if (!S.nonce) {
    showNotice("Missing session nonce. Start SAnalyzer with run.bat and open the URL printed in the console (it contains ?nonce=…).", "bad");
    showTab("intake");
    openGateModal(true);
    return;
  }

  connectSSE();
  try {
    await refreshStatus();
    if (S.status && S.status.report_version) await hydrateReport();
  } catch (err) {
    showNotice(err.message, "bad");
  }
  showTab("intake");
  openGateModal(true);
}

document.addEventListener("DOMContentLoaded", init);
