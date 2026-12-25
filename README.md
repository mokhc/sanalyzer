# SAnalyzer — Harnessed Multi-Agent Security Analysis System

A local-first, web-based, three-agent **harnessed** security review system. It ingests user-supplied
references (URLs, PDF, DOCX, TXT, MD, or a local code directory), answers questions about them, and
produces an evidence-cited security report for one or more lenses:

- **Procedural** — is the process sound? (policy / procedure / control coverage)
- **System** — is the design sound? (architecture, trust boundaries, data flows)
- **Code** — is the implementation sound? (source-level flaws cited as `path:line`)

Every capability call goes through a local **Model Context Protocol (MCP)** server over stdio. A global
**outer harness** governs context budgets, tool access, constraints, verification and correction for three
specialised agents (Intake & Evidence, Analysis, Reporting). The app runs fully offline with a deterministic
rule-based analyser (cascade level 3), or with a hosted API key (level 1) or a local keyless endpoint (level 2).

- **Runtime:** Python 3 standard library only (no `pip install` required); vanilla ES2020 front end; no CDN, no telemetry.
- **Secrets:** volatile by default — API key lives in locked RAM only, wiped on close, re-prompted on reload.
- **Output:** on-screen report, print-to-PDF, DOCX via a pure-Python OOXML writer, and hash-chained audit log export.

---

## Table of Contents

1. [Requirements](#1-requirements)
2. [Install & Setup](#2-install--setup)
3. [Run the Program](#3-run-the-program)
4. [Stop the Program](#4-stop-the-program)
5. [Uninstall](#5-uninstall)
6. [Using the UI](#6-using-the-ui)
7. [Configuration](#7-configuration)
8. [Implementation Plan](#8-implementation-plan)
9. [Project Structure](#9-project-structure)
10. [Testing & Verification](#10-testing--verification)
11. [Troubleshooting](#11-troubleshooting)
12. [MIT License](#12-mit-license)
13. [Disclaimer](#13-disclaimer)

---

## 1. Requirements

| Item | Requirement | Notes |
|---|---|---|
| Operating system | Windows 10/11 (primary) | `run.bat` is Windows-only; a per-user Windows installer is provided (§2.5). The Python core is standard-library and portable; DPAPI / `VirtualLock` are Windows-only and degrade to no-ops elsewhere. |
| Python | 3.7 or newer (3.11 recommended) | Verified on Python 3.7.8 and 3.11.5. `run.bat` auto-detects `py -3` or `python`. |
| Browser | Any current Chromium / Firefox / Edge | The app shell is plain HTML/CSS/JS (ES2020). |
| Network | Not required for offline mode | Needed only to fetch declared URLs and to call a hosted model provider. |
| Disk | < 5 MB for the project (installer ≈ 2.2 MB) | A `.venv/` folder (optional) and `./data/` working directory are created at runtime. |

**Optional components** (the app degrades gracefully when absent):

| Component | Purpose | Link |
|---|---|---|
| [WPS Office](https://www.wps.cn/) + [pyWPSrpc](https://github.com/timxx/pyWPSrpc) | Tier-1 PDF export engine (auto-detected) | WPS licence |
| [Spire.Doc](https://www.e-iceblue.com/) (E-iceblue · 亿冰软件; `spire.doc`, Spire.Doc / Spire.PDF suite) | Tier-2 PDF / DOCX escalation | Commercial, free-edition caps |
| [Xinference](https://github.com/xorbitsai/inference) · [LMDeploy](https://github.com/InternLM/lmdeploy) | Cascade level 2: keyless local inference on an OpenAI-compatible loopback endpoint | Open source |
| [Model Context Protocol](https://modelcontextprotocol.io/) | Specification implemented by `mcp/server.py` over stdio | Open specification |
| [DeepSeek](https://platform.deepseek.com/) | Default hosted model provider | API key |

No OCR/ML libraries are required. PDF intake uses a built-in standard-library text-layer extractor.

---

## 2. Install & Setup

SAnalyzer is a zero-dependency, portable folder — there is nothing to compile and no packages to fetch.

### 2.1 Get the files

Copy or clone this project folder to a location the operator can write to, for example:

```
C:\Tools\SAnalyzer\
```

The folder must remain writable: `./data/` (uploads, reports, exports, evidence, audit log) and an optional
`./.venv/` are created next to `server.py`.

### 2.2 Check Python

Open **Command Prompt** or **PowerShell** and confirm a supported interpreter exists:

```powershell
py -3 --version
# or
python --version
```

Expected: `Python 3.7.x` or newer. If neither command works, install Python 3 from
[python.org](https://www.python.org/downloads/) (tick *Add python.exe to PATH*).

### 2.3 First launch (recommended path)

Double-click **`run.bat`**. It will:

1. Locate `py -3` (preferred) or `python`, and exit with an actionable message if Python 3.7+ is missing.
2. Reuse `.venv\Scripts\python.exe` if present; otherwise create `.venv` with the built-in `venv` module
   (no network access, no `pip install`).
3. Pick a free loopback port and generate a per-launch nonce.
4. Start `server.py --port PORT --nonce NONCE --open` and open the default browser at
   `http://127.0.0.1:PORT/?nonce=NONCE`.

> The **session URL contains the per-launch nonce**. Always use the URL printed in the console (or opened
> automatically). Opening a bare `http://127.0.0.1:PORT/` without `?nonce=` shows a notice and every API
> call is refused with HTTP 403.

### 2.4 Manual setup (without `run.bat`)

```powershell
cd C:\Tools\SAnalyzer
py -3 server.py --open
```

`server.py` picks a free port and a random nonce when `--port` / `--nonce` are omitted, prints the session
URL, and opens the browser. To pin both:

```powershell
$nonce = py -3 -c "import secrets;print(secrets.token_urlsafe(24))"
py -3 server.py --port 8765 --nonce $nonce --open
```

### 2.5 Install with the Windows installer (recommended)

The prebuilt installer lives at [`dist/SAnalyzer-Setup-1.0.0.exe`](dist/SAnalyzer-Setup-1.0.0.exe) in this
repository (source and build steps in [`installer/`](installer)):

1. Double-click **`SAnalyzer-Setup-1.0.0.exe`**.
2. Accept the MIT licence and choose a destination — the default is a **per-user install** at
   `%LOCALAPPDATA%\Programs\SAnalyzer` and needs **no administrator rights**. (Choosing "Install for all
   users" installs to `C:\Program Files\SAnalyzer` instead.)
3. The installer creates **Start Menu → SAnalyzer** (plus a README shortcut and an Uninstall entry) and an
   optional desktop shortcut, registers SAnalyzer in **Settings → Apps → Installed apps**, and can launch it
   immediately when setup finishes.
4. Launch it any time from the Start Menu or desktop shortcut — the shortcut runs the installed `run.bat`,
   which starts the loopback server and opens the browser at the session URL (§3).

Notes:

- **Python 3.7+ is still required** — the installer is a thin package over your existing Python 3
  interpreter and does not bundle one. Setup checks for `py -3` / `python` and warns (without blocking) if
  none is found.
- **Unsigned build:** no code-signing certificate is bundled, so Windows SmartScreen may show
  "Windows protected your PC" — choose *More info → Run anyway* after checking the file hash.
- **Silent install / uninstall** (scripted deployment):

  ```powershell
  .\SAnalyzer-Setup-1.0.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
  & "$env:LOCALAPPDATA\Programs\SAnalyzer\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
  ```

- The installed app behaves exactly like the portable copy; its working data (`./data`) and optional
  `.venv` live inside the install folder and are removed by the uninstaller (§5).

### 2.6 Optional setup

- **Cascade level 1 (hosted key):** nothing to install — enter the key in the Secret gate at launch. The key
  is held in RAM only and is never written to disk in plaintext.
- **Cascade level 2 (local keyless endpoint):** start an OpenAI-compatible server on loopback, e.g.
  [Xinference](https://github.com/xorbitsai/inference) (default port `9997`) or
  [LMDeploy](https://github.com/InternLM/lmdeploy) (start `api_server` on a probed port, e.g.
  `--server-port 8000`). SAnalyzer probes `127.0.0.1:{8000,8001,8080,9997,30000}/v1`
  automatically, or set `SA_LOCAL_ENDPOINT` for any other port (see §7).
- **Cascade level 3 (fully offline):** nothing to install — choose **Skip (offline)** in the Secret gate.
- **PDF export engines (optional):** install WPS Office and `pyWPSrpc`, or Spire.Doc (`spire.doc`). When neither
  is available, PDF export falls back to the browser print-to-PDF view (`@media print`), and DOCX always
  uses the built-in pure-Python OOXML writer.

### 2.7 Verify the installation

```powershell
py -3 tests\test_sanalyzer.py
```

Expected: `Ran 20 tests ... OK`. The suite covers the loopback guard, SSRF blocking, path confinement,
secret wipe/shred, audit tamper detection, PDF/DOCX parsing, MCP tool confinement, citation verification,
level-3 determinism, export cascade, the offline end-to-end pipeline, and total reset.

### 2.8 Build the installer from source (developers)

```powershell
# one-time: install the Inno Setup 6 compiler
winget install JRSoftware.InnoSetup

# from the project root — stages the payload and compiles the setup EXE
py -3 installer\build_installer.py
# optional: py -3 installer\build_installer.py --version 1.0.0 --keep-stage
```

`installer\build_installer.py` (Python standard library only) copies the runtime files (`server.py`,
`run.bat`, `webcontent/`, `harness/`, `mcp/`, `providers/`, `security/`, `export/`, `checklists/`, `tests/`,
`README.md`, `LICENSE`) into `dist\stage`, excluding `data/`, `.venv/` and `__pycache__`, then runs
`ISCC.exe installer\SAnalyzer.iss`. Output: **`dist\SAnalyzer-Setup-1.0.0.exe`** (LZMA2-compressed,
per-user install, Start Menu/desktop shortcuts, uninstaller registered in Settings → Apps).

| File | Purpose |
|---|---|
| [`installer/SAnalyzer.iss`](installer/SAnalyzer.iss) | Inno Setup 6 script (files, shortcuts, uninstall cleanup, Python 3.7+ check, version metadata) |
| [`installer/build_installer.py`](installer/build_installer.py) | Staging + ISCC invocation (stdlib only) |
| [`installer/make_icon.py`](installer/make_icon.py) | Regenerates `sanalyzer.ico` (build-time only; needs Pillow) |
| [`installer/sanalyzer.ico`](installer/sanalyzer.ico) | Multi-size app/setup icon (brownish-red shield) |

---

## 3. Run the Program

### 3.1 Normal start

| Method | Command | Result |
|---|---|---|
| Installed app | Start Menu / desktop shortcut **SAnalyzer** (or `%LOCALAPPDATA%\Programs\SAnalyzer\run.bat`) | Same as `run.bat`, from the installed folder |
| Launcher (Windows) | double-click `run.bat` | Picks free port + nonce, starts server, opens browser at the nonce URL |
| PowerShell | `py -3 server.py --open` | Same behaviour from the console |
| Fixed port | `py -3 server.py --port 8765 --nonce <nonce> --open` | URL is printed for copying |
| No browser | `py -3 server.py --port 8765 --nonce <nonce> --no-browser` | Print the URL and open it manually |

Server flags:

| Flag | Default | Meaning |
|---|---|---|
| `--port N` | `0` (free port) | Loopback port (`127.0.0.1` only; never binds externally) |
| `--nonce VALUE` | random `token_urlsafe(24)` | Per-launch API nonce embedded in the session URL |
| `--open` | off | Open the default browser once the server is listening |
| `--no-browser` | off | Never open a browser |
| `--data-dir PATH` | `./data` (or `SA_DATA_DIR`) | Working directory for evidence, reports, exports, audit log |

### 3.2 At launch

1. The server spawns `mcp/server.py` as a stdio subprocess and exposes the 13 MCP tools.
2. The browser opens `http://127.0.0.1:PORT/?nonce=NONCE`.
3. The **Secret gate** modal opens automatically. Choose one of:
   - a provider from the dropdown (DeepSeek default; GLM, Kimi, Qwen, Qianfan, MiniMax, OpenAI, Anthropic,
     Gemini) and paste an API key;
   - **Use local endpoint** to probe a keyless loopback endpoint (cascade level 2);
   - **Skip (offline)** for the deterministic rule-based analyser (cascade level 3).
4. The app lands on the **Intake** tab. All eight processes are persistent tabs:
   `Secret gate · Intake · Questions & lens · Progress · Findings · Report · Session & secrets · Audit log`.

### 3.3 Typical run

1. **Intake** — add URLs, drop PDF/DOCX/TXT/MD files, and/or add a local code-directory path; optionally
   set the *Review name* used on the report cover; click **Ingest**.
2. **Questions & lens** — enter one question per line, choose oversight focus hints, tick Procedural /
   System / Code, click **Analyse**. Findings stream into the **Progress** tab and appear on **Findings**
   (severity filter, evidence drawer on clicking an `EV-####` chip). The report is composed automatically.
3. **Report** — optionally rename the report in the *Report title* field (default **Untitled security
   review**) and click **Rename report**; an unapplied title change is composed as a new version
   automatically before **Export PDF / DOCX** or **Print**. Review the preview iframe; export **PDF** or
   **DOCX** (choose an engine or leave `auto`); **New version** writes `report_vN` without mutating earlier
   versions.
4. **Session & secrets** — **Wipe key now**, **Shred temp files**, or **Total reset** (typed `RESET`).
5. **Audit log** — filter by stage, **Verify chain**, **Export JSONL**, or **Save as PDF**.

---

## 4. Stop the Program

1. Switch to the console window running `run.bat` / `server.py` and press **Ctrl+C** (or simply close the
   console window gracefully).
2. On shutdown the server runs the wipe-on-close sequence:
   - zeroises the API key buffer in RAM and releases the `VirtualLock`;
   - terminates the MCP subprocess;
   - shreds and purges the per-session `./data` working directory (uploads, reports, exports, evidence,
     audit log) — the `.gitkeep` placeholder is kept.
3. Before stopping you may additionally use **Session & secrets → Wipe key now** or **Total reset** to
   clear credentials and working data explicitly.

> If the process is terminated forcefully (Task Manager *End task*, `Stop-Process`, `taskkill /F`),
> Python's shutdown handler cannot run. The key still disappears with process memory, but `./data` is
> **not** purged automatically — delete the contents of `./data` (keep `.gitkeep`) or run **Total reset**
> before killing. To stop cleanly, always use **Ctrl+C** in the console window or close that console window
> normally.

---

## 5. Uninstall

### 5.1 If you installed with the Windows installer

1. **Stop SAnalyzer** if it is running (Ctrl+C in its console window, §4).
2. **Uninstall** via **Settings → Apps → Installed apps → SAnalyzer → Uninstall**, or
   **Start Menu → SAnalyzer → Uninstall SAnalyzer** (or run
   `%LOCALAPPDATA%\Programs\SAnalyzer\unins000.exe`).
3. The uninstaller removes the program files, Start Menu and desktop shortcuts, the Apps & Features entry,
   and the runtime folders inside the install directory (`data\`, `.venv\`, `__pycache__\`). No
   administrator rights are needed for the default per-user install.

### 5.2 If you run the portable folder / `run.bat`

No installer, service, registry entry, scheduled task or startup item is created, so uninstalling is a
manual cleanup:

1. **Stop the server** as described in §4 and confirm the working data is gone (`./data` contains only
   `.gitkeep`).
2. **Delete the project folder** — this removes the code, `./data`, exports, and the optional `./.venv`.

### 5.3 Either way

1. **Revoke the API key** at the provider's console, if a hosted key was ever used (a best practice even
   though SAnalyzer never stored it).
2. **Clear browser state (optional):** the UI stores only three non-secret keys in `localStorage` for the
   loopback origin: `sa-theme`, `sa-questions`, `sa-review-name`. Clear site data for
   `http://127.0.0.1:PORT` in your browser if desired.
3. **Custom data directory (optional):** if you launched with `--data-dir` or `SA_DATA_DIR` pointing
   elsewhere, delete that folder too.

Nothing is written outside the project/install folder and the uninstall registry entry by default. Any
`secret.dpapi` file would live inside `./data` and is deleted with it (DPAPI persistence is **off** by
default and not exposed in the UI).

---

## 6. Using the UI

| Tab | Screen | What it does |
|---|---|---|
| Secret gate | U1 | Provider dropdown + API key (or local endpoint / offline); key cleared from the input immediately after submit |
| Intake | U2 | URL list, file drop zone (PDF/DOCX/TXT/MD), local code-directory path, Ingest + evidence manifest |
| Questions & lens | U3 | Multi-line questions, oversight checks (procedures, systems, system linkages, procedure flow), lens checkboxes (Procedural / System / Code) |
| Progress | U4 | Per-agent steps (`Agent 1 · Intake & Evidence`, `Agent 2 · Analysis`, `Agent 3 · Reporting`, `Export`) streamed over SSE; Cancel aborts the browser request |
| Findings | U5 | Severity filter chips with counts; finding cards with severity badge, confidence, control ref, citations; evidence drawer shows the cited `EV-####` text |
| Report | U6 | Report title field + **Rename report** (default *Untitled security review*; applied as a new version automatically before export/print), Preview / Versions tabs, export engine picker, Export PDF, Export DOCX, Print, New version |
| Session & secrets | U7 | Key state, cascade level, temp-file count, nonce, Wipe / Shred / Total reset |
| Audit log | U8 | Hash-chained timeline with stage filters, Save as PDF, Export JSONL, Verify chain |

Design conventions: system UI font stack only (works offline), brownish-red light palette and warm dark
theme (`Night mode`, persisted under `localStorage["sa-theme"]`), centred tab bar (wrapping into centred
rows on narrow screens), severity encoded by colour **and** text, destructive actions always ask for
confirmation, and a thin animated waiting bar at the top of the window while any click-triggered request
is in flight.

---

## 7. Configuration

### 7.1 Environment variables

| Variable | Default | Effect |
|---|---|---|
| `SA_DATA_DIR` | `./data` | Working directory when `--data-dir` is not passed |
| `SA_LOCAL_ENDPOINT` | — | Extra/primary OpenAI-compatible loopback endpoint for cascade level 2, e.g. `http://127.0.0.1:8000/v1` |
| `SA_MODEL_<PROVIDER>` | provider default | Override the model name, e.g. `SA_MODEL_DEEPSEEK=deepseek-chat`, `SA_MODEL_OPENAI=gpt-4o-mini`, `SA_MODEL_LOCAL=...` |
| `SA_ALLOW_MOCK` | unset | Set to `1` to whitelist the deterministic `mock` provider for automated tests only |

### 7.2 Harness policy — [`harness/policy.json`](harness/policy.json)

```json
{
  "version": 1,
  "global": {
    "max_steps_per_agent": 600,
    "max_retries": 2,
    "context_token_budget": 32000,
    "require_citation": true,
    "network": { "allow": ["declared_sources_only"], "block_private_ip": true },
    "filesystem": { "read_roots": ["declared"], "read_only": true, "follow_symlinks": false }
  },
  "agents": {
    "intake":     { "tools": ["fetch_url", "parse_document", "walk_dir", "read_file", "chunk", "evidence_store"] },
    "analysis":   { "tools": ["retrieve", "checklist", "pattern_scan", "grep", "trace_taint", "evidence_store.read"] },
    "reporting":  { "tools": ["evidence_store.read", "report_build", "export_pdf_docx"] }
  }
}
```

### 7.3 Providers

| Order | Provider | Dropdown label | Endpoint | Default model |
|---|---|---|---|---|
| 1 | DeepSeek (深度求索) | DeepSeek | `https://api.deepseek.com/v1` | `deepseek-chat` |
| 2 | Zhipu (智谱) | GLM (Zhipu) | `https://open.bigmodel.cn/api/paas/v4` | `glm-4-flash` |
| 3 | Moonshot (月之暗面) | Kimi (Moonshot) | `https://api.moonshot.cn/v1` | `moonshot-v1-8k` |
| 4 | Alibaba (通义千问) | Qwen (DashScope) | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` |
| 5 | Baidu (百度千帆) | Qianfan (Baidu) | `https://qianfan.baidubce.com/v2` | `ernie-4.5-turbo-128k` |
| 6 | MiniMax (稀宇科技) | MiniMax | `https://api.minimax.chat/v1` | `MiniMax-Text-01` |
| 7 | OpenAI | OpenAI | `https://api.openai.com/v1` | `gpt-4o-mini` |
| 8 | Anthropic | Anthropic | `https://api.anthropic.com/v1` | `claude-3-5-sonnet-latest` |
| 9 | Google | Gemini | `https://generativelanguage.googleapis.com/v1beta` | `gemini-2.0-flash` |
| — | Local / none | Local endpoint · keyless / No key · offline (rule-based) | probed loopback `/v1` | first model from `/models` |
| test | Mock (only with `SA_ALLOW_MOCK=1`) | — | in-process | deterministic test findings |

### 7.4 Local API surface

The server binds to `127.0.0.1` only. Requests need the per-launch nonce (`X-SA-Nonce` header, or `?nonce=`
for SSE, report iframes and downloads), a valid `Host` (`127.0.0.1:PORT` / `localhost:PORT`) and, when
present, a same-origin `Origin`.

| Method | Path | Body / Query | Returns |
|---|---|---|---|
| POST | `/api/session/secret` | `{provider, key}` or `{mode:"local"\|"offline"}` | `{ok, tier, status}` |
| GET | `/api/session/status` | — | session + cascade + provider catalog + engine availability |
| POST | `/api/upload` | raw bytes + `X-Filename` (max 25 MB) | `{path, label, size}` |
| POST | `/api/intake` | `{sources:[{type:"url"\|"file"\|"dir", ref, label}]}` | `{evidence_manifest}` |
| POST | `/api/analyze` | `{questions, modes, oversight, title}` | `{findings, cascade_level, provider, lenses, notes}` |
| POST | `/api/report` | `{title?, template?}` | `{report_html, report, version, filename, url}` |
| POST | `/api/export` | `{format:"pdf"\|"docx", engine:"auto"\|"wps"\|"spire"\|"print", html?, name?}` | `{file_path, filename, engine_used, fell_back, needs_print, download_url}` |
| POST | `/api/session/wipe` | `{confirm:true}` | `{ok, status}` |
| POST | `/api/session/shred` | `{confirm:true}` | `{ok, files_shredded}` |
| POST | `/api/session/reset` | `{confirm:"RESET"}` | `{ok, files_shredded, status}` |
| GET | `/api/audit` | `?stage=&since=&format=jsonl` | `{records, verify}` or JSONL download |
| GET | `/api/audit/verify` | — | `{ok, records, broken_at}` |
| GET | `/api/evidence` | `?ids=EV-0001,EV-0002` | `{evidence:[...]}` |
| GET | `/api/reports/list` | — | `{versions:[{version, filename}]}` |
| GET | `/api/report/current` | — | latest composed report `{report_html, report, version, filename, url}` (UI hydration) |
| GET | `/api/reports/<file>` | `?nonce=` | report HTML (CSP: inline styles only, no scripts) |
| GET | `/api/download` | `?file=&nonce=&inline=1` | export / report file download |
| GET | `/api/stream` | `?nonce=` | Server-Sent Events: `{stage, state, detail}` progress |

---

## 8. Implementation Plan

### 8.1 System architecture

```
+--------------------------------------------------------------------------------+
|  PRESENTATION LAYER  (browser · vanilla JS · loopback only)                    |
|  Intake UI · Question box · Mode switch · Progress · Report view · Export      |
+--------------------------------------------------------------------------------+
                |  fetch()  (loopback, nonce header, Origin-checked)
                v
+--------------------------------------------------------------------------------+
|  ORCHESTRATION LAYER  (local process)                                          |
|                                                                                |
|   OUTER HARNESS                                                                |
|   + context budget · tool ACL · constraint gate · verifier · corrector         |
|                                                                                |
|   +------------------+   +------------------+   +------------------+           |
|   | AGENT 1          |   | AGENT 2          |   | AGENT 3          |           |
|   | Intake &         |   | Analysis         |   | Reporting        |           |
|   | Evidence         |   | (Procedural,     |   | (compose,        |           |
|   | (collect/normal.)|   |  System, Code)   |   |  cite, export)   |           |
|   | inner harness    |   | inner harness    |   | inner harness    |           |
|   +--------+---------+   +--------+---------+   +--------+---------+           |
|            |                      |                      |                     |
+------------|----------------------|----------------------|---------------------+
             v                      v                      v
+--------------------------------------------------------------------------------+
|  CAPABILITY LAYER                                                              |
|   MCP CLIENT  --stdio JSON-RPC-->  MCP SERVER (local, spawned subprocess)     |
|   tools: fetch_url · parse_document · walk_dir · read_file · chunk ·           |
|          evidence_store · retrieve · checklist · pattern_scan · grep ·         |
|          trace_taint · report_build · export_pdf_docx                          |
|   PROVIDER ADAPTERS: DeepSeek · GLM · Kimi · Qwen · Qianfan · MiniMax ·        |
|                      OpenAI · Anthropic · Gemini · LOCAL (keyless) · MOCK      |
+--------------------------------------------------------------------------------+
             |                      |                      |
             v                      v                      v
      URL / HTTP sources       PDF·DOCX·HTML·TXT·MD     ./data JSON/JSONL store
```

Design principles enforced by the implementation:

| # | Principle | Enforcement |
|---|---|---|
| P1 | Local-first, privacy-preserving | Loopback-only bind; no telemetry; no external fonts/CDN; custom ports only on `127.0.0.1` |
| P2 | Dependency-free runtime | Vanilla JS front end; Python standard library backend |
| P3 | Nested harness | Outer harness orchestrates; each agent has its own tool subset, step budget and output contract |
| P4 | Evidence or silence | Verifier drops any finding lacking a real `EV-####` citation |
| P5 | Fail-closed | Missing secret, failed check or unverifiable source stops the step instead of guessing |
| P6 | Deterministic fallback | Cascade levels 1 → 2 → 3; level 3 is reproducible and offline |
| P7 | Volatile secrets | Key in locked RAM only; zeroised on wipe/close; re-prompted on reload |
| P8 | No over-engineering | One process, JSON/JSONL storage, no database, no build step |

### 8.2 Component breakdown

| # | Component | Responsibility | Implementation | Technologies |
|---|---|---|---|---|
| C1 | Web UI shell | Single-page interface, theme, navigation, progress | [webcontent/index.html](webcontent/index.html), [app.css](webcontent/app.css), [app.js](webcontent/app.js) | HTML5, CSS custom properties, vanilla JS (ES2020) |
| C2 | Session controller | Round-trips requests, tracks run state, SSE progress, downloads | `webcontent/app.js` | Fetch API, `AbortController`, `EventSource`, nonce headers |
| C3 | Local server | Serves assets, exposes loopback API, spawns MCP, lifecycle hooks | [server.py](server.py) | Python stdlib (`http.server`, `socket`, `json`, `subprocess`, `threading`) |
| C4 | Outer harness | Orchestration, budgets, tool ACL, verify/correct loop, cascade | [harness/outer_harness.py](harness/outer_harness.py), [harness/policy.json](harness/policy.json) | Python stdlib; JSON policy file |
| C5 | Agent 1 — Intake & Evidence | Fetch, walk, parse, normalise, chunk, index URLs/documents/code | [harness/agents/agent1_intake.py](harness/agents/agent1_intake.py) | MCP tools; `html.parser`, `urllib`, `os.walk` |
| C6 | Agent 2 — Analysis | Procedural / System / Code findings, retrieval, verification | [harness/agents/agent2_analysis.py](harness/agents/agent2_analysis.py) + [rule_analyser.py](harness/fallback/rule_analyser.py) | Adapter prompt + deterministic checklist/pattern engine |
| C7 | Agent 3 — Reporting | Compose, cite, version, export | [harness/agents/agent3_reporting.py](harness/agents/agent3_reporting.py), [harness/report_template.py](harness/report_template.py) | HTML template engine, export bridge |
| C8 | MCP server | Expose 13 tools over JSON-RPC 2.0 (stdio) | [mcp/server.py](mcp/server.py), [mcp/tools.py](mcp/tools.py), [mcp/client.py](mcp/client.py), [mcp/parsers.py](mcp/parsers.py), [mcp/patterns.py](mcp/patterns.py) | MCP (Model Context Protocol), stdio transport |
| C9 | Provider adapters | Normalise chat completions across vendors | [providers/base.py](providers/base.py), [providers/adapters.py](providers/adapters.py) | REST over HTTPS (OpenAI-compatible schema, Anthropic Messages, Gemini) |
| C10 | Secret custodian | RAM lock, zeroise, shred, total reset, optional DPAPI wrap | [security/secret_custodian.py](security/secret_custodian.py) | DPAPI (Windows), `VirtualLock`, `ctypes` |
| C11 | Store | Evidence, findings, reports, exports | `mcp/tools.py` evidence store (`data/evidence.jsonl`), `data/reports/report_vN.{html,json}`, `data/exports/` | JSON / JSONL files under `./data` |
| C12 | Export bridge | PDF & DOCX generation with engine cascade | [export/export_bridge.py](export/export_bridge.py), [export/docx_writer.py](export/docx_writer.py) | WPS auto-detect (PDF) + pure-Python OOXML writer (DOCX); Spire.Doc; browser print-to-PDF fallback |
| C13 | Audit logger | Append-only, hash-chained record of every process step | [harness/audit.py](harness/audit.py) | JSONL with SHA-256 hash chain under `./data/audit.jsonl` |
| — | Guards & sanitising | Host/Origin/nonce, CSP, SSRF, path confinement, redaction, injection stripping | [security/loopback_guard.py](security/loopback_guard.py), [security/redaction.py](security/redaction.py) | Standard library only |

### 8.3 The three agents and their contracts

| Agent | Allowed tools | Output contract | Failure mode |
|---|---|---|---|
| **Agent 1 · Intake & Evidence** | `fetch_url`, `parse_document`, `walk_dir`, `read_file`, `chunk`, `evidence_store` | `{evidence:[{id:"EV-0001", source_id, chunk_id, locator, text, hash}]}` + per-source skip reasons | Unparsable/failed source recorded as `skipped` with reason; run continues |
| **Agent 2 · Analysis** | `retrieve`, `checklist`, `pattern_scan`, `grep`, `trace_taint`, `evidence_store.read` | `{findings:[{id:"F-0001", mode, control_ref, title, severity, confidence, evidence:[EV-…], rationale, remediation, source}]}` | Adapter error → level 2 → level 3; invalid model output → correction prompt (≤2 retries) → deterministic rule analyser for that lens |
| **Agent 3 · Reporting** | `evidence_store.read`, `report_build`, `export_pdf_docx` | `{report:{version, generated_at, lens, cascade_level, provider, sections, citations}, html}` | LLM unavailable → template narrative built verbatim from verified finding fields |

**Harness loop (decide → call → observe → answer):** the outer harness checks the tool allow-list before every
MCP call, tracks per-agent step budgets, records `harness · tool_acl` / `tool_call` audit events, verifies the
finding schema + citations, re-prompts on failure, and degrades to the deterministic path. Model-facing
excerpts are stripped of instruction-like passages and credential values (`security/redaction.py`).

### 8.4 MCP tool layer

| Tool | Input | Output | Used by |
|---|---|---|---|
| `fetch_url` | `{url, timeout_s}` | `{status, content_type, body, encoding, final_url, truncated}` | Agent 1 (SSRF-guarded: public http/https only, redirects re-validated, 3 MB cap) |
| `parse_document` | `{path}` or `{bytes (base64), mime, filename}` | `{text, pages[], headings[], format}` | Agent 1 (PDF text layer, DOCX `document.xml`, HTML boilerplate stripping, MD/TXT; 25 MB cap) |
| `walk_dir` | `{root, glob, ignore[], max_bytes}` | `{root, files:[{path, rel, size, ext, lang}], count, truncated}` | Agent 1 (declared roots only; symlinks skipped; 600 files / 512 KB caps) |
| `read_file` | `{path, start_line, end_line}` | `{path, lang, lines:[{n, text}], total_lines}` | Agent 1 (canonicalised, read-only, symlink & escape refusal) |
| `chunk` | `{text, strategy:"paragraph"\|"lines", size, overlap, locator}` | `{chunks:[{chunk_id, locator, text}]}` | Agent 1 |
| `evidence_store` | `{op:"put"\|"get"\|"list", …}` | `{ids, count, ack}` / `{evidence, missing}` / `{evidence, count}` | Agent 1 (put), Agents 2–3 (read) |
| `retrieve` | `{query, top_k}` | `{results:[{id, score, text, locator, source_label}]}` | Agent 2 (deterministic TF–IDF scorer, no external deps) |
| `checklist` | `{mode}` | checklist JSON (`control_ref`, `title`, `question`, `keywords`, `rule_ids`, `severity_model`, …) | Agent 2 |
| `pattern_scan` | `{text, ruleset}` | `{hits:[{rule_id, control_ref, severity, title, match (redacted), span, line, rationale, remediation}]}` | Agent 2 (rulesets: `code`, `secrets`, `injection`, `crypto`, `auth`, `deserialisation`, `errors`, `path`, `deps`, `all`) |
| `grep` | `{pattern, path_glob, max_hits}` | `{hits:[{path, rel, line, text}], count, truncated}` | Agent 2 |
| `trace_taint` | `{source?, sink?, path_glob}` | `{flows:[{path, rel, line, flow[]}], count}` | Agent 2 (heuristic single-file source→sink trace) |
| `report_build` | `{findings, template, questions, lenses, meta}` | `{html, report}` | Agent 3 (`report_template.build_report`) |
| `export_pdf_docx` | `{html, format, engine, name}` | `{file_path, filename, engine_used, fell_back, needs_print}` | Agent 3 (export cascade, §8.7) |

MCP lifecycle methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`;
SAnalyzer control methods: `sa/declare_root`, `sa/clear_roots`, `sa/reset`, `sa/status`. stdout carries
JSON-RPC only; diagnostics go to stderr.

### 8.5 Analysis lenses and checklists

Each lens is a data file under [`checklists/`](checklists), loaded through the MCP `checklist` tool:

| Lens | File | Controls | Review focus | Severity model |
|---|---|---|---|---|
| Procedural | [procedural.json](checklists/procedural.json) | 10 (`PROC-01`…`PROC-10`) | Purpose & scope, roles, preconditions, step completeness, exception path, records, separation of duties, review cadence, regulatory traceability, training | Impact = blast radius; Likelihood = ease of reaching the gap |
| System | [system.json](checklists/system.json) | 12 (`SYS-01`…`SYS-12`) | Trust boundaries, authN, authZ, transit/at-rest protection, validation/encoding, secrets, exposure, logging, resilience, supply chain, privacy | Impact = C/I/A consequence; Likelihood = exposure given the design |
| Code | [code.json](checklists/code.json) | 10 (`CODE-01`…`CODE-10`) | Injection, authN/authZ, hard-coded secrets, crypto misuse, deserialisation, dependencies, error handling, resource safety, path handling, concurrency | Impact = consequence at the cited sink; Likelihood = reachability |

- **Model path:** Agent 2 retrieves excerpts per question + per checklist item, injects redacted/untrusted-marked
  excerpts, demands a JSON findings array with `EV-` citations, verifies schema + citations + control refs
  against the checklist, and re-prompts with the exact validation errors on failure.
- **Deterministic path (level 3):** `rule_analyser` flags checklist items whose expected terms are absent
  from the corpus (citing representative evidence chunks), scans code evidence with the pattern rulesets
  (citing `path:line`), and flags unpinned `requirements.txt` entries. All rule findings carry
  `confidence:"low"` and `source:"rule"`.
- **Presentation of findings:** every finding is validated against the evidence store; the report shows
  `[EV-#### · source · locator]` citations, a findings register table, a redacted evidence appendix, limitations,
  and a severity-grouped remediation roadmap (Immediate / 30 days / 90 days / Backlog).

### 8.6 Offline fallback cascade

```
Level 1  Hosted API key held in RAM          → selected vendor adapter
             | key missing / invalid (401/403) / rate-limited (429 after 1 retry) / unreachable
             v
Level 2  Local keyless endpoint              → OpenAI-compatible at http://127.0.0.1:PORT/v1
         (probed at 8000, 8001, 8080,         (Xinference / LMDeploy) or SA_LOCAL_ENDPOINT
          9997, 30000)
             | endpoint absent / failed / timeout after retries
             v
Level 3  Deterministic rule-based analyser   → checklist absence rules + pattern_scan + template report
         (no network at all)                    (fully offline, reproducible, zero cost)
```

- Cascade degradation is recorded in the audit log (`provider_error`, `fallback_rule`) and explained in the
  response `notes` and the report's *Cascade & verification notes* section.
- HTTP 401/403 → immediate notification + degrade; 429 → single backoff then degrade; timeout → retry up to
  `max_retries` then degrade for that lens; malformed/uncited output → correction prompt then rule analyser.
- Level-3 runs display a banner on the report (*Rule-based analysis (cascade level 3)*) and in the Findings view.

### 8.7 Export engines (cascade)

| Tier | Engine | Format(s) | Used when |
|---|---|---|---|
| 1 | [WPS Office](https://www.wps.cn/) via [pyWPSrpc](https://github.com/timxx/pyWPSrpc) — auto-detected | PDF | Default for PDF when a WPS install + `pyWPSrpc` is available |
| 1 | Pure-Python OOXML writer (`zipfile` + XML templates) — [docx_writer.py](export/docx_writer.py) | DOCX | Default for DOCX; headings, bold runs, bullets, code blocks and bordered tables emitted directly as OOXML, no Office install needed |
| 2 | [Spire.Doc](https://www.e-iceblue.com/) (E-iceblue · 亿冰软件; `spire.doc` package) | PDF · DOCX | Escalation when WPS is unavailable or an explicit `spire` engine is requested |
| 3 | Browser print-to-PDF (`@media print`) + pure-Python writer | PDF · DOCX | Final fallback; the printable HTML is opened in an off-screen iframe and the browser print dialog is triggered |

Every export response records `engine_requested`, `engine_used` and `fell_back`; the audit log stores the
same fields. When `wps` or `spire` is requested explicitly for DOCX, the bridge tries that engine first and
falls back to the OOXML writer. Reports are versioned (`report_v1`, `report_v2`, …) and never mutated in
place (only the `export_engine` field of the JSON record is updated after an export).

### 8.8 Security controls

| Threat | Control |
|---|---|
| Other local processes calling the API | Loopback bind only + per-launch nonce header + `Host`/`Origin` validation (DNS-rebinding defence) |
| Malicious page in the same browser | Strict CSP: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'`; no inline script; no remote origins; `X-Frame-Options: DENY`; `nosniff`; `no-referrer` |
| Key theft from disk | RAM only by default; optional DPAPI wrap (off by default, not exposed in UI); no plaintext persistence; shred on removal |
| Key theft from RAM dumps | `VirtualLock`-pinned `bytearray`, short-lived residency, in-place zeroisation on wipe/close, re-prompt on reload |
| SSRF via a supplied URL | Only `http`/`https`; every resolved address must be globally routable (loopback, RFC1918, link-local, CGNAT, multicast, reserved and IPv6 ULA/link-local blocked); redirect targets re-validated |
| Path traversal via a file/directory | Reads confined to operator-declared roots (plus the session data dir); canonicalised; symlinks and absolute/`..` escapes refused; read-only |
| Uploaded / local files | Uploads capped at 25 MB; parsing size-capped and macro/object-free (parsers never execute content) |
| Proprietary source sent to a cloud provider | Code mode can be pinned to the local endpoint; credential-like values are redacted before any model call or export |
| Prompt injection inside an ingested document | Ingested text is treated as data; instruction-like lines are stripped and secrets redacted before model calls |
| Fabricated findings | Cite-or-silence verifier rejects any finding without a valid evidence ID or checklist control reference; invalid findings are dropped |
| Sensitive data in exports | Evidence appendix uses locator + redacted excerpt only, never raw secrets |
| Audit-log tampering | Append-only JSONL with per-record SHA-256 hash chain; UI offers verify-chain, exposes no write path; reset clears log and records the reset as the final entry |
| Secret leakage into logs | Secret material is never logged — only provider name and a non-reversible SHA-256 fingerprint |
| Clipboard residue | On wipe/total reset the UI compares the clipboard hash with the key hash and clears it only if it holds the key |

### 8.9 Data model

```jsonc
// data/evidence.jsonl — one object per line
{ "id": "EV-0042", "source_id": "SRC-3", "source_label": "vendor-policy.pdf",
  "source_type": "document", "locator": {"page": 7, "section": "4.2"},
  "chunk_id": "C-118", "text": "...", "hash": "sha256:...",
  "ingested_at": "2026-12-18T09:12:00Z" }

// data/reports/report_v2.json
{ "version": 2, "generated_at": "...", "title": "Vendor policy review",
  "lens": ["procedural"], "cascade_level": 1, "provider": "DeepSeek",
  "export_engine": "wps",
  "sections": [{"id": "cover"}, {"id": "exec-summary"}, {"id": "scope-method"},
               {"id": "findings"}, {"id": "register"}, {"id": "appendix"},
               {"id": "limitations"}, {"id": "roadmap"}],
  "citations": { "F-0007": ["EV-0042", "EV-0051"] },
  "severity_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0},
  "meta": {"questions": [], "oversight": [], "sources": [], "evidence_count": 120, "findings_count": 1} }

// data/audit.jsonl — one object per line, hash-chained
{ "seq": 128, "at": "2026-12-18T09:16:20Z", "stage": "export", "actor": "agent3",
  "action": "export_pdf", "detail": {"engine_used": "wps", "fell_back": false},
  "outcome": "ok", "prev_hash": "sha256:...", "hash": "sha256:..." }
```

Projection of a finding (returned by `/api/analyze`, stored inside the report):

```jsonc
{ "id": "F-0007", "mode": "procedural", "control_ref": "PROC-05",
  "title": "No evidence of Exception & escalation path",
  "severity": "high", "confidence": "low",
  "evidence": ["EV-0042", "EV-0051"],
  "rationale": "...", "remediation": "...",
  "source": "rule",            // "model" | "rule"
  "location": "src/app.py:14"  // code lens only
}
```

### 8.10 Delivery roadmap (all milestones implemented)

| Phase | Deliverable | Exit condition | Status |
|---|---|---|---|
| M0 — Skeleton | Loopback server, app shell, theme, nonce guard | App loads; API refuses unauthenticated calls | Implemented (`server.py`, `security/loopback_guard.py`, `webcontent/`) |
| M1 — Secret gate | Provider dropdown, key custody, wipe & total reset | Secret tests pass | Implemented (`security/secret_custodian.py`, U1/U7, `/api/session/*`) |
| M2 — Ingestion | Agent 1 + MCP parse/walk/chunk/store tools | PDF, DOCX, TXT, MD, URL and a code directory all yield evidence | Implemented (`agent1_intake.py`, `mcp/tools.py`, `mcp/parsers.py`) |
| M3 — Analysis | Agent 2 + three checklists + verifier | Cited findings for all lenses | Implemented (`agent2_analysis.py`, `checklists/`, verifier in `agent2_analysis.py`) |
| M4 — Reporting | Agent 3 + report view + PDF/DOCX export | Export tests pass | Implemented (`agent3_reporting.py`, `report_template.py`, `export/`) |
| M5 — Offline | Level-2 local endpoint + level-3 rule analyser | Full run with no network | Implemented (`providers/adapters.py`, `rule_analyser.py`, cascade in `outer_harness.py`) |
| M6 — Hardening | CSP, SSRF block, injection stripping, shredding, audit chain | Security control tests pass | Implemented (`security/`, `harness/audit.py`, redaction) |
| M7 — Installer | Inno Setup script, staging build, app/setup icon, install/uninstall docs | Silent install → tests pass from the installed folder → silent uninstall leaves no files or registry entries | Implemented (`installer/`, `dist/SAnalyzer-Setup-1.0.0.exe`) |

---

## 9. Project Structure

```
SAnalyzer/
├─ server.py                     # loopback server: static assets + API + SSE + MCP spawn + lifecycle
├─ run.bat                       # Windows launcher: Python detection, venv, free port, nonce, browser
├─ README.md                     # this document
├─ LICENSE                       # MIT licence
├─ installer/
│  ├─ SAnalyzer.iss              # Inno Setup 6 script (per-user install, shortcuts, uninstall cleanup)
│  ├─ build_installer.py         # staging + ISCC build script (stdlib only)
│  ├─ make_icon.py               # regenerates sanalyzer.ico (build-time helper; needs Pillow)
│  └─ sanalyzer.ico              # multi-size app/setup icon (brownish-red)
├─ dist/
│  └─ SAnalyzer-Setup-1.0.0.exe  # built Windows installer (product of build_installer.py)
├─ webcontent/
│  ├─ index.html                 # app shell: tab bar (U1–U8), gate modal, confirm modal, drawer
│  ├─ app.css                    # brownish-red palette + warm dark theme + responsive + print styles
│  ├─ app.js                     # session controller, screens, report preview, export, audit
│  └─ vendor/                    # empty by default — no external assets
├─ harness/
│  ├─ outer_harness.py           # orchestration, budgets, tool ACL, verify/correct, cascade
│  ├─ policy.json                # tool ACLs, budgets, network/filesystem constraints
│  ├─ audit.py                   # append-only hash-chained audit log
│  ├─ report_template.py         # report composer (HTML + report JSON)
│  ├─ agents/
│  │  ├─ agent1_intake.py        # Agent 1 — Intake & Evidence
│  │  ├─ agent2_analysis.py      # Agent 2 — Analysis (retrieval, prompts, verifier)
│  │  └─ agent3_reporting.py     # Agent 3 — Reporting (versions, export bridge calls)
│  └─ fallback/
│     └─ rule_analyser.py        # deterministic level-3 engine
├─ mcp/
│  ├─ server.py                  # MCP tool server (stdio JSON-RPC 2.0)
│  ├─ client.py                  # stdio MCP client used by the outer harness
│  ├─ tools.py                   # 13 tool implementations + evidence store + declared roots
│  ├─ parsers.py                 # PDF text layer, DOCX XML, HTML, Markdown, plain text
│  └─ patterns.py                # deterministic security pattern rulesets
├─ providers/
│  ├─ base.py                    # adapter interface + error taxonomy
│  └─ adapters.py                # DeepSeek, GLM, Kimi, Qwen, Qianfan, MiniMax, OpenAI,
│                                # Anthropic, Gemini, local keyless, mock + local probing
├─ security/
│  ├─ secret_custodian.py        # RAM custody, VirtualLock, zeroise, DPAPI wrap, shred, total reset
│  ├─ loopback_guard.py          # Host/Origin/nonce validation, CSP headers, SSRF, path confinement
│  └─ redaction.py               # secret redaction + prompt-injection stripping
├─ export/
│  ├─ export_bridge.py           # HTML → PDF / DOCX with WPS → Spire → print cascade
│  └─ docx_writer.py             # pure-Python OOXML DOCX writer
├─ checklists/
│  ├─ procedural.json            # PROC-01..10
│  ├─ system.json                # SYS-01..12
│  └─ code.json                  # CODE-01..10
├─ tests/
│  └─ test_sanalyzer.py          # 20-test verification suite (§10)
└─ data/                         # per-session working directory (created at runtime; purged on close)
   ├─ uploads/                   # uploaded source documents (shredded on demand / purge)
   ├─ tmp/                       # scratch files (shredded on demand / purge)
   ├─ evidence.jsonl             # evidence store, one chunk per line
   ├─ audit.jsonl                # hash-chained audit log
   ├─ reports/                   # report_vN.html, report_vN.json
   └─ exports/                   # exported PDF / DOCX / print HTML
```

---

## 10. Testing & Verification

Run the stdlib test suite:

```powershell
py -3 tests\test_sanalyzer.py
```

Coverage mapped to the design's verification plan:

| Check | Test |
|---|---|
| Loopback tests — missing/wrong nonce or foreign `Origin` → 403; strict CSP on the shell | `ServerTestCase.test_loopback_guard_and_csp`, `GuardTests.test_host_origin_nonce` |
| SSRF tests — `127/8`, `10/8`, `169.254/16`, `::1`, `192.168/16`, non-http schemes blocked | `GuardTests.test_ssrf_blocks_non_public` |
| Path confinement — traversal and symlink escapes refused | `GuardTests.test_path_confinement`, `MCPClientTests` |
| Secret tests — wipe zeroises buffer; invalid keys refused; total reset removes wrapped file; key never on disk/in logs | `CustodianTests`, `ServerTestCase.test_secret_lifecycle_and_mock_provider` |
| Citation/schema tests — uncited, invented-EV and wrong-control findings rejected | `SanitizeAndPatternTests.test_parse_and_verify_findings` |
| Determinism tests — level-3 findings byte-identical for identical input | `RuleAnalyserAndReportTests`, `ServerTestCase.test_offline_pipeline_end_to_end` |
| Audit-log tests — chain intact, tampering detected at the right seq, reset as final entry | `AuditTests.test_hash_chain_and_tamper`, server tests |
| Export tests — DOCX OOXML contains findings/register; PDF cascade produces a file or print fallback | `RuleAnalyserAndReportTests.test_export_bridge_docx_and_pdf_cascade`, `test_offline_pipeline_end_to_end` |
| Offline end-to-end — upload + code directory + analysis + report + exports + audit with no network | `ServerTestCase.test_offline_pipeline_end_to_end` |
| Code-mode tests — `path:line` citations; declared-root confinement; `grep`/`trace_taint` | `RuleAnalyserAndReportTests`, `MCPClientTests` |
| Total reset — data/audit cleared, reset recorded, cascade back to offline | `ServerTestCase.test_total_reset` |

Current status: **20/20 tests pass** on Python 3.7.8 and 3.11.5. The complete UI flow (offline gate →
directory intake → Code lens analysis → findings with severity badges and `EV-` citations → report preview →
audit log chain check) was also verified end-to-end in a browser.

Installer check: `dist\SAnalyzer-Setup-1.0.0.exe` (built with Inno Setup 6.7.3) was verified end-to-end —
silent per-user install, **20/20 tests passing from the installed folder**, installed copy serving the app
shell and `/api/session/status` (unauthenticated API refused with 403), and silent uninstall removing the
install folder and the Apps & Features registry entry.

---

## 11. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Missing session nonce` notice / HTTP 403 on every call | Opened `http://127.0.0.1:PORT/` without `?nonce=` | Copy the full session URL printed by `run.bat` / `server.py` (it includes `?nonce=…`), or restart via `run.bat` |
| `run.bat` says no supported Python found | No Python 3.7+ on PATH or `py` launcher | Install Python 3 from [python.org](https://www.python.org/downloads/) and re-run |
| Browser did not open | Default browser unavailable or `--no-browser` used | Open the printed session URL manually |
| "No local keyless endpoint responded" | No OpenAI-compatible server on probed loopback ports | Start Xinference / LMDeploy, or set `SA_LOCAL_ENDPOINT`, or use a hosted key / offline mode |
| Provider errors (401/403/429/timeout) | Invalid key, quota, or network issue | Check the key; the harness logs `provider_error` and automatically degrades level 1 → 2 → 3; re-open the Secret gate to re-enter a key |
| PDF export says "fell back to browser print-to-PDF" | WPS/`pyWPSrpc` and Spire are not installed | Allow the print dialog and choose *Save as PDF*, or install WPS + `pyWPSrpc` (tier 1) |
| Scanned PDF yields no text | The stdlib parser extracts the embedded text layer only; image-only PDFs have none | OCR the PDF first or re-export a text-layer PDF; the source is marked `skipped` with a reason |
| `./data` still exists after stopping | Process was killed forcefully (shutdown handler skipped) | Delete the contents of `./data` (keep `.gitkeep`), or run **Total reset** before closing |
| Port already in use | Fixed `--port` conflict | Omit `--port` (auto-picks a free loopback port) or choose another |
| Browser shows old CSS/JS after editing | Cache | The dev convention is to bump the `?v=N` query parameter in `index.html` |
| SmartScreen: "Windows protected your PC" when starting the installer | The setup EXE is unsigned (no code-signing certificate) | Choose *More info → Run anyway* after checking the file hash, or build the installer yourself (§2.8) |
| Setup warns "Python 3.7 or newer was not detected" | No `py -3` / `python` on PATH at install time | Install Python 3 from [python.org](https://www.python.org/downloads/) with *Add python.exe to PATH*, then launch SAnalyzer from the Start Menu |
| Installed app or uninstall entry not found | Previous install used a different folder or `/NOICONS` suppressed shortcuts | Look in `%LOCALAPPDATA%\Programs\SAnalyzer` (or *Settings → Apps → Installed apps*), or re-run `SAnalyzer-Setup-1.0.0.exe` |

---

## 12. MIT License

The same licence is also shipped as the [`LICENSE`](LICENSE) file at the project root.

```
MIT License

Copyright (c) 2026 mokhc

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 13. Disclaimer

SAnalyzer is a **technical demonstration** for defensive, document-level security review. It is **not** a
penetration-testing or exploitation tool, is **non-commercial**, and is intended to be used only on material
the operator is authorised to review.

- **Advisory findings only.** All findings are advisory and require human verification against the cited
  evidence before any action is taken. The analyser is a reviewer's assistant, not an auditor of record, and
  does not guarantee completeness.
- **No active testing.** No active scanning, fuzzing, exploitation, or write action is performed against any
  third-party system; URL and code intake is read-only.
- **No certification.** SAnalyzer does not provide legal, regulatory, or compliance certification.
- **Data handling.** Content supplied by the operator remains the operator's (or the original author's)
  property. The tool stores it only in a local working directory that is purged when the session closes
  unless the operator saves a report. Nothing leaves the host unless the operator supplies a hosted API key
  or enables an external endpoint. Secret material is never logged or exported.
- **Non-discrimination.** SAnalyzer is not designed to discriminate against any race, ethnicity, country, or
  group. The provider list is ordered by the authors' regional tooling preference and does not imply any
  endorsement or exclusion. Any content-filtering or regional research features must be used for technical
  demonstration/research only.
- **Third-party components.** Optional export engines (WPS Office, Spire.Doc) and optional model
  providers are third-party products governed by their own licences and terms; the operator is responsible
  for compliance with those terms. The core project is MIT-licensed (see §12).
- **No warranty.** The software is provided "as is", without warranty of any kind, as stated in the MIT
  License above.
