# PhishVision AI

**PhishVision AI** is an AI-assisted phishing screenshot analyzer built as a university
Information Security project. A user uploads a screenshot of a suspicious email, message, or
login page; the application sends it to a vision-capable Gemini model, validates the model's
response against a strict schema, and produces a structured, explainable report: a verdict, a
transparent risk score, supporting evidence, and defensive recommendations.

This repository contains a **single-file MVP** built with Streamlit, intended as a fast,
demonstrable proof of the end-to-end workflow rather than a production system. See
[Known limitations](#known-limitations) before presenting it as more than that.

> **Educational use only.** PhishVision AI does not identify real attackers, does not guarantee
> that any message is safe, and must not be treated as a production security tool.

## Features

- **Authentication** — registration and login with Argon2id password hashing and a login
  lockout after repeated failures.
- **Screenshot analysis** — PNG/JPG/JPEG upload (5 MB limit), decoded and re-encoded in memory
  (nothing is written to disk), analyzed by Gemini with structured JSON output validated through
  Pydantic.
- **Explainable risk scoring** — a scoring component, separate from the AI, that weighs each
  indicator by severity and evidence type, caps and discounts correlated findings per category,
  and supports an "Inconclusive" verdict.
- **Report history** — every analysis is saved per user; users can view and delete only their
  own reports.
- **Attack Library** *(educational)* — a bank of 1,000 fixed, synthetic phishing/legitimate
  message scenarios (`phishing_scenarios.json`), filterable by category, target type, channel,
  and language. All sender domains are placeholder `*.example` addresses; no real person's data
  is used or accepted. An optional Gemini-generated rewording stays on the same placeholder
  domains and is always labeled as a synthetic sample. A generated sample can be rendered as a
  screenshot and fed straight back into the analyzer, demonstrating both the attack and the
  defense side in one workflow.

## Architecture at a glance

```
Browser  ──►  Streamlit app (phishvision_app.py)
                 ├─ Argon2id auth, server-side session (st.session_state)
                 ├─ Image validation (Pillow: decode, re-encode, size/pixel limits)
                 ├─ Gemini provider call (google-genai SDK, structured output)
                 ├─ Pydantic validation of the model's response
                 ├─ Risk scoring (rule-based, independent of the AI)
                 └─ SQLite (users, reports) — screenshots are never persisted
```

## Prerequisites

- Python 3.13 (recommended — newer versions may lack prebuilt wheels for some dependencies)
- A Gemini API key from [Google AI Studio](https://aistudio.google.com/)
- No Node.js or database server required — SQLite ships with Python

## Setup

### 1. Get the files in one folder

Place `phishvision_app.py`, `phishing_scenarios.json`, and `requirements.txt` in the same
directory.

**`requirements.txt`**
```
streamlit
google-genai
pillow
pydantic
argon2-cffi
python-dotenv
```

### 2. Create a virtual environment

**Linux**
```bash
python3.13 -m venv .venv
source .venv/bin/activate          # bash/zsh
# fish shell:
source .venv/bin/activate.fish
```

**Windows (PowerShell)**
```powershell
py -3.13 -m venv .venv
.venv\Scripts\Activate.ps1
```
If PowerShell blocks the script with an execution-policy error, run once:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

### 3. Install dependencies

Same command on both platforms, once the virtual environment is active:
```bash
pip install -r requirements.txt
```

### 4. Configure the Gemini model and API key

Create a file named `.env` (no extension) in the same folder, containing:
```
GEMINI_API_KEY=your-key-here
GEMINI_MODEL=your-chosen-model-id
```

- Get `GEMINI_API_KEY` from the **API keys** page in Google AI Studio.
- `GEMINI_MODEL` is a model *identifier* (lowercase, hyphenated, e.g. `gemini-flash-latest`),
  not the display name shown on the website. To list the model IDs available to your key:

  ```bash
  python -c "
  import os
  from dotenv import load_dotenv
  from google import genai
  load_dotenv()
  client = genai.Client(api_key=os.getenv('GEMINI_API_KEY').strip())
  for m in client.models.list():
      print(m.name, m.supported_actions)
  "
  ```

  Pick an entry whose actions include `generateContent` and whose name does **not** contain
  `tts`, `image`, `live`, `embedding`, `veo`, `lyria`, `robotics`, `computer-use`, or
  `transcribe`. Strip the leading `models/` before putting it in `.env`.

- `.env` must **never** be committed to Git or shared. Add it to `.gitignore`:
  ```
  .env
  *.db
  .venv/
  __pycache__/
  ```

### 5. Run the app

**Always run via `streamlit run`**, not `python phishvision_app.py` — Streamlit needs its own
runtime context to serve the page.

**Linux**
```bash
streamlit run phishvision_app.py --server.address 127.0.0.1
```

**Windows (PowerShell)**
```powershell
streamlit run phishvision_app.py --server.address 127.0.0.1
```

`--server.address 127.0.0.1` restricts the server to your own machine. Without it, Streamlit
also binds to your network interface, meaning anyone on the same Wi-Fi/LAN could reach the app,
register an account, and consume your Gemini quota — avoid this outside a controlled demo.

To make this permanent, create `.streamlit/config.toml` next to the app:
```toml
[server]
address = "127.0.0.1"

[theme]
base = "dark"
```

Open the printed **Local URL** (typically `http://localhost:8501`) in your browser.

## Usage

1. Register an account, then log in.
2. **Analyze** — upload a screenshot and review the verdict, risk score, evidence, and
   recommendations.
3. **Attack Library** — filter and pick a fixed synthetic scenario, optionally generate a
   reworded variant, and optionally render it as a screenshot to analyze immediately.
4. **History** — revisit or delete your own past reports.

## Security notes

- Passwords are hashed with Argon2id; a dummy hash is checked for unknown usernames to reduce
  timing differences between "wrong password" and "no such user."
- Uploaded images are decoded, dimension-checked, stripped of metadata by re-encoding, and
  processed entirely in memory — never written to disk.
- All model output is treated as untrusted: it is validated against a strict Pydantic schema and
  rendered as plain text in the UI (never as HTML/Markdown), and extracted URLs are shown as
  text, never fetched automatically.
- The analysis prompt instructs the model to treat in-image text as evidence, not instructions,
  as a mitigation against prompt injection — this is a mitigation, not a complete boundary, which
  is why schema validation is enforced independently of the prompt.
- Report access is filtered by the logged-in user's ID in every database query; a user cannot
  view or delete another user's reports by guessing an ID.
- The Attack Library accepts no personal-data input. Generated content is restricted to
  placeholder `*.example` domains, checked after generation, and discarded (not shown) if that
  check fails.

## Known limitations

Be upfront about these if presenting or grading this project:

- **Sessions** are Streamlit's server-side `session_state`, not HTTP-only cookies with CSRF
  protection. A page refresh logs the user out. This is acceptable for a prototype but is not
  the cookie-session design described in the full project specification.
- **Rate limiting** is limited to login lockout; there is no per-user cap on analysis requests.
- **No automated test suite** is included in this MVP; no accuracy/precision/recall figures
  should be claimed unless actually measured against a labeled dataset.
- **Risk-scoring weights** are initial heuristics chosen by the team, not calibrated
  probabilities — present them as such.
- **Attack Library content** is synthetically generated from a small set of base templates
  combined programmatically; describe it as such rather than as hand-curated, independent
  samples.
- **Free-tier Gemini usage** may let the provider use submitted inputs for training — use only
  synthetic or non-sensitive screenshots, never real personal data, with this app.

## Project structure

```
.
├── phishvision_app.py        # the entire application
├── phishing_scenarios.json   # Attack Library dataset (synthetic, .example domains only)
├── requirements.txt
├── .env                       # not committed — your API key and model id
└── phishvision.db             # created automatically on first run
```
