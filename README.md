# PhishVision AI

**PhishVision AI** is an AI-assisted phishing screenshot analyzer built as a university
Information Security project. A user uploads a screenshot of a suspicious email, message, or
login page; the application sends it independently to **one or more vision-capable AI
providers** (a "council" — Gemini plus optional free OpenRouter/Mistral models), validates every
model's response against a strict schema, scores each one with a risk-scoring component kept
separate from the AI, and produces a combined consensus report alongside each model's individual
opinion.

This repository contains a **single-file MVP** built with Streamlit, intended as a fast,
demonstrable proof of the end-to-end workflow rather than a production system. See
[Known limitations](#known-limitations) before presenting it as more than that. For the full
design rationale (why a council, how risk scoring works, security controls), see `PROJECT.md`.

> **Educational use only.** PhishVision AI does not identify real attackers, does not guarantee
> that any message is safe, and must not be treated as a production security tool.

## Features

- **Authentication** — registration and login with Argon2id password hashing and a login
  lockout after repeated failures.
- **Screenshot analysis** — PNG/JPG/JPEG upload (5 MB limit), decoded and re-encoded in memory
  (nothing is written to disk), analyzed by every configured AI provider, each validated through
  the same Pydantic schema regardless of which model answered.
- **AI council** — Gemini, plus up to two free OpenRouter vision models and (optionally) Mistral,
  each analyzes the screenshot independently. The app shows a **consensus** (averaged risk score,
  combined indicators tagged by source) on top, and each provider's full individual report below
  it. Any provider with no API key in `.env` is skipped automatically — the app works the same
  way with one provider or several, with no code changes.
- **Explainable risk scoring** — a scoring component, separate from the AI, that weighs each
  indicator by severity and evidence type, caps and discounts correlated findings per category,
  and supports an "Inconclusive" verdict. The same logic scores every provider, and the consensus
  score is simply the average of the providers that answered.
- **Report history** — every analysis's consensus is saved per user; users can view and delete
  only their own reports.
- **Attack Library** *(educational)* — a bank of 1,000 fixed, synthetic phishing/legitimate
  message scenarios (`phishing_scenarios.json`), filterable by category, target type, channel,
  and language. All sender domains are placeholder `*.example` addresses; no real person's data
  is used or accepted. An optional AI-generated rewording stays on the same placeholder domains
  and is always labeled as a synthetic sample. A generated sample can be rendered as a screenshot
  and fed straight back into the council analyzer, demonstrating both the attack and the defense
  side in one workflow.

## Architecture at a glance

```
Browser  ──►  Streamlit app (phishvision_app.py)
                 ├─ Argon2id auth, server-side session (st.session_state)
                 ├─ Image validation (Pillow: decode, re-encode, size/pixel limits)
                 ├─ AI council — each configured provider called independently:
                 │     Gemini (google-genai SDK, native structured output)
                 │     OpenRouter ×2, Mistral (HTTP JSON mode)
                 ├─ Pydantic validation of every provider's response
                 ├─ Risk scoring (rule-based, independent of the AI) — run per provider
                 ├─ Consensus builder — averages scores, merges indicators by source
                 └─ SQLite (users, reports — consensus only) — screenshots never persisted
```

## Prerequisites

- Python 3.13 (recommended — newer versions may lack prebuilt wheels for some dependencies)
- A Gemini API key from [Google AI Studio](https://aistudio.google.com/) — the only provider
  required for the app to run
- Optional, to run with more than one council member: a free API key from
  [OpenRouter](https://openrouter.ai/) and/or [Mistral](https://console.mistral.ai/)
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
requests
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

### 4. Configure the AI council

Create a file named `.env` (no extension) in the same folder. **Only `GEMINI_API_KEY` and
`GEMINI_MODEL` are required** — the app runs fine with just those two. Everything below them is
optional: any council member whose key is missing is skipped automatically, with no error.

```
GEMINI_API_KEY=your-gemini-key
GEMINI_MODEL=your-chosen-gemini-model-id

# Optional — a free vision-capable model on OpenRouter
OPENROUTER_API_KEY=
OPENROUTER_MODEL=

# Optional — a second, different free OpenRouter model (independent second opinion)
OPENROUTER_MODEL_2=

# Optional — Mistral's free "Experiment" plan (requires phone verification to activate)
MISTRAL_API_KEY=
MISTRAL_MODEL=pixtral-12b-2409
```

#### Gemini

Get `GEMINI_API_KEY` from the **API keys** page in Google AI Studio. `GEMINI_MODEL` is a model
*identifier* (lowercase, hyphenated, e.g. `gemini-flash-latest`), not the display name shown on
the website. To list the model IDs available to your key:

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

Pick an entry whose actions include `generateContent` and whose name does **not** contain `tts`,
`image`, `live`, `embedding`, `veo`, `lyria`, `robotics`, `computer-use`, or `transcribe`. Strip
the leading `models/` before putting it in `.env`.

#### OpenRouter (optional, free)

1. Sign up at [openrouter.ai](https://openrouter.ai) — no card required.
2. Create a key under **Settings → API Keys**.
3. Go to [openrouter.ai/models](https://openrouter.ai/models) and filter by **Price: Free** and
   **Input modalities: Image** — the list changes over time, so always pick from that filtered
   view, not from memory. Copy the exact model id shown (e.g.
   `nvidia/nemotron-3.5-super-vl:free`) into `OPENROUTER_MODEL`.
4. For a second, independent opinion, repeat with a **different** model from the same filtered
   list and put it in `OPENROUTER_MODEL_2`. Both use the same `OPENROUTER_API_KEY`.
5. **Verify "Image" is actually listed for that model before using it.** A model without image
   input will either error out or silently ignore the screenshot — confirmed not to work, for
   example: `xingchen-agi/xing4.0-29b-a4b:free` (text-only, no image modality).

#### Mistral (optional, free — but needs activation)

Creating an API key is **not enough** on its own. Mistral requires separately activating the
free "Experiment" plan:
1. Go to [admin.mistral.ai](https://admin.mistral.ai) → **Subscriptions**.
2. Choose **"Experiment for free"** and verify a phone number by SMS (no credit card).
3. Return to [console.mistral.ai](https://console.mistral.ai) → API Keys — an existing key will
   now work without being recreated.

If this step is skipped, calls will fail with an "upgrade to activate your API keys" error even
though a key exists.

#### Git hygiene

`.env` must **never** be committed to Git or shared. Add it to `.gitignore`:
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
2. **Analyze** — upload a screenshot. The app consults every configured provider, then shows the
   **council consensus** (combined verdict, averaged risk score, merged evidence) first, followed
   by each provider's own full report in an expandable section below it.
3. **Attack Library** — filter and pick a fixed synthetic scenario, optionally generate a
   reworded variant, and optionally render it as a screenshot to analyze immediately through the
   same council.
4. **History** — revisit or delete your own past reports (the consensus of each past analysis).

## Security notes

- Passwords are hashed with Argon2id; a dummy hash is checked for unknown usernames to reduce
  timing differences between "wrong password" and "no such user."
- Uploaded images are decoded, dimension-checked, stripped of metadata by re-encoding, and
  processed entirely in memory — never written to disk.
- All model output is treated as untrusted, from every provider: each one's response is
  validated against the same strict Pydantic schema and rendered as plain text in the UI (never
  as HTML/Markdown), and extracted URLs are shown as text, never fetched automatically. A
  provider that returns malformed JSON is rejected for that member only — its error never
  reaches the user as if it were a result.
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
- **Free-tier AI usage** (Gemini, OpenRouter, and Mistral all have a free-tier data policy to
  check) may let a provider use submitted inputs for training — use only synthetic or
  non-sensitive screenshots, never real personal data, with this app.
- **Only the consensus is saved to history** — each provider's individual report is shown right
  after an analysis but is not persisted separately, so it cannot be revisited later from the
  History page.
- **Council composition is whatever is configured in `.env`** at the time — with only
  `GEMINI_API_KEY` set, the "consensus" is simply Gemini's own result; this is expected
  behavior, not a bug.

## Project structure

```
.
├── phishvision_app.py        # the entire application
├── phishing_scenarios.json   # Attack Library dataset (synthetic, .example domains only)
├── requirements.txt
├── PROJECT.md                 # design rationale: architecture, council, scoring, security
├── .env                       # not committed — your API keys and model ids
└── phishvision.db             # created automatically on first run
```
