# Intelligent Software Threat Detection System

A web application that checks any uploaded file in **two independent stages** and reports the
result of each:

| | Stage 1: Virus scan | Stage 2: Malicious content |
|---|---|---|
| Question answered | Is this a **known** virus or malware sample? | Does this file **do** something harmful? |
| How | File fingerprint (SHA-256) looked up in **VirusTotal**, which aggregates 70+ antivirus engines | File is stripped to its contents and an **AI model** (Gemini, via an n8n workflow) reads them |
| Strength | Very reliable for malware antivirus vendors already know | Catches new, custom and never-seen threats such as phishing kits and credential stealers |
| Weakness | Misses anything new or unique | AI can misjudge; packed binaries expose little content |

Each stage covers the other's blind spot. In testing, the EICAR antivirus test file was caught by
Stage 1 (64/66 engines) but rated harmless by the AI, because it is only a test string. A custom phishing
script was unknown to VirusTotal but caught by Stage 2 as a "Phishing credential harvester".

## Output

* **Virus detected?** YES / NO / UNKNOWN (not in VirusTotal's database), with engine count, virus name and
  per-engine results.
* **Malicious content detected?** YES / SUSPICIOUS / NO, with the threat type, a plain-English summary,
  what the file would do step by step if executed, the harmful parts (with line numbers), and the
  indicators it uses (URLs, IPs, file paths, registry keys).
* **Overall verdict:**

| Overall | Rule |
|---|---|
| **Threat detected · Blocked** | either stage says malicious |
| **Flagged · Needs review** | either stage says suspicious |
| **Scan incomplete** | a stage failed (e.g. rate limit) and the other found nothing; the file is *not* treated as safe |
| **OK · Allowed** | the AI says safe **and** VirusTotal has no detections (or has never seen the file) |

## Architecture

```
 Browser                Flask website (this repo)                            External services
 ───────                ─────────────────────────                            ─────────────────
 Upload file ────────►  SHA-256 + file stripper (extractor.py)
                          │
                          ├── Stage 1 (parallel) ── GET /files/{sha256} ───► VirusTotal API v3
                          │                          (hash only, no upload)
                          │
                          └── Stage 2 (parallel) ── POST stripped content ──► n8n workflow
                                                    + x-scanner-key            ├ Check Scanner Key
                                                                               ├ Prepare Scan Input
                                                                               ├ AI Threat Analysis (Gemini)
                                                                               ├ Parse AI Verdict
                                                                               └ Return Verdict
 Two-stage report ◄───  { virus: {...}, ai: {...}, file, observations }
```

* **Privacy:** Stage 1 sends only the file's hash. The file itself is uploaded to VirusTotal only if the user
  clicks **Submit file to VirusTotal** for a file VirusTotal has never seen. Stage 2 sends the extracted
  contents to the AI provider (Google Gemini).
* **File stripper** (`extractor.py`): scripts with line numbers; Office VBA macros, document text and
  external links; PDF text, link targets and risky actions (JavaScript, Launch); ZIP/JAR/APK members;
  executable headers, sections, imports and strings; data hidden after the end of images. It also records
  observations such as double extensions, disguised executables and packed code.
* **Prompt-injection protection:** file content is passed to the AI as marked, untrusted data. The AI is
  told never to follow instructions inside the file and to treat attempts to manipulate the scanner as
  malicious. The AI node has web search, URL fetching and code execution disabled.
* **Robust parsing:** if the AI returns slightly malformed JSON, the workflow repairs it, or as a last
  resort recovers the verdict, score, threat type and summary.

## Archives: checking the files inside

For ZIP, JAR and APK uploads, Stage 1 also looks up the fingerprints of up to 3 files inside the archive
(scripts and executables first). A brand-new ZIP is unknown to VirusTotal, but a known virus hidden inside
it is still caught, and the page shows where it was found ("In eicar.com · 65 / 67 engines") plus an
**Inside the archive** list. Office documents are not treated as archives. Change the number of lookups
with `VT_MEMBER_LOOKUPS` (default 3, which together with the archive itself fits the free key's
4 lookups per minute; set 0 to turn it off).

## Switching AI models

The n8n workflow (`n8n/threat-scan-workflow.json`, import it with **Workflows → Import from file**) has a
**Model Settings** node with four values:

| Setting | Default | Options |
|---|---|---|
| `primary_provider` / `primary_model` | `gemini` / `gemini-2.5-flash` | `gemini`, `mistral`, `groq`, `anthropic` plus any model that provider offers |
| `backup_provider` / `backup_model` | `mistral` / `mistral-small-latest` | same as above; leave `backup_provider` empty to turn the backup off |

If the primary model fails, takes longer than 60 seconds or returns an unreadable answer, the workflow
retries once with the backup. The verdict reports which model answered, and the website shows it on the
Stage 2 card. When the backup is enabled, file contents may be sent to that provider too.

## Limitations

* VirusTotal free API: 4 lookups per minute, 500 per day.
* Gemini's free tier is sometimes overloaded; Stage 2 then reports "not completed" and the scan is
  marked incomplete. Scan again after a minute.
* AI verdicts can be wrong; treat them as strong guidance, not proof.
* Files are truncated to about 120,000 characters for the AI. 7-Zip/RAR archives are not unpacked.

## Setup

Requires Python 3.9+, a free VirusTotal API key, and the n8n workflow.

```powershell
cd threat-detection-system
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Fill in `.env`:

* `VT_API_KEY`: VirusTotal API key (Stage 1)
* `N8N_WEBHOOK_URL`: the workflow's production webhook URL, ending in `/webhook/threat-scan` (Stage 2)
* `N8N_SCANNER_KEY`: must match the value in the workflow's **Check Scanner Key** node (Stage 2)

```powershell
python app.py
```

Open http://127.0.0.1:5000. To show a Stage 1 detection, create a text file containing this harmless,
industry-standard antivirus test string (EICAR):

```
X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
```

## Deploying online

This is a Python (Flask) app, so it needs a host that runs Python. Static hosts such as Netlify or
GitHub Pages will not work. The repo already includes:

* `Procfile`: start command for Railway, Heroku-style hosts and others
* `render.yaml`: one-click blueprint for Render
* `.python-version`: pins Python 3.12
* `gunicorn` in `requirements.txt`: production web server

**Never upload your `.env` file.** Set these as environment variables in the host's dashboard instead:

| Variable | Value |
|---|---|
| `VT_API_KEY` | your VirusTotal API key |
| `N8N_WEBHOOK_URL` | `https://<your-n8n-host>/webhook/threat-scan` |
| `N8N_SCANNER_KEY` | the key in the n8n **Check Scanner Key** node |
| `MAX_UPLOAD_MB` | `50` (optional) |
| `AI_TIMEOUT_SECONDS` | `180` (optional) |

### Render (free tier)
1. Push this folder to a GitHub repository (the included `.gitignore` keeps `.env` out).
2. On render.com: **New → Blueprint**, then pick the repository. Render reads `render.yaml`.
3. Enter `VT_API_KEY`, `N8N_WEBHOOK_URL` and `N8N_SCANNER_KEY` when prompted, then deploy.

### Railway
1. On railway.app: **New Project → Deploy from GitHub repo** (or upload the folder with the Railway CLI).
2. Under **Variables**, add the variables above. Railway uses the `Procfile` start command.

### PythonAnywhere
1. Upload and unzip the folder, create a virtualenv and run `pip install -r requirements.txt`.
2. Add a **Flask** web app pointing to `app.py` (the WSGI object is `app`), and add the variables above to
   the WSGI file or a `.env` file stored only on the server.
3. The free plan only allows outbound requests to whitelisted sites, so a paid plan is needed to reach
   VirusTotal and your n8n server.

### Before going public
Anyone who can open the site can scan files, and every scan uses your VirusTotal quota (4 lookups per
minute, 500 per day) and your Gemini quota. For a demo this is fine. For wider use, add a login or a rate
limit in front of `/api/scan`.

## Project structure

```
app.py               Flask server: both stages, VirusTotal client, n8n client
extractor.py         File stripper used by Stage 2
templates/index.html Page layout (overall verdict + two stage cards)
static/app.js        Upload flow, combined verdict, rendering, optional VirusTotal upload
static/style.css     Styles (light and dark themes)
.env.example         Configuration template
```
