"""
Intelligent Software Threat Detection System
Two-stage malicious file detection.

  Stage 1  Virus scan (VirusTotal)
           The file's SHA-256 fingerprint is looked up in VirusTotal, which
           aggregates the verdicts of 70+ antivirus engines. Answers:
           "is this a KNOWN virus / malware sample?"

  Stage 2  Malicious content analysis (AI via n8n)
           extractor.py strips the file into readable content and an n8n
           workflow asks an AI model whether it behaves maliciously and what
           it would do if executed. Answers: "does this file DO something
           harmful?", which also catches new and custom threats.

Both stages run at the same time and independently. The browser combines
them into one overall verdict.

API keys (VirusTotal key, n8n scanner key) stay on this server.
"""

import hashlib
import os
import re
from concurrent.futures import ThreadPoolExecutor

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

from extractor import extract

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
VT_BASE = "https://www.virustotal.com/api/v3"
N8N_WEBHOOK_URL = os.getenv("N8N_WEBHOOK_URL", "").strip()
N8N_SCANNER_KEY = os.getenv("N8N_SCANNER_KEY", "").strip()
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "50"))
AI_TIMEOUT = int(os.getenv("AI_TIMEOUT_SECONDS", "180"))
VT_DIRECT_UPLOAD_LIMIT = 32 * 1024 * 1024

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024


class StageError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Stage 1: VirusTotal
# --------------------------------------------------------------------------- #
def vt_request(method, path_or_url, **kwargs):
    if not VT_API_KEY:
        raise StageError("VirusTotal API key is not configured (VT_API_KEY in .env).")
    url = path_or_url if path_or_url.startswith("http") else VT_BASE + path_or_url
    headers = {"x-apikey": VT_API_KEY, "accept": "application/json"}
    try:
        resp = requests.request(method, url, headers=headers, timeout=120, **kwargs)
    except requests.RequestException as exc:
        raise StageError(f"Could not reach VirusTotal ({exc.__class__.__name__}).")
    if resp.status_code == 404:
        return None
    if resp.status_code == 401:
        raise StageError("VirusTotal rejected the API key.")
    if resp.status_code == 429:
        raise StageError("VirusTotal rate limit reached (free keys allow 4 lookups per minute). "
                         "Wait a minute and scan again.")
    if not resp.ok:
        raise StageError(f"VirusTotal returned HTTP {resp.status_code}.")
    return resp.json()


def vt_classify(stats):
    malicious = stats.get("malicious", 0)
    if malicious >= 3:
        return "malicious"
    if malicious > 0 or stats.get("suspicious", 0) > 0:
        return "suspicious"
    return "clean"


def vt_summary(data):
    attrs = data.get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    engines = sorted(
        ({"engine": name, "category": r.get("category"), "result": r.get("result")}
         for name, r in attrs.get("last_analysis_results", {}).items()),
        key=lambda e: ({"malicious": 0, "suspicious": 1}.get(e["category"], 2), e["engine"].lower()),
    )
    threat = attrs.get("popular_threat_classification") or {}
    sha256 = attrs.get("sha256") or data.get("id")
    s = {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
    }
    return {
        "status": "found",
        "verdict": vt_classify(s),
        "stats": s,
        "total": sum(s.values()),
        "threat_label": threat.get("suggested_threat_label"),
        "names": attrs.get("names", [])[:5],
        "type": attrs.get("type_description"),
        "reputation": attrs.get("reputation"),
        "first_seen": attrs.get("first_submission_date"),
        "last_analysis": attrs.get("last_analysis_date"),
        "tags": attrs.get("tags", [])[:10],
        "engines": engines,
        "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
    }


def stage_virus(sha256):
    try:
        data = vt_request("GET", f"/files/{sha256}")
    except StageError as exc:
        return {"status": "error", "verdict": "error", "error": str(exc)}
    if data is None:
        return {"status": "unknown", "verdict": "unknown"}
    return vt_summary(data["data"])


# --------------------------------------------------------------------------- #
# Stage 2: AI analysis through n8n
# --------------------------------------------------------------------------- #
def stage_ai(filename, data, sha256, stripped):
    if not (N8N_WEBHOOK_URL and N8N_SCANNER_KEY):
        return {"status": "error", "verdict": "error",
                "error": "AI scanner is not configured (N8N_WEBHOOK_URL / N8N_SCANNER_KEY in .env)."}
    payload = {
        "filename": filename,
        "size": len(data),
        "sha256": sha256,
        "file_type": stripped["file_type"],
        "observations": "\n".join(f"- {o}" for o in stripped["observations"]) or "None",
        "content": stripped["content"],
        "truncated": stripped["truncated"],
    }
    try:
        resp = requests.post(N8N_WEBHOOK_URL, json=payload,
                             headers={"x-scanner-key": N8N_SCANNER_KEY}, timeout=AI_TIMEOUT)
    except requests.Timeout:
        return {"status": "error", "verdict": "error", "error": "The AI analysis took too long."}
    except requests.RequestException as exc:
        return {"status": "error", "verdict": "error",
                "error": f"Could not reach the AI scanner (n8n): {exc.__class__.__name__}"}
    try:
        result = resp.json()
    except ValueError:
        result = {}
    if resp.status_code == 401:
        return {"status": "error", "verdict": "error", "error": "The AI scanner rejected this server's key."}
    if resp.status_code == 404:
        return {"status": "error", "verdict": "error", "error": "The n8n workflow is not active or the URL is wrong."}
    if not resp.ok or not result.get("ok"):
        msg = result.get("error") or result.get("message") or f"n8n returned HTTP {resp.status_code}"
        return {"status": "error", "verdict": "error", "error": msg}
    result.pop("file", None)
    result["status"] = "ok"
    return result


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": f"File is larger than the {MAX_UPLOAD_MB} MB limit."}), 413


@app.get("/")
def index():
    return render_template("index.html", max_mb=MAX_UPLOAD_MB)


@app.get("/api/status")
def status():
    return jsonify({
        "virus_stage": bool(VT_API_KEY),
        "ai_stage": bool(N8N_WEBHOOK_URL and N8N_SCANNER_KEY),
    })


@app.post("/api/scan")
def scan():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"error": "No file was provided."}), 400

    data = f.read()
    sha256 = hashlib.sha256(data).hexdigest()
    stripped = extract(f.filename, data)

    with ThreadPoolExecutor(max_workers=2) as pool:
        virus_job = pool.submit(stage_virus, sha256)
        ai_job = pool.submit(stage_ai, f.filename, data, sha256, stripped)
        virus, ai = virus_job.result(), ai_job.result()

    return jsonify({
        "file": {
            "filename": f.filename,
            "size": len(data),
            "sha256": sha256,
            "md5": hashlib.md5(data).hexdigest(),
            "file_type": stripped["file_type"],
        },
        "virus": virus,
        "ai": ai,
        "observations": stripped["observations"],
        "extraction": {
            "sections": stripped["sections"],
            "characters": len(stripped["content"]),
            "truncated": stripped["truncated"],
            "preview": stripped["content"][:6000],
        },
    })


@app.post("/api/virus/submit")
def virus_submit():
    """Opt-in: upload a file VirusTotal has never seen for a fresh antivirus scan."""
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"error": "No file was provided."}), 400
    data = f.read()
    sha256 = hashlib.sha256(data).hexdigest()
    try:
        existing = vt_request("GET", f"/files/{sha256}")
        if existing is not None:
            return jsonify({"virus": vt_summary(existing["data"])})
        upload_url = vt_request("GET", "/files/upload_url")["data"] if len(data) > VT_DIRECT_UPLOAD_LIMIT else "/files"
        result = vt_request("POST", upload_url, files={"file": (f.filename, data)})
    except StageError as exc:
        return jsonify({"error": str(exc)}), 502
    return jsonify({"analysis_id": result["data"]["id"]})


@app.get("/api/virus/analysis/<analysis_id>")
def virus_analysis(analysis_id):
    if not re.match(r"^[A-Za-z0-9=_-]+$", analysis_id):
        return jsonify({"error": "Invalid analysis id."}), 400
    try:
        data = vt_request("GET", f"/analyses/{analysis_id}")
        if data is None:
            return jsonify({"error": "Analysis not found."}), 404
        if data["data"]["attributes"].get("status") != "completed":
            return jsonify({"status": "in-progress"})
        sha256 = data.get("meta", {}).get("file_info", {}).get("sha256")
        report = vt_request("GET", f"/files/{sha256}") if sha256 else None
    except StageError as exc:
        return jsonify({"error": str(exc)}), 502
    if report is None:
        return jsonify({"status": "in-progress"})
    return jsonify({"status": "completed", "virus": vt_summary(report["data"])})


if __name__ == "__main__":
    if not VT_API_KEY:
        print(" * WARNING: VT_API_KEY not set: the virus scan stage will be skipped.")
    if not (N8N_WEBHOOK_URL and N8N_SCANNER_KEY):
        print(" * WARNING: N8N_WEBHOOK_URL / N8N_SCANNER_KEY not set: the AI stage will be skipped.")
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=False)
