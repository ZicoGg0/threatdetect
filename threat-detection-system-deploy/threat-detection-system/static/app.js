(() => {
  const $ = (id) => document.getElementById(id);
  const fileInput = $("file");
  const drop = $("drop");
  let state = null;        // last scan response
  let currentFile = null;  // kept for the optional VirusTotal upload

  const STEPS = [
    [0, "Uploading file…"],
    [1200, "Stage 1: checking the file's fingerprint against antivirus engines…"],
    [2500, "Stage 2: stripping the file and having the AI read its contents…"],
    [20000, "Still analysing. Large or complex files take longer…"],
  ];

  const show = (id, on = true) => { $(id).hidden = !on; };
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtSize = (n) => {
    if (n == null) return "—";
    const u = ["B", "KB", "MB", "GB"]; let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
  };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  let timers = [];
  function progress(title, sub, steps) {
    timers.forEach(clearTimeout);
    $("progress-title").textContent = title;
    $("progress-sub").textContent = sub || "";
    timers = (steps || []).map(([ms, text]) => setTimeout(() => { $("progress-title").textContent = text; }, ms));
    show("progress");
  }
  function stopProgress() { timers.forEach(clearTimeout); show("progress", false); }
  function fail(msg) { stopProgress(); $("error").textContent = msg; show("error"); }

  async function api(url, opts) {
    const res = await fetch(url, opts);
    let body = {};
    try { body = await res.json(); } catch { /* non-JSON */ }
    if (!res.ok) throw new Error(body.error || `Request failed (HTTP ${res.status})`);
    return body;
  }

  // ---------------- combined verdict ----------------
  function overall(v, a) {
    const vv = v.verdict, av = a.verdict;
    if (vv === "malicious" || av === "malicious") return "malicious";
    if (vv === "suspicious" || av === "suspicious") return "suspicious";
    if (vv === "error" || av === "error") return "incomplete";
    return "safe";
  }
  function virusScore(v) {
    if (v.verdict === "malicious") return Math.min(100, Math.max(70, 50 + v.stats.malicious));
    if (v.verdict === "suspicious") return 40;
    return 0;
  }

  // ---------------- rendering ----------------
  function renderBanner() {
    const v = state.virus, a = state.ai;
    const o = overall(v, a);
    const virusHit = v.verdict === "malicious" || v.verdict === "suspicious";
    const aiHit = a.verdict === "malicious" || a.verdict === "suspicious";
    const cfg = {
      malicious: { cls: "malicious", icon: "✕", status: "Threat detected · Blocked" },
      suspicious: { cls: "suspicious", icon: "!", status: "Flagged · Needs review" },
      incomplete: { cls: "suspicious", icon: "?", status: "Scan incomplete" },
      safe: { cls: "safe", icon: "✓", status: "OK · Allowed" },
    }[o];
    let title, sub = "";
    if (o === "malicious" || o === "suspicious") {
      title = virusHit && aiHit ? "Virus and malicious content detected"
        : virusHit ? "Known virus detected" : "Malicious content detected";
      const parts = [];
      if (virusHit) parts.push(`${v.stats.malicious}/${v.total} antivirus engines flag it${v.threat_label ? ` (${v.threat_label})` : ""}`);
      if (aiHit) parts.push(`AI identifies: ${a.threat_type || a.verdict}`);
      sub = parts.join(" · ");
    } else if (o === "incomplete") {
      title = "One stage could not finish. Do not trust this file yet.";
      sub = [v.verdict === "error" ? `Virus scan: ${v.error}` : "", a.verdict === "error" ? `AI analysis: ${a.error}` : ""].filter(Boolean).join(" · ");
    } else {
      title = "No virus and no malicious content found";
      sub = v.status === "unknown" ? "Not in VirusTotal's database (new or unique file); the AI found nothing harmful." : "";
    }
    $("banner").className = `banner ${cfg.cls}`;
    $("banner-icon").textContent = cfg.icon;
    $("banner-status").textContent = cfg.status;
    $("banner-title").textContent = title;
    $("banner-sub").textContent = sub;
    const score = Math.max(a.status === "ok" ? a.risk_score : 0, v.status === "found" ? virusScore(v) : 0);
    $("score-num").textContent = o === "incomplete" && !virusHit && !aiHit ? "—" : String(score);
  }

  function answer(el, cls, text) { $(el).className = `stage-answer ${cls}`; $(el).textContent = text; }

  function renderVirus() {
    const v = state.virus;
    show("virus-bar", false);
    $("virus-actions").innerHTML = "";
    if (v.status === "found") {
      const hit = v.verdict !== "clean";
      answer("virus-answer", v.verdict === "malicious" ? "bad" : hit ? "warn" : "good",
        v.verdict === "malicious" ? "Virus detected: YES" : hit ? "Virus detected: POSSIBLE" : "Virus detected: NO");
      $("virus-detail").innerHTML = hit
        ? `<strong>${v.stats.malicious}</strong> of ${v.total} antivirus engines flag this file${v.threat_label ? ` as <strong>${esc(v.threat_label)}</strong>` : ""}.`
        : `0 of ${v.total} antivirus engines flag this file. It does not match any known virus.`;
      const s = v.stats, tot = v.total || 1;
      $("virus-bar").innerHTML = [["malicious", "var(--malicious)"], ["suspicious", "var(--suspicious)"], ["harmless", "var(--safe)"]]
        .filter(([k]) => s[k] > 0).map(([k, c]) => `<span style="width:${(s[k] / tot) * 100}%;background:${c}"></span>`).join("");
      show("virus-bar");
      show("engines-card");
      renderEngines();
      $("permalink").href = v.permalink;
    } else if (v.status === "unknown") {
      answer("virus-answer", "neutral", "Virus detected: UNKNOWN");
      $("virus-detail").textContent = "VirusTotal has never seen this exact file, so there is no antivirus record for it. Stage 2 still analysed its contents.";
      $("virus-actions").innerHTML = `<button class="btn" id="vt-submit">Submit file to VirusTotal for a full antivirus scan</button>
        <div class="small muted">The file is uploaded to VirusTotal and shared with its security community. Do not submit confidential files.</div>`;
      $("vt-submit").addEventListener("click", submitToVirusTotal);
      show("engines-card", false);
    } else {
      answer("virus-answer", "neutral", "Virus scan: NOT COMPLETED");
      $("virus-detail").textContent = v.error;
      show("engines-card", false);
    }
  }

  function renderEngines() {
    const only = $("only-detected").checked;
    const rows = state.virus.engines.filter((e) => !only || e.category === "malicious" || e.category === "suspicious");
    $("engines").innerHTML = rows.length
      ? rows.map((e) => `<tr><td>${esc(e.engine)}</td><td class="cat-${esc(e.category)}">${esc(e.category)}</td><td>${esc(e.result || "—")}</td></tr>`).join("")
      : `<tr><td colspan="3" class="muted">No engine flagged this file.</td></tr>`;
  }

  function renderAI() {
    const a = state.ai;
    const ok = a.status === "ok";
    if (ok) {
      const map = { malicious: ["bad", "Malicious content: YES"], suspicious: ["warn", "Malicious content: SUSPICIOUS"], safe: ["good", "Malicious content: NO"] };
      const [cls, text] = map[a.verdict] || map.suspicious;
      answer("ai-answer", cls, text);
      $("ai-detail").innerHTML = a.verdict === "safe"
        ? `No malicious behaviour found (risk ${a.risk_score}/100).`
        : `<strong>${esc(a.threat_type)}</strong> · risk ${a.risk_score}/100 · ${esc(a.confidence)} confidence`;
    } else {
      answer("ai-answer", "neutral", "AI analysis: NOT COMPLETED");
      $("ai-detail").textContent = a.error;
    }

    show("ai-summary-card", ok);
    if (ok) {
      $("chips").innerHTML = [`<span class="chip ${esc(a.verdict)}">${esc(a.verdict)}</span>`,
        `<span class="chip">confidence: ${esc(a.confidence)}</span>`,
        `<span class="chip">${esc(state.file.file_type)}</span>`].join("");
      $("summary").textContent = a.summary;
      $("recommendation").textContent = a.recommendation ? `Recommendation: ${a.recommendation}` : "";
    }

    const impact = ok ? a.execution_impact || [] : [];
    $("impact").innerHTML = impact.map((s) => `<li>${esc(s)}</li>`).join("");
    show("impact-card", impact.length > 0);

    const comps = ok ? a.malicious_components || [] : [];
    $("components").innerHTML = comps.map((c) => {
      const sev = ["high", "medium", "low"].includes(String(c.severity).toLowerCase()) ? String(c.severity).toLowerCase() : "medium";
      return `<div class="component"><div class="component-head"><span class="sev ${sev}">${sev}</span><strong>${esc(c.name)}</strong></div>
        ${c.location ? `<div class="component-loc">${esc(c.location)}</div>` : ""}<div>${esc(c.description)}</div></div>`;
    }).join("");
    show("components-card", comps.length > 0);

    const iocs = ok ? a.indicators || [] : [];
    $("indicators").innerHTML = iocs.map((i) =>
      `<tr><td>${esc(i.type)}</td><td class="mono">${esc(i.value)}</td><td>${esc(i.context ?? i.value_context ?? "")}</td></tr>`).join("");
    show("indicators-card", iocs.length > 0);
  }

  function renderFile() {
    const f = state.file;
    $("meta").innerHTML = [
      ["File name", esc(f.filename)], ["Detected type", esc(f.file_type)], ["Size", fmtSize(f.size)],
      ["SHA-256", `<span class="mono">${esc(f.sha256)}</span>`], ["MD5", `<span class="mono">${esc(f.md5)}</span>`],
    ].map(([k, val]) => `<dt>${k}</dt><dd>${val}</dd>`).join("");
    const obs = state.observations || [];
    $("observations").innerHTML = obs.map((o) => `<li>${esc(o)}</li>`).join("");
    show("obs-wrap", obs.length > 0);
    const ex = state.extraction || {};
    $("extract-size").textContent = `${(ex.characters || 0).toLocaleString()} characters${ex.truncated ? ", truncated" : ""}`;
    $("extract-preview").textContent = (ex.preview || "") + ((ex.characters || 0) > (ex.preview || "").length ? "\n\n[… preview shortened …]" : "");
  }

  function renderAll() {
    renderBanner(); renderVirus(); renderAI(); renderFile();
    stopProgress();
    show("report");
  }

  // ---------------- flows ----------------
  async function scan(file) {
    if (!file) return;
    currentFile = file;
    ["error", "report"].forEach((id) => show(id, false));
    progress("Uploading file…", `${file.name} · ${fmtSize(file.size)}`, STEPS);
    try {
      const form = new FormData();
      form.append("file", file);
      state = await api("/api/scan", { method: "POST", body: form });
      renderAll();
      $("banner").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      fail(err.message);
    } finally {
      fileInput.value = "";
    }
  }

  async function submitToVirusTotal() {
    const btn = $("vt-submit");
    btn.disabled = true;
    btn.textContent = "Uploading to VirusTotal…";
    try {
      const form = new FormData();
      form.append("file", currentFile);
      const sub = await api("/api/virus/submit", { method: "POST", body: form });
      if (sub.virus) { state.virus = sub.virus; return renderAll(); }
      const started = Date.now();
      for (;;) {
        btn.textContent = `Antivirus engines scanning… ${Math.round((Date.now() - started) / 1000)}s (usually 1–3 min)`;
        await sleep(20000); // stay within the free API's 4 requests/minute
        const r = await api(`/api/virus/analysis/${encodeURIComponent(sub.analysis_id)}`);
        if (r.status === "completed") { state.virus = r.virus; return renderAll(); }
        if (Date.now() - started > 10 * 60 * 1000) throw new Error("VirusTotal is taking too long. Scan the file again later.");
      }
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "Submit file to VirusTotal for a full antivirus scan";
      $("virus-detail").textContent = err.message;
    }
  }

  fileInput.addEventListener("change", () => scan(fileInput.files[0]));
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => scan(e.dataTransfer.files[0]));
  $("only-detected").addEventListener("change", renderEngines);

  fetch("/api/status").then((r) => r.json()).then((s) => {
    const missing = [];
    if (!s.virus_stage) missing.push("Stage 1 (set VT_API_KEY)");
    if (!s.ai_stage) missing.push("Stage 2 (set N8N_WEBHOOK_URL and N8N_SCANNER_KEY)");
    if (missing.length) { $("config-warning").textContent = `Not configured: ${missing.join("; ")} in the .env file.`; show("config-warning"); }
  }).catch(() => {});
})();
