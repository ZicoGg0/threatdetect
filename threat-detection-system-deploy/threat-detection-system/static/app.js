(() => {
  const $ = (id) => document.getElementById(id);
  const fileInput = $("file");
  const drop = $("drop");
  let state = null;        // last scan response
  let currentFile = null;  // kept for the optional VirusTotal upload

  const STEPS = [
    [0, "Uploading"],
    [1200, "Checking VirusTotal"],
    [2500, "Analysing contents"],
    [20000, "Still analysing"],
  ];
  const SUBMIT_LABEL = "Submit to VirusTotal";

  const show = (id, on = true) => { $(id).hidden = !on; };
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtSize = (n) => {
    if (n == null) return "—";
    const u = ["B", "KB", "MB", "GB"]; let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
  };
  const shortHash = (h) => `sha256 ${h.slice(0, 6)}…${h.slice(-4)}`;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const tone = (verdict) => ({ malicious: "neg", suspicious: "warn", incomplete: "warn", safe: "pos", clean: "pos" }[verdict] || "");

  function setDot(id, t) { $(id).className = `dot ${t}`; }
  function ticks(el, stats, total) {
    const n = Math.max(total, 1);
    const cells = [];
    for (let i = 0; i < n; i++) {
      cells.push(i < stats.malicious ? '<i class="neg"></i>' : i < stats.malicious + stats.suspicious ? '<i class="warn"></i>' : "<i></i>");
    }
    el.innerHTML = cells.join("");
  }

  let timers = [];
  function progress(sub) {
    timers.forEach(clearTimeout);
    $("progress-sub").textContent = sub;
    timers = STEPS.map(([ms, text]) => setTimeout(() => { $("progress-title").textContent = text; }, ms));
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
    if (v.verdict === "malicious" || a.verdict === "malicious") return "malicious";
    if (v.verdict === "suspicious" || a.verdict === "suspicious") return "suspicious";
    if (v.verdict === "error" || a.verdict === "error") return "incomplete";
    return "safe";
  }
  function virusScore(v) {
    if (v.verdict === "malicious") return Math.min(100, Math.max(70, 50 + v.stats.malicious));
    if (v.verdict === "suspicious") return 40;
    return 0;
  }

  // ---------------- rendering ----------------
  function renderVerdict() {
    const v = state.virus, a = state.ai, f = state.file;
    const o = overall(v, a);
    const virusHit = v.verdict === "malicious" || v.verdict === "suspicious";
    const aiHit = a.verdict === "malicious" || a.verdict === "suspicious";

    $("v-tag").textContent = shortHash(f.sha256);
    $("v-name").textContent = f.filename;
    $("v-type").textContent = `${f.file_type} · ${fmtSize(f.size)}`;

    const status = { malicious: "Blocked", suspicious: "Review", incomplete: "Scan incomplete", safe: "Allowed" }[o];
    let title, sub = "";
    if (o === "malicious" || o === "suspicious") {
      title = virusHit && aiHit ? "Virus and harmful behaviour" : virusHit ? "Known virus" : "Harmful behaviour";
      const parts = [];
      if (virusHit) parts.push(`${v.stats.malicious} / ${v.total} engines${v.threat_label ? ` as ${v.threat_label}` : ""}${v.hit_source && v.hit_source !== "file" ? ` in ${v.hit_source}` : ""}`);
      if (aiHit) parts.push(`AI: ${a.threat_type || a.verdict}`);
      sub = parts.join(" · ");
    } else if (o === "incomplete") {
      title = "Not fully checked";
      sub = "One check did not finish. Try again shortly";
    } else {
      title = "No threats found";
      if (v.status === "unknown") sub = "Not in VirusTotal's database";
    }
    $("verdict").className = `card verdict ${o}`;
    setDot("v-dot", tone(o));
    $("v-status").textContent = status;
    $("v-title").textContent = title;
    $("v-sub").textContent = sub;

    const score = Math.max(a.status === "ok" ? a.risk_score : 0, v.status === "found" ? virusScore(v) : 0);
    const risk = $("v-risk");
    risk.textContent = o === "incomplete" && !virusHit && !aiHit ? "—" : String(score);
    risk.className = `risk-num mono ${tone(o)}-text`;
  }

  // files inside an archive that Stage 1 also looked up
  function membersHtml(v) {
    const list = v.members || [];
    if (!list.length) return "";
    const rows = list.map((m) => {
      const label = m.status === "found" ? `${m.stats.malicious} / ${m.total}` : m.status === "unknown" ? "Not in database" : "Not checked";
      const t = { malicious: "neg", suspicious: "warn", clean: "pos" }[m.verdict] || "";
      return `<li><span class="dot ${t}"></span><span class="mono">${esc(m.name)}</span><span class="meta">${label}</span></li>`;
    }).join("");
    return `<div class="members"><div class="meta">Inside the archive</div><ul>${rows}</ul></div>`;
  }

  function renderVirus() {
    const v = state.virus;
    show("s1-ticks", false);
    $("s1-actions").innerHTML = "";
    show("engines-card", false);
    if (v.status === "found") {
      const map = { malicious: ["neg", "Known virus found"], suspicious: ["warn", "Possible virus"], clean: ["pos", "No known virus"] };
      const [t, text] = map[v.verdict];
      setDot("s1-dot", t);
      $("s1-answer").textContent = text;
      const where = v.hit_source && v.hit_source !== "file" ? `In <span class="mono">${esc(v.hit_source)}</span> · ` : "";
      $("s1-detail").innerHTML = v.verdict === "clean"
        ? `0 / ${v.total} engines`
        : `${where}<span class="mono">${v.stats.malicious} / ${v.total}</span> engines${v.threat_label ? ` as <span class="mono">${esc(v.threat_label)}</span>` : ""}`;
      ticks($("s1-ticks"), v.stats, v.total);
      show("s1-ticks");
      show("engines-card");
      renderEngines();
      $("permalink").href = v.permalink;
      $("s1-actions").innerHTML = membersHtml(v);
    } else if (v.status === "unknown") {
      setDot("s1-dot", "");
      $("s1-answer").textContent = "Not in VirusTotal's database";
      $("s1-detail").textContent = "";
      $("s1-actions").innerHTML = `<button class="btn" id="vt-submit" type="button">${SUBMIT_LABEL}</button>
        <span class="meta">Uploads are public to VirusTotal users</span>${membersHtml(v)}`;
      $("vt-submit").addEventListener("click", submitToVirusTotal);
    } else {
      setDot("s1-dot", "warn");
      $("s1-answer").textContent = "Not completed";
      $("s1-detail").textContent = v.error;
      $("s1-actions").innerHTML = membersHtml(v);
    }
  }

  // a full VirusTotal scan replaces the file's own result but keeps the archive list
  function mergeVirus(nv) {
    const hit = nv.verdict === "malicious" || nv.verdict === "suspicious";
    return { ...nv, members: state.virus.members, file_status: nv.status, hit_source: hit ? "file" : null };
  }

  function renderEngines() {
    const only = $("only-detected").checked;
    const rows = state.virus.engines.filter((e) => !only || e.category === "malicious" || e.category === "suspicious");
    $("engines").innerHTML = rows.length
      ? rows.map((e) => `<tr><td>${esc(e.engine)}</td><td class="cat-${esc(e.category)}">${esc(e.category)}</td><td class="mono">${esc(e.result || "—")}</td></tr>`).join("")
      : `<tr><td colspan="3" class="meta">No detections</td></tr>`;
  }

  function renderAI() {
    const a = state.ai;
    const ok = a.status === "ok";
    if (ok) {
      const map = { malicious: ["neg", "Harmful behaviour found"], suspicious: ["warn", "Suspicious behaviour"], safe: ["pos", "No harmful behaviour found"] };
      const [t, text] = map[a.verdict] || map.suspicious;
      setDot("s2-dot", t);
      $("s2-answer").textContent = text;
      $("s2-detail").textContent = a.verdict === "safe" ? "" : a.threat_type || "";
      const m = a.model || {};
      const s2m = $("s2-model"); if (s2m) s2m.textContent = m.name || "";
      const facts = [
        ["Risk", `<span class="mono">${a.risk_score} / 100</span>`],
        ["Confidence", esc(a.confidence)],
      ];
      if (m.name) facts.push(["Model", `<span class="mono">${esc(m.name)}</span>${m.attempt === "backup" ? " (backup)" : ""}`]);
      if (m.attempt === "backup" && a.primary_error) facts.push(["Primary", esc(a.primary_error)]);
      $("s2-facts").innerHTML = facts.map(([k, val]) => `<dt>${k}</dt><dd>${val}</dd>`).join("");
    } else {
      setDot("s2-dot", "warn");
      $("s2-answer").textContent = "Not completed";
      $("s2-detail").textContent = a.error;
      $("s2-facts").innerHTML = "";
    }

    show("ai-card", ok);
    if (!ok) return;
    $("ai-summary").textContent = a.summary;
    $("ai-rec").textContent = a.recommendation || "";

    const impact = a.execution_impact || [];
    $("impact").innerHTML = impact.map((s) => `<li><span>${esc(s)}</span></li>`).join("");
    show("impact-wrap", impact.length > 0);

    const comps = a.malicious_components || [];
    $("components").innerHTML = comps.map((c) => {
      const sev = ["high", "medium", "low"].includes(String(c.severity).toLowerCase()) ? String(c.severity).toLowerCase() : "medium";
      const t = { high: "neg", medium: "warn", low: "" }[sev];
      return `<li>
        <div class="row-head"><span class="dot ${t}"></span>${esc(c.name)}<span class="row-sev ${t}-text">${sev} severity</span></div>
        ${c.location ? `<div class="row-loc">${esc(c.location)}</div>` : ""}
        <div class="row-desc">${esc(c.description)}</div>
      </li>`;
    }).join("");
    show("comp-wrap", comps.length > 0);

    const iocs = a.indicators || [];
    $("indicators").innerHTML = iocs.map((i) =>
      `<tr><td>${esc(i.type)}</td><td class="mono">${esc(i.value)}</td><td>${esc(i.context ?? i.value_context ?? "")}</td></tr>`).join("");
    show("ioc-wrap", iocs.length > 0);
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
    renderVerdict(); renderVirus(); renderAI(); renderFile();
    stopProgress();
    show("report");
  }

  // ---------------- flows ----------------
  async function scan(file) {
    if (!file) return;
    currentFile = file;
    ["error", "report"].forEach((id) => show(id, false));
    progress(`${file.name} · ${fmtSize(file.size)}`);
    try {
      const form = new FormData();
      form.append("file", file);
      state = await api("/api/scan", { method: "POST", body: form });
      renderAll();
      $("report").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      fail(err.message);
    } finally {
      fileInput.value = "";
    }
  }

  async function submitToVirusTotal() {
    const btn = $("vt-submit");
    btn.disabled = true;
    btn.textContent = "Uploading to VirusTotal";
    try {
      const form = new FormData();
      form.append("file", currentFile);
      const sub = await api("/api/virus/submit", { method: "POST", body: form });
      if (sub.virus) { state.virus = mergeVirus(sub.virus); return renderAll(); }
      const started = Date.now();
      for (;;) {
        btn.textContent = `Scanning · ${Math.round((Date.now() - started) / 1000)}s`;
        await sleep(20000); // stay within the free API's 4 requests per minute
        const r = await api(`/api/virus/analysis/${encodeURIComponent(sub.analysis_id)}`);
        if (r.status === "completed") { state.virus = mergeVirus(r.virus); return renderAll(); }
        if (Date.now() - started > 10 * 60 * 1000) throw new Error("VirusTotal timed out. Try again later");
      }
    } catch (err) {
      btn.disabled = false;
      btn.textContent = SUBMIT_LABEL;
      $("s1-detail").textContent = err.message;
    }
  }

  fileInput.addEventListener("change", () => scan(fileInput.files[0]));
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => scan(e.dataTransfer.files[0]));
  $("only-detected").addEventListener("change", renderEngines);


  fetch("/api/status").then((r) => r.json()).then((s) => {
    const missing = [];
    if (!s.virus_stage) missing.push("VT_API_KEY");
    if (!s.ai_stage) missing.push("N8N_WEBHOOK_URL, N8N_SCANNER_KEY");
    if (missing.length) { $("config-warning").textContent = `Missing ${missing.join(", ")}`; show("config-warning"); }
  }).catch(() => {});
})();
