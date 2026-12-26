// SQLi Kalkanı – arayüz mantığı (saf JavaScript, kütüphane yok)
const $ = (s) => document.querySelector(s);
const api = async (url, opts = {}) => {
  const r = await fetch(url, { headers: { "Content-Type": "application/json" }, ...opts });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
};
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pct = (x, d = 2) => (x * 100).toFixed(d) + "%";
const toast = (msg) => { const t = $("#toast"); t.textContent = msg; t.classList.add("show"); setTimeout(() => t.classList.remove("show"), 2200); };

// ---------- Sekmeler ----------
function show(screen) {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.screen === screen));
  document.querySelectorAll(".screen").forEach((s) => s.classList.toggle("active", s.id === "screen-" + screen));
  if (screen === "perf") loadMetrics();
  if (screen === "history") loadHistory();
}
document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => show(b.dataset.screen)));

// ---------- 4.1 Girdi: yazarken anlık değerlendirme ----------
const LEVEL_TEXT = {
  low: ["✅", "Belirgin bir tehlike görünmüyor"],
  medium: ["⚠️", "Şüpheli kalıp var"],
  high: ["🚨", "TEHLİKE: SQL Injection kalıpları tespit edildi!"],
};
let timer = null, lastLevel = "low", audioCtx = null;

function beep() {
  if (!$("#sound").checked) return;
  audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
  const o = audioCtx.createOscillator(), g = audioCtx.createGain();
  o.type = "square"; o.frequency.value = 880; g.gain.value = 0.05;
  o.connect(g); g.connect(audioCtx.destination); o.start(); o.stop(audioCtx.currentTime + 0.18);
}

async function liveCheck() {
  const q = $("#query").value;
  const wrap = $("#input-wrap");
  if (!q.trim()) { wrap.className = "input-wrap risk-low"; $("#live-icon").textContent = "✅"; $("#live-text").textContent = "Henüz girdi yok"; lastLevel = "low"; return; }
  try {
    const r = await api("/api/quick-check", { method: "POST", body: JSON.stringify({ query: q }) });
    const [icon, text] = LEVEL_TEXT[r.level];
    wrap.className = "input-wrap"; void wrap.offsetWidth; // titreşim animasyonunu yeniden tetikle
    wrap.classList.add("risk-" + r.level);
    $("#live-icon").textContent = icon;
    $("#live-text").textContent = text + (r.flags.length ? " — " + r.flags.join(", ") : "") + `  (${r.elapsed_ms} ms)`;
    if (r.level === "high" && lastLevel !== "high") beep();
    lastLevel = r.level;
  } catch (e) { $("#live-text").textContent = "Sunucuya ulaşılamadı"; }
}
$("#query").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(liveCheck, 150); });
document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => { $("#query").value = c.textContent; liveCheck(); }));

// ---------- 4.2 Tam analiz ve sonuç ----------
async function analyze() {
  const q = $("#query").value;
  if (!q.trim()) { toast("Önce bir sorgu yazın"); return; }
  const btn = $("#analyze-btn"); btn.disabled = true; btn.textContent = "Analiz ediliyor...";
  try {
    const r = await api("/api/analyze", { method: "POST", body: JSON.stringify({ query: q }) });
    renderResult(r); show("result");
  } catch (e) { toast("Analiz başarısız: " + e.message); }
  finally { btn.disabled = false; btn.textContent = "🔍 Tam Analizi Başlat"; }
}
$("#analyze-btn").addEventListener("click", analyze);
$("#query").addEventListener("keydown", (e) => { if (e.key === "Enter" && e.ctrlKey) analyze(); });

function highlight(text, hits) {
  // Çakışan aralıkları birleştirip işaretle
  const ranges = hits.map((h) => [h.start, h.end]).sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const r of ranges) { const l = merged[merged.length - 1]; if (l && r[0] <= l[1]) l[1] = Math.max(l[1], r[1]); else merged.push([...r]); }
  let out = "", pos = 0;
  for (const [s, e] of merged) { out += esc(text.slice(pos, s)) + "<mark>" + esc(text.slice(s, e)) + "</mark>"; pos = e; }
  return out + esc(text.slice(pos));
}

function renderResult(r) {
  $("#result-empty").classList.add("hidden"); $("#result").classList.remove("hidden");
  const v = $("#verdict");
  v.className = "verdict " + (r.is_sqli ? "bad" : "ok");
  v.textContent = r.is_sqli ? "🚨 SQL Injection saldırısı tespit edildi" : "✅ Güvenli: saldırı tespit edilmedi";
  $("#r-conf").textContent = pct(r.confidence, 1);
  $("#r-conf-bar").style.width = pct(r.confidence, 1);
  $("#r-sev").innerHTML = `<span class="sev-${r.severity.label}">${r.severity.label}</span>`;
  $("#r-sev-dots").innerHTML = [1, 2, 3, 4].map((i) => `<span class="${i <= r.severity.level ? "on" + r.severity.level : ""}"></span>`).join("");
  $("#r-prob").textContent = pct(r.probability, 1);
  $("#r-model").textContent = `${r.model} · ${r.elapsed_ms} ms`;
  $("#r-query").innerHTML = highlight(r.query, r.suspicious_elements);
  const sevName = { 1: "Düşük", 2: "Orta", 3: "Yüksek" };
  $("#r-hits").innerHTML = r.suspicious_elements.length
    ? r.suspicious_elements.map((h) => `<tr><td>${esc(h.rule)}</td><td><code>${esc(h.match)}</code></td>
        <td class="sev-${sevName[h.weight]}">${sevName[h.weight]}</td><td>${esc(h.description)}</td></tr>`).join("")
    : `<tr><td colspan="4" class="muted">Kural tabanlı kontrolde şüpheli unsur bulunmadı.</td></tr>`;
  $("#r-feat-wrap").classList.toggle("hidden", !r.model_features.length);
  $("#r-feat").innerHTML = r.model_features.map((f) => `<span title="katkı: ${f.weight}">${esc(f.ngram)}</span>`).join("");
}

// ---------- 4.3 Model performans ----------
let metricsCache = null;
async function loadMetrics() {
  if (!metricsCache) metricsCache = await api("/api/metrics");
  const m = metricsCache, names = Object.keys(m.models);
  $("#best").innerHTML = `🏆 <b>En iyi model: ${esc(m.best_model)}</b><br>${esc(m.reason)}<br>
    <span class="muted">Veri: ${m.dataset_size} sorgu (eğitim ${m.train_size} / test ${m.test_size})</span>`;
  $("#perf-body").innerHTML = names.map((n) => {
    const x = m.models[n];
    return `<tr class="${n === m.best_model ? "best-row" : ""}"><td>${n === m.best_model ? "🏆 " : ""}${esc(n)}</td>
      <td>${pct(x.accuracy)}</td><td>${pct(x.precision)}</td><td>${pct(x.recall)}</td><td>${x.f1.toFixed(4)}</td>
      <td>${x.roc_auc.toFixed(4)}</td><td>${pct(x.false_positive_rate)}</td><td>${x.control.f1.toFixed(3)}</td>
      <td>${x.train_seconds.toFixed(1)}</td><td>${x.inference_ms_per_query.toFixed(3)}</td></tr>`;
  }).join("");
  drawChart(m, names);
  const [[tn, fp], [fn, tp]] = m.models[m.best_model].confusion_matrix;
  $("#cm").innerHTML = `<div class="cm"><div class="h"></div><div class="h">Tahmin: Güvenli</div><div class="h">Tahmin: SQLi</div>
    <div class="h">Gerçek: Güvenli</div><div class="tn">${tn}</div><div class="fp">${fp}</div>
    <div class="h">Gerçek: SQLi</div><div class="fn">${fn}</div><div class="tp">${tp}</div></div>
    <p class="muted">Yeşil: doğru tahmin · Kırmızı: yanlış alarm (sağ üst) ve kaçırılan saldırı (sol alt)</p>`;
}

function drawChart(m, names) {
  const cv = $("#chart"), ctx = cv.getContext("2d");
  const keys = [["precision", "Precision"], ["recall", "Recall"], ["f1", "F1"], ["roc_auc", "ROC-AUC"], ["control_f1", "Kontrol F1"]];
  const colors = ["#38bdf8", "#22c55e", "#f59e0b", "#a78bfa", "#f472b6"];
  const val = (x, k) => (k === "control_f1" ? x.control.f1 : x[k]);
  const W = cv.width, H = cv.height, pad = { l: 46, r: 10, t: 14, b: 44 };
  const ymin = 0.8, ymax = 1.0;
  ctx.clearRect(0, 0, W, H); ctx.font = "12px Segoe UI"; ctx.fillStyle = "#94a3b8"; ctx.strokeStyle = "#24324f";
  for (let i = 0; i <= 4; i++) {
    const v = ymin + (ymax - ymin) * i / 4, y = H - pad.b - (H - pad.t - pad.b) * i / 4;
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(W - pad.r, y); ctx.stroke();
    ctx.fillText(v.toFixed(2), 8, y + 4);
  }
  const gw = (W - pad.l - pad.r) / names.length, bw = (gw * 0.8) / keys.length;
  names.forEach((n, gi) => {
    keys.forEach(([k], ki) => {
      const v = Math.max(val(m.models[n], k), ymin);
      const h = (H - pad.t - pad.b) * (v - ymin) / (ymax - ymin);
      ctx.fillStyle = colors[ki];
      ctx.fillRect(pad.l + gi * gw + gw * 0.1 + ki * bw, H - pad.b - h, bw - 2, h);
    });
    ctx.fillStyle = n === m.best_model ? "#38bdf8" : "#cbd5e1";
    ctx.textAlign = "center"; ctx.fillText((n === m.best_model ? "🏆 " : "") + n, pad.l + gi * gw + gw / 2, H - pad.b + 20); ctx.textAlign = "left";
  });
  $("#legend").innerHTML = keys.map(([, l], i) => `<span><i style="background:${colors[i]}"></i>${l}</span>`).join("") +
    `<span>(eksen 0.80'den başlar; 0.80 altı değerler tabanda gösterilir)</span>`;
}

// ---------- 4.4 Geçmiş ----------
let hTimer = null;
async function loadHistory() {
  const p = new URLSearchParams();
  if ($("#h-search").value) p.set("search", $("#h-search").value);
  if ($("#h-filter").value) p.set("result", $("#h-filter").value);
  const r = await api("/api/history?" + p);
  $("#h-count").textContent = `${r.count} kayıt`;
  $("#h-body").innerHTML = r.items.length ? r.items.map((h) => `<tr><td>${h.id}</td><td>${h.created_at}</td>
      <td><code>${esc(h.query)}</code></td>
      <td><span class="badge ${h.is_sqli ? "bad" : "ok"}">${h.is_sqli ? "SQL Injection" : "Güvenli"}</span></td>
      <td>${pct(h.confidence, 1)}</td><td class="sev-${h.severity}">${h.severity}</td>
      <td><button class="del" data-id="${h.id}" title="Sil">✕</button></td></tr>`).join("")
    : `<tr><td colspan="7" class="muted">Kayıt yok.</td></tr>`;
  document.querySelectorAll(".del").forEach((b) => b.addEventListener("click", async () => {
    await api("/api/history/" + b.dataset.id, { method: "DELETE" }); loadHistory();
  }));
}
$("#h-search").addEventListener("input", () => { clearTimeout(hTimer); hTimer = setTimeout(loadHistory, 200); });
$("#h-filter").addEventListener("change", loadHistory);
$("#h-clear").addEventListener("click", async () => {
  if (!confirm("Tüm analiz geçmişi silinsin mi?")) return;
  const r = await api("/api/history", { method: "DELETE" });
  toast(`${r.deleted} kayıt silindi`); loadHistory();
});
