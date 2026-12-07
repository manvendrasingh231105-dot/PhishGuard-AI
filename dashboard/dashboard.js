(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const charts = {};
  const say = (t) => { $("msg").textContent = t; };

  function draw(key, canvasId, type, labels, data) {
    if (charts[key]) charts[key].destroy();
    if (typeof Chart === "undefined") { say("Chart.js failed to load (offline?). KPIs and tables still work."); return; }
    charts[key] = new Chart($(canvasId), { type, data: { labels, datasets: [{ data, borderWidth: 1, backgroundColor: ["#e03131","#f08c00","#3b5bdb","#2f9e44","#ae3ec9","#0c8599","#868e96","#c2255c"] }] }, options: { plugins: { legend: { display: type === "doughnut" } }, scales: type === "doughnut" ? {} : { y: { beginAtZero: true, ticks: { precision: 0 } } } } });
  }

  function render(events) {
    const a = PGAgg.aggregate(events);
    $("k-total").textContent = a.total;
    $("k-high").textContent = a.high;
    $("k-avg").textContent = a.avgScore;
    const local = a.routes.filter((r) => r.label.startsWith("local")).reduce((s, r) => s + r.count, 0);
    $("k-local").textContent = a.total ? Math.round((local / a.total) * 100) + "%" : "–";
    draw("time", "c-time", "line", a.byDay.map((d) => d.label), a.byDay.map((d) => d.count));
    draw("vec", "c-vec", "doughnut", a.byVector.map((d) => d.label), a.byVector.map((d) => d.count));
    draw("brand", "c-brand", "bar", a.topBrands.map((d) => d.label), a.topBrands.map((d) => d.count));
    const tb = $("t-dom").tBodies[0]; tb.textContent = "";
    for (const d of a.communityDomains) { const tr = tb.insertRow(); tr.insertCell().textContent = d.label; tr.insertCell().textContent = d.count; }
    if (!a.communityDomains.length) { const tr = tb.insertRow(); const c = tr.insertCell(); c.colSpan = 2; c.textContent = "No user-reported domains yet"; }
    say(`${events.length} events loaded.`);
  }

  $("btn-load").addEventListener("click", async () => {
    const base = $("sb-url").value.trim().replace(/\/+$/, ""), key = $("sb-key").value.trim();
    if (!/^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(base) || !key) return say("Enter a valid Supabase URL and anon key.");
    say("Loading…");
    try {
      const r = await fetch(`${base}/rest/v1/threat_events?select=*&order=created_at.desc&limit=5000`, { headers: { apikey: key, Authorization: "Bearer " + key } });
      if (!r.ok) throw new Error("HTTP " + r.status);
      render((await r.json()).map((e) => Object.assign({ ts: e.created_at }, e)));
    } catch (e) { say("Could not load: " + e.message); }
  });
  $("file").addEventListener("change", async (ev) => {
    const f = ev.target.files[0]; if (!f) return;
    try { const j = JSON.parse(await f.text()); render(Array.isArray(j) ? j : j.events || []); } catch (e) { say("Not a valid PhishGuard export: " + e.message); }
  });
  $("btn-demo").addEventListener("click", () => {
    const vec = ["Credential Harvesting", "Quishing", "Smishing", "Temp-Mail Sender", "Brand Impersonation", "Malicious Attachment"];
    const brands = ["microsoft", "paypal", "sbi", "amazon", "hdfc", null];
    const ev = [];
    for (let i = 0; i < 120; i++) ev.push({ ts: new Date(Date.now() - Math.floor(Math.random() * 14) * 864e5).toISOString(), domain: "demo" + (i % 9) + ".xyz", verdict: Math.random() > 0.4 ? "High Risk" : "Suspicious", risk_score: 40 + Math.floor(Math.random() * 60), vectors: [vec[i % vec.length]], spoofed_brand: brands[i % brands.length], detection_route: i % 3 ? "cloud-llm" : "local-phish", user_label: i % 5 === 0 ? "phishing" : null });
    render(ev); say("Showing RANDOM DEMO data, not real detections.");
  });
})();
