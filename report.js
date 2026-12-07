/**
 * report.js — renders a stored incident report (report.html?id=PG-...) and handles export.
 * All data is written with textContent (never innerHTML) because indicators come from
 * attacker-controlled pages.
 */
(async function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const id = new URLSearchParams(location.search).get("id");
  const store = await chrome.storage.local.get(["incidentReports"]);
  const rep = id && store.incidentReports ? store.incidentReports[id] : null;
  if (!rep) {
    $("meta-line").textContent = "Report not found. Generate it again from the PhishGuard popup.";
    return;
  }
  let current = rep;

  function li(parent, text) { const n = document.createElement("li"); n.textContent = text; parent.appendChild(n); }
  function row(tbody, cells) {
    const tr = document.createElement("tr");
    for (const c of cells) { const td = document.createElement("td"); td.textContent = c === null || c === undefined || c === "" ? "—" : String(c); tr.appendChild(td); }
    tbody.appendChild(tr);
  }
  function kv(dl, k, v) {
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = v === null || v === undefined || v === "" ? "—" : String(v);
    dl.appendChild(dt); dl.appendChild(dd);
  }

  $("meta-line").textContent = `${rep.report_id} · generated ${new Date(rep.generated_at).toLocaleString()} · ${rep.tool.name} v${rep.tool.version}`;

  const sum = $("summary");
  const badge = document.createElement("span");
  badge.className = "badge " + (rep.summary.verdict === "High Risk" ? "high" : rep.summary.verdict === "Suspicious" ? "sus" : "safe");
  badge.textContent = `${rep.summary.verdict} · ${rep.summary.risk_score}/100`;
  const h = document.createElement("h2"); h.textContent = "Summary"; sum.appendChild(h); sum.appendChild(badge);
  const dl = document.createElement("dl"); dl.className = "kv"; sum.appendChild(dl);
  kv(dl, "Attack type", rep.summary.attack_type);
  kv(dl, "Impersonated brand", rep.summary.spoofed_brand);
  kv(dl, "Detection route", rep.summary.detection_route);
  kv(dl, "Page / source", rep.target.page_url);
  kv(dl, "Subject", rep.target.subject);
  kv(dl, "Sender", rep.target.sender_email);
  kv(dl, "Scanned at", rep.target.scanned_at);

  for (const u of rep.iocs.urls || []) li($("ioc-urls"), `${u.defanged}   —   ${(u.reasons || []).join("; ")}`);
  if (!(rep.iocs.urls || []).length) li($("ioc-urls"), "None extracted");
  for (const d of rep.iocs.domains || []) row($("ioc-domains").tBodies[0], [d.defanged, d.created ? d.created.slice(0, 10) : null, d.age_days, d.registrar, d.registrar_abuse_email]);
  $("ioc-sender").textContent = rep.iocs.sender ? `${rep.iocs.sender.defanged}${rep.iocs.sender.display_name ? "  (display name: " + rep.iocs.sender.display_name + ")" : ""}` : "—";
  for (const q of rep.iocs.qr_payloads || []) li($("ioc-qr"), `[${q.kind}] ${q.defanged}`);
  if (!(rep.iocs.qr_payloads || []).length) li($("ioc-qr"), "None decoded");
  for (const f of rep.iocs.files || []) row($("ioc-files").tBodies[0], [f.name, f.risk_level, f.detected_type, f.sha256, f.virustotal_malicious === null ? null : `${f.virustotal_malicious} malicious`]);

  for (const r of rep.detection_evidence.reasons || []) li($("evidence"), r);
  for (const a of rep.detection_evidence.score_adjustments || []) li($("adjustments"), `${a.label}: +${a.points}`);
  if (!(rep.detection_evidence.score_adjustments || []).length) li($("adjustments"), "No extended-layer adjustments");
  for (const m of rep.mitre_attack || []) li($("mitre"), `${m.id} — ${m.name}`);
  if (!(rep.mitre_attack || []).length) li($("mitre"), "No techniques mapped");
  for (const a of rep.recommended_actions || []) li($("actions"), a);
  for (const c of rep.reporting_contacts || []) li($("contacts"), `${c.name}: ${c.contact}${c.note ? " (" + c.note + ")" : ""}`);
  $("limits").textContent = "Limitations: " + (rep.limitations || []).join(" ");

  // ---- header parsing (runs locally, optional) ----
  $("btn-parse").addEventListener("click", () => {
    const text = $("headers").value;
    const ips = Array.from(text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)).map((m) => m[0])
      .filter((ip) => !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip));
    const auth = {};
    for (const k of ["spf", "dkim", "dmarc"]) { const m = text.match(new RegExp("\\b" + k + "=(\\w+)", "i")); if (m) auth[k] = m[1].toLowerCase(); }
    const receivedLines = text.split(/\r?\n/).filter((l) => /^received:/i.test(l)).length;
    const origin = ips.length ? ips[ips.length - 1] : null;
    current = Object.assign({}, rep, {
      sender_infrastructure: { sender_ip: origin, all_public_ips_in_headers: Array.from(new Set(ips)), received_hops: receivedLines, authentication_results: auth, note: "Parsed locally from pasted headers." }
    });
    $("header-result").textContent = origin || Object.keys(auth).length
      ? `Originating IP (earliest public hop): ${origin || "not found"}\nSPF=${auth.spf || "?"}  DKIM=${auth.dkim || "?"}  DMARC=${auth.dmarc || "?"}  hops=${receivedLines}`
      : "No public IP or authentication results found in the pasted text.";
  });

  $("btn-json").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(current, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${rep.report_id}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  });
  $("btn-print").addEventListener("click", () => window.print());
  $("btn-copy").addEventListener("click", async () => {
    const lines = [
      `Subject: Phishing report ${rep.report_id}`, "",
      "Hello Abuse Team,", "",
      "The following phishing resources were identified by an automated analysis and should be taken down / blocked.", "",
      "URLs (defanged):", ...(rep.iocs.urls || []).map((u) => "  " + u.defanged),
      "", "Domains:", ...(rep.iocs.domains || []).map((d) => `  ${d.defanged}${d.created ? " (registered " + d.created.slice(0, 10) + ")" : ""}`),
      "", `Verdict: ${rep.summary.verdict} (${rep.summary.risk_score}/100), ${rep.summary.attack_type || "phishing"}`,
      `Impersonated brand: ${rep.summary.spoofed_brand || "n/a"}`,
      current.sender_infrastructure && current.sender_infrastructure.sender_ip ? `Originating IP: ${current.sender_infrastructure.sender_ip}` : "",
      "", "Evidence:", ...(rep.detection_evidence.reasons || []).map((r) => "  - " + r), "",
      `Detected ${rep.generated_at} by ${rep.tool.name} v${rep.tool.version}. Please confirm manually before action.`
    ];
    await navigator.clipboard.writeText(lines.filter((l) => l !== undefined).join("\n"));
    $("btn-copy").textContent = "✓ Copied";
    setTimeout(() => ($("btn-copy").textContent = "✉ Copy abuse e-mail"), 1800);
  });
})();
