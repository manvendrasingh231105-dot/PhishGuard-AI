/**
 * modules/telemetry.js — local threat log + optional anonymous Supabase telemetry
 *
 * ALWAYS (local only): keeps aggregate counters and a capped log of non-safe scans in
 * chrome.storage.local so the popup/dashboard can show history without any server.
 *
 * OPT-IN (Settings -> "Share anonymous threat telemetry"): POSTs one small JSON row per
 * non-safe scan to YOUR Supabase project. Only the registrable domain, verdict, score,
 * attack vectors and brand are sent — never page text, e-mail content, full URLs or the
 * sender's address.
 */
(function (root) {
  "use strict";
  const LOG_CAP = 500;

  function vectorsFor(report) {
    const v = new Set();
    const ext = (report.signals && report.signals.extended) || {};
    const h = (report.signals && report.signals.heuristics) || {};
    const disify = (report.signals && report.signals.disify) || {};
    const attack = ((report.threatPatterns && report.threatPatterns.attack_type) || "").toLowerCase();
    if (ext.qr && ext.qr.flagged > 0) v.add("Quishing");
    if (ext.injection && ext.injection.detected) v.add("Prompt Injection");
    if (ext.brand && ext.brand.impersonating) v.add("Brand Impersonation");
    if (attack.includes("credential") || (h.pageSignals && h.pageSignals.hasPasswordInput && (h.pageSignals.externalFormActions || []).length)) v.add("Credential Harvesting");
    if (attack.includes("smish") || report.pageSummary && report.pageSummary.sourceType === "sms") v.add("Smishing");
    if (disify.disposable) v.add("Temp-Mail Sender");
    if ((h.riskyAttachments || []).length) v.add("Malicious Attachment");
    if ((h.lookalikeLinks || []).length || attack.includes("typosquat") || attack.includes("spoof")) v.add("Typosquat / Spoof");
    if ((h.flaggedLinks || []).length && v.size === 0) v.add("Malicious Link");
    if (v.size === 0 && (report.verdict !== "Safe")) v.add("Other Suspicious");
    return Array.from(v);
  }

  function primaryDomain(report) {
    const ps = report.pageSummary || {};
    try {
      const host = ps.sourceType && ps.sourceType.startsWith("gmail") ? (ps.senderEmail || "").split("@")[1] : new URL(ps.url).hostname;
      return host ? (root.PGFeatures ? root.PGFeatures.registrableDomain(host.toLowerCase()) : host) : null;
    } catch (e) { return null; }
  }

  async function getClientId() {
    const s = await chrome.storage.local.get(["clientId"]);
    if (s.clientId) return s.clientId;
    const id = crypto.randomUUID();
    await chrome.storage.local.set({ clientId: id });
    return id;
  }

  async function postRemote(row) {
    const s = await chrome.storage.local.get(["telemetryOptIn", "supabaseUrl", "supabaseKey"]);
    if (!s.telemetryOptIn || !s.supabaseUrl || !s.supabaseKey) return { sent: false, reason: "not-enabled" };
    try {
      const resp = await fetch(s.supabaseUrl.replace(/\/+$/, "") + "/rest/v1/threat_events", {
        method: "POST",
        headers: { "Content-Type": "application/json", apikey: s.supabaseKey, Authorization: "Bearer " + s.supabaseKey, Prefer: "return=minimal" },
        body: JSON.stringify(row)
      });
      return { sent: resp.ok, status: resp.status };
    } catch (e) {
      return { sent: false, reason: "network" };
    }
  }

  async function recordScan(report) {
    try {
      const ext = (report.signals && report.signals.extended) || {};
      const stats = (await chrome.storage.local.get(["scanStats"])).scanStats || { total: 0, safe: 0, suspicious: 0, high: 0 };
      stats.total += 1;
      if (report.verdict === "High Risk") stats.high += 1; else if (report.verdict === "Suspicious") stats.suspicious += 1; else stats.safe += 1;
      await chrome.storage.local.set({ scanStats: stats });
      if (report.verdict === "Safe") return;

      const entry = {
        ts: new Date().toISOString(),
        domain: primaryDomain(report),
        verdict: report.verdict,
        risk_score: report.risk_score,
        attack_type: report.threatPatterns ? report.threatPatterns.attack_type : null,
        vectors: vectorsFor(report),
        spoofed_brand: (report.threatPatterns && report.threatPatterns.spoofed_target && report.threatPatterns.spoofed_target !== "None") ? report.threatPatterns.spoofed_target : (ext.brand && ext.brand.matches && ext.brand.matches[0] ? ext.brand.matches[0].brand : null),
        ml_prob: ext.ml && ext.ml.status === "checked" ? Math.max(ext.ml.pageProb || 0, ext.ml.maxLinkProb || 0) : null,
        domain_age_days: (ext.domainAges || []).find((a) => a && a.ageDays !== null && a.ageDays !== undefined) ? ext.domainAges.find((a) => a && a.ageDays !== null && a.ageDays !== undefined).ageDays : null,
        detection_route: ext.route ? ext.route.route : null,
        user_label: null
      };
      const log = (await chrome.storage.local.get(["threatLog"])).threatLog || [];
      log.unshift(entry);
      await chrome.storage.local.set({ threatLog: log.slice(0, LOG_CAP) });
      await postRemote(Object.assign({ client_id: await getClientId() }, entry, { ts: undefined }));
    } catch (e) { /* telemetry must never break a scan */ }
  }

  async function recordFeedback(label, report) {
    try {
      const log = (await chrome.storage.local.get(["threatLog"])).threatLog || [];
      const domain = primaryDomain(report);
      const hit = log.find((e) => e.domain === domain && !e.user_label);
      if (hit) { hit.user_label = label; await chrome.storage.local.set({ threatLog: log }); }
      if (label === "phishing") {
        await postRemote({ client_id: await getClientId(), domain, verdict: report.verdict, risk_score: report.risk_score, attack_type: report.threatPatterns ? report.threatPatterns.attack_type : null, vectors: vectorsFor(report), spoofed_brand: null, ml_prob: null, domain_age_days: null, detection_route: null, user_label: "phishing" });
      }
    } catch (e) { /* ignore */ }
  }

  async function exportLog() {
    const s = await chrome.storage.local.get(["threatLog", "scanStats"]);
    return { schema: "phishguard-threat-log/1", exported_at: new Date().toISOString(), stats: s.scanStats || null, events: s.threatLog || [] };
  }

  root.PGTelemetry = { recordScan, recordFeedback, exportLog, vectorsFor, primaryDomain };
  if (typeof module !== "undefined" && module.exports) module.exports = root.PGTelemetry;
})(typeof self !== "undefined" ? self : globalThis);
