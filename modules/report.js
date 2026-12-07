/**
 * modules/report.js — IOC extraction + SOC-style incident report builder
 *
 *   buildIocs()            called at the end of every scan; collects Indicators of Compromise
 *   buildIncidentReport()  turns a scan report into a structured, shareable incident record
 *   defangUrl()/defangDomain()  make indicators safe to paste into tickets/e-mail
 */
(function (root) {
  "use strict";
  const VERSION = "2.0.0";

  function defangUrl(u) {
    return String(u || "").replace(/^http/i, (m) => (m === "HTTP" ? "HXXP" : "hxxp")).replace(/\./g, "[.]");
  }
  function defangDomain(d) { return String(d || "").replace(/\./g, "[.]"); }
  function hostOf(u) { try { return new URL(u).hostname; } catch (e) { return null; } }

  function buildIocs(pageData, heuristics, extended, dmarc, virusTotal, domainAges) {
    const urls = new Map();
    const addUrl = (url, reason, source) => {
      if (!url || !/^https?:/i.test(url)) return;
      const cur = urls.get(url) || { url, reasons: [], sources: [] };
      if (reason && !cur.reasons.includes(reason)) cur.reasons.push(reason);
      if (source && !cur.sources.includes(source)) cur.sources.push(source);
      urls.set(url, cur);
    };
    for (const f of heuristics.flaggedLinks || []) addUrl(f.href, f.reason, "heuristics");
    for (const l of (extended.ml && extended.ml.topLinks) || []) if (l.prob >= 0.6) addUrl(l.href, `ML phishing probability ${Math.round(l.prob * 100)}%`, "on-device-ml");
    for (const r of (virusTotal && virusTotal.results) || []) if (r.malicious > 0 || r.suspicious > 0) addUrl(r.url, `VirusTotal: ${r.malicious} malicious / ${r.suspicious} suspicious`, "virustotal");
    for (const c of (extended.qr && extended.qr.codes) || []) if (c.kind === "url") addUrl(c.payload, "Decoded from QR code", "qr-scan");
    if (pageData.url && /^https?:/i.test(pageData.url) && !pageData.isGmail && (heuristics.score >= 35)) addUrl(pageData.url, "Page under analysis", "scan-target");

    const domainSet = new Set();
    for (const u of urls.keys()) { const h = hostOf(u); if (h) domainSet.add(h); }
    if (pageData.senderEmail) domainSet.add(pageData.senderEmail.split("@")[1]);
    const ageByDomain = new Map((domainAges || []).filter((a) => a && a.status === "checked").map((a) => [a.domain, a]));
    const domains = Array.from(domainSet).filter(Boolean).slice(0, 25).map((d) => {
      const reg = root.PGFeatures ? root.PGFeatures.registrableDomain(d) : d;
      const a = ageByDomain.get(reg) || null;
      return { domain: d, defanged: defangDomain(d), registrable: reg, created: a ? a.created : null, age_days: a ? a.ageDays : null, registrar: a ? a.registrar : null, registrar_abuse_email: a ? a.abuseEmail : null };
    });

    const vtFiles = new Map(((virusTotal && virusTotal.fileResults) || []).map((f) => [f.name, f]));
    const files = (heuristics.attachmentAudit || []).filter((a) => a.sha256 || a.riskLevel !== "Safe").map((a) => ({
      name: a.name, risk_level: a.riskLevel, issues: a.issues || [], sha256: a.sha256 || null, detected_type: a.magic || null,
      virustotal_malicious: vtFiles.has(a.name) ? vtFiles.get(a.name).malicious : null
    }));

    return {
      urls: Array.from(urls.values()).slice(0, 40).map((u) => Object.assign({ defanged: defangUrl(u.url) }, u)),
      domains,
      sender: pageData.senderEmail ? { email: pageData.senderEmail, display_name: pageData.senderDisplayName || null, defanged: pageData.senderEmail.replace("@", "[@]").replace(/\./g, "[.]") } : null,
      qr_payloads: ((extended.qr && extended.qr.codes) || []).map((c) => ({ kind: c.kind, payload: c.payload, defanged: c.kind === "url" ? defangUrl(c.payload) : c.payload })),
      files,
      favicon_sha256: extended.brand ? extended.brand.faviconSha256 : null,
      authentication: dmarc && dmarc.status === "checked" ? { domain: dmarc.domain, spf: dmarc.spfRecord || null, dmarc_policy: dmarc.hasDmarc ? dmarc.policy : null, has_dmarc: dmarc.hasDmarc, has_spf: dmarc.hasSpf } : null
    };
  }

  function mitreFor(report) {
    const t = [];
    const iocs = report.iocs || {};
    const ext = (report.signals && report.signals.extended) || {};
    if ((iocs.urls || []).length) t.push({ id: "T1566.002", name: "Phishing: Spearphishing Link" });
    if ((iocs.files || []).some((f) => f.risk_level !== "Safe")) t.push({ id: "T1566.001", name: "Phishing: Spearphishing Attachment" });
    if ((iocs.files || []).some((f) => /double extension/i.test((f.issues || []).join(" ")))) t.push({ id: "T1036.007", name: "Masquerading: Double File Extension" });
    if ((iocs.files || []).some((f) => /smuggling/i.test((f.issues || []).join(" ")))) t.push({ id: "T1027.006", name: "Obfuscated Files or Information: HTML Smuggling" });
    if (ext.brand && ext.brand.impersonating) t.push({ id: "T1598.003", name: "Phishing for Information: Spearphishing Link (credential harvesting)" });
    if ((report.threatPatterns && /credential/i.test(report.threatPatterns.attack_type || ""))) t.push({ id: "T1598.003", name: "Phishing for Information: Spearphishing Link (credential harvesting)" });
    if (t.length) t.push({ id: "T1204", name: "User Execution (victim must click/open)" });
    const seen = new Set();
    return t.filter((x) => (seen.has(x.id) ? false : seen.add(x.id)));
  }

  function buildIncidentReport(report) {
    const ext = (report.signals && report.signals.extended) || {};
    const ps = report.pageSummary || {};
    const iocs = report.iocs || { urls: [], domains: [], files: [], qr_payloads: [], sender: null };
    const abuse = Array.from(new Set((iocs.domains || []).map((d) => d.registrar_abuse_email).filter(Boolean)));
    const id = "PG-" + new Date().toISOString().slice(0, 10).replace(/-/g, "") + "-" + Math.random().toString(36).slice(2, 8).toUpperCase();

    return {
      schema: "phishguard-incident/1.0",
      report_id: id,
      generated_at: new Date().toISOString(),
      tool: { name: "PhishGuard AI", version: VERSION },
      summary: {
        verdict: report.verdict, risk_score: report.risk_score,
        attack_type: report.threatPatterns ? report.threatPatterns.attack_type : null,
        spoofed_brand: report.threatPatterns ? report.threatPatterns.spoofed_target : null,
        detection_route: ext.route ? ext.route.route : null
      },
      target: { page_url: ps.url, source_type: ps.sourceType, subject: ps.subject, sender_email: ps.senderEmail, scanned_at: report.scannedAt },
      iocs,
      sender_infrastructure: { sender_ip: null, note: "Browsers cannot read raw e-mail headers. Paste the 'Received' headers on the report page to add the originating IP and SPF/DKIM/DMARC results." },
      detection_evidence: {
        reasons: report.reasons || [],
        heuristic_findings: (report.signals && report.signals.heuristics && report.signals.heuristics.findings) || [],
        score_adjustments: ext.scoreAdjust || [],
        ml: ext.ml ? { status: ext.ml.status, page_probability: ext.ml.pageProb, max_link_probability: ext.ml.maxLinkProb, latency_ms: ext.ml.latencyMs } : null,
        hidden_text_injection: ext.injection || null,
        brand_impersonation: ext.brand ? { impersonating: ext.brand.impersonating, matches: ext.brand.matches } : null
      },
      mitre_attack: mitreFor(report),
      recommended_actions: [
        "Do not click links, scan QR codes or open attachments from this message/page.",
        "If credentials were entered, change that password immediately and enable multi-factor authentication.",
        "Report the message to your organisation's security team / mail provider as phishing.",
        "Block the listed domains and URLs at the mail gateway / DNS filter and hunt for other recipients."
      ],
      reporting_contacts: [
        { name: "CERT-In (India) incident reporting", contact: "incident@cert-in.org.in", note: "verify the current submission channel on cert-in.org.in before sending" },
        { name: "National Cyber Crime Reporting Portal (India)", contact: "https://cybercrime.gov.in" },
        { name: "Google Safe Browsing phishing report", contact: "https://safebrowsing.google.com/safebrowsing/report_phish/" },
        { name: "Microsoft unsafe-site report", contact: "https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site" }
      ].concat(abuse.map((a) => ({ name: "Registrar abuse contact (from RDAP)", contact: a }))),
      limitations: [
        "Domain age/registrar come from public RDAP and may be missing for some TLDs.",
        "QR codes in cross-origin images that block canvas access could not be decoded.",
        "Automated analysis can be wrong; a human analyst should confirm before takedown."
      ]
    };
  }

  root.PGReport = { buildIocs, buildIncidentReport, defangUrl, defangDomain };
  if (typeof module !== "undefined" && module.exports) module.exports = root.PGReport;
})(typeof self !== "undefined" ? self : globalThis);
