/** dashboard/aggregate.js — pure aggregation helpers (unit-tested in Node, used by the page). */
(function (root) {
  "use strict";
  function dayKey(ts) { return String(ts).slice(0, 10); }
  function countBy(items, fn) {
    const m = new Map();
    for (const it of items) for (const k of [].concat(fn(it)).filter(Boolean)) m.set(k, (m.get(k) || 0) + 1);
    return Array.from(m, ([label, count]) => ({ label, count })).sort((a, b) => b.count - a.count);
  }
  function aggregate(events) {
    const threats = events.filter((e) => e.verdict && e.verdict !== "Safe");
    const byDay = countBy(threats, (e) => dayKey(e.ts || e.created_at || "")).sort((a, b) => a.label.localeCompare(b.label));
    const reported = events.filter((e) => e.user_label === "phishing" && e.domain);
    return {
      total: threats.length,
      high: threats.filter((e) => e.verdict === "High Risk").length,
      avgScore: threats.length ? Math.round(threats.reduce((a, e) => a + (e.risk_score || 0), 0) / threats.length) : 0,
      byDay,
      byVector: countBy(threats, (e) => e.vectors || []),
      topBrands: countBy(threats, (e) => (e.spoofed_brand && e.spoofed_brand !== "None" ? String(e.spoofed_brand).toLowerCase() : null)).slice(0, 8),
      communityDomains: countBy(reported, (e) => e.domain).slice(0, 10),
      routes: countBy(threats, (e) => e.detection_route)
    };
  }
  const api = { aggregate, countBy };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.PGAgg = api;
})(typeof self !== "undefined" ? self : globalThis);
