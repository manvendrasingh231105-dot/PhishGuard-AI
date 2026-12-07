/**
 * modules/intel.js — Network intelligence helpers (service worker)
 *   - lookupDomainAge(domain): registration date, age in days, registrar via RDAP (cached 7 days)
 *   - resolveLink(href): unwraps google.com/url?q= style wrappers and follows redirects
 *     to the final destination, plus domain age and on-device ML probability
 */
(function (root) {
  "use strict";
  const RDAP_TTL_MS = 7 * 24 * 3600 * 1000;

  function fetchWithTimeout(url, options, ms) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), ms);
    return fetch(url, Object.assign({}, options, { signal: ctl.signal })).finally(() => clearTimeout(timer));
  }

  function parseRdap(json) {
    const events = Array.isArray(json.events) ? json.events : [];
    const reg = events.find((e) => e.eventAction === "registration");
    const exp = events.find((e) => e.eventAction === "expiration");
    let registrar = null;
    let abuseEmail = null;
    for (const ent of json.entities || []) {
      const roles = ent.roles || [];
      const vcard = (ent.vcardArray && ent.vcardArray[1]) || [];
      if (roles.includes("registrar")) {
        const fn = vcard.find((v) => v[0] === "fn");
        registrar = fn ? fn[3] : (ent.handle || null);
        for (const sub of ent.entities || []) {
          if ((sub.roles || []).includes("abuse")) {
            const em = ((sub.vcardArray && sub.vcardArray[1]) || []).find((v) => v[0] === "email");
            if (em) abuseEmail = em[3];
          }
        }
      }
    }
    const created = reg ? reg.eventDate : null;
    const ageDays = created ? Math.floor((Date.now() - Date.parse(created)) / 86400000) : null;
    return { created, expires: exp ? exp.eventDate : null, ageDays: Number.isFinite(ageDays) ? ageDays : null, registrar, abuseEmail };
  }

  async function lookupDomainAge(domain) {
    const d = String(domain || "").toLowerCase().replace(/^www\./, "");
    if (!d || !d.includes(".") || /^\d+\.\d+\.\d+\.\d+$/.test(d)) return { status: "skipped", domain: d };
    const reg = root.PGFeatures ? root.PGFeatures.registrableDomain(d) : d;

    const key = "rdap:" + reg;
    try {
      const cache = (await chrome.storage.local.get(["rdapCache"])).rdapCache || {};
      const hit = cache[key];
      if (hit && Date.now() - hit.at < RDAP_TTL_MS) return Object.assign({ status: "checked", domain: reg, cached: true }, hit.data);
    } catch (e) { /* cache is best effort */ }

    try {
      const resp = await fetchWithTimeout("https://rdap.org/domain/" + encodeURIComponent(reg), { headers: { Accept: "application/rdap+json" } }, 7000);
      if (!resp.ok) throw new Error("RDAP " + resp.status);
      const data = parseRdap(await resp.json());
      try {
        const store = await chrome.storage.local.get(["rdapCache"]);
        const cache = store.rdapCache || {};
        cache[key] = { at: Date.now(), data };
        const keys = Object.keys(cache);
        if (keys.length > 300) for (const k of keys.slice(0, keys.length - 300)) delete cache[k];
        await chrome.storage.local.set({ rdapCache: cache });
      } catch (e) { /* ignore */ }
      return Object.assign({ status: "checked", domain: reg }, data);
    } catch (e) {
      return { status: "error", domain: reg, reason: e && e.message ? e.message : "RDAP lookup failed" };
    }
  }

  function unwrapRedirect(href) {
    try {
      const u = new URL(href);
      for (const p of ["url", "u", "redirect", "redirect_url", "next", "dest", "target", "to", "q"]) {
        const v = u.searchParams.get(p);
        if (v && /^https?:\/\//i.test(v.trim())) return v.trim();
      }
    } catch (e) { /* not a URL */ }
    return null;
  }

  /** Follows redirects with a credential-less GET and reports the final URL (no-cors: hops are opaque). */
  async function followRedirects(href) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 6000);
    try {
      const resp = await fetch(href, { method: "GET", mode: "no-cors", redirect: "follow", credentials: "omit", signal: ctl.signal });
      ctl.abort(); // we only need the headers/URL, never the body
      return { finalUrl: resp.url || href, redirected: Boolean(resp.redirected) };
    } catch (e) {
      return { finalUrl: href, redirected: false, error: true };
    } finally {
      clearTimeout(timer);
    }
  }

  async function resolveLink(href) {
    const out = { finalUrl: href, redirected: false, unwrappedFrom: null, domainAgeDays: null, registrar: null, mlProb: null };
    let target = href;
    const unwrapped = unwrapRedirect(href);
    if (unwrapped) { out.unwrappedFrom = unwrapped; target = unwrapped; }

    const settings = await chrome.storage.local.get(["resolveOnClick"]);
    if (settings.resolveOnClick !== false) {
      const followed = await followRedirects(target);
      out.finalUrl = followed.finalUrl;
      out.redirected = followed.redirected || Boolean(unwrapped);
    } else {
      out.finalUrl = target;
    }

    try {
      const host = new URL(out.finalUrl).hostname;
      const age = await lookupDomainAge(host);
      if (age.status === "checked") { out.domainAgeDays = age.ageDays; out.registrar = age.registrar; }
    } catch (e) { /* ignore */ }

    try {
      if (root.PGML) {
        const model = await root.PGML.load();
        if (model) out.mlProb = root.PGML.predictUrlWith(model, out.finalUrl);
      }
    } catch (e) { /* ignore */ }
    return out;
  }

  root.PGIntel = { lookupDomainAge, resolveLink, parseRdap, unwrapRedirect };
  if (typeof module !== "undefined" && module.exports) module.exports = root.PGIntel;
})(typeof self !== "undefined" ? self : globalThis);
