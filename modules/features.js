/**
 * modules/features.js — Lexical URL feature extractor (single source of truth)
 *
 * This ONE file is used by:
 *   - the extension (loaded into background.js with importScripts)
 *   - the Node benchmark runner (bench/run_benchmark.js)
 *   - the Python training script (ml/train_model.py shells out to ml/extract_features.js)
 * so training-time and inference-time features can never drift apart.
 *
 * Every feature is computed offline from the URL string only (no network calls).
 */
(function (root) {
  "use strict";

  const SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "confirm", "password",
    "banking", "wallet", "invoice", "payment", "suspend", "unlock", "recover", "billing"
  ];
  const BRAND_TOKENS = [
    "paypal", "microsoft", "google", "apple", "amazon", "netflix", "chase", "bankofamerica",
    "wellsfargo", "citibank", "dhl", "fedex", "usps", "coinbase", "binance", "instagram",
    "facebook", "linkedin", "dropbox", "docusign", "office365", "outlook", "icloud", "whatsapp",
    "sbi", "hdfc", "icici", "paytm", "irctc"
  ];
  // Official registrable domains for brands (used to tell "paypal.com" from "paypal-login.xyz")
  const BRAND_OFFICIAL = {
    paypal: ["paypal.com"], microsoft: ["microsoft.com", "live.com", "office.com", "microsoftonline.com"],
    google: ["google.com", "gmail.com", "youtube.com"], apple: ["apple.com", "icloud.com"],
    amazon: ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"], netflix: ["netflix.com"],
    chase: ["chase.com"], bankofamerica: ["bankofamerica.com"], wellsfargo: ["wellsfargo.com"],
    citibank: ["citibank.com", "citi.com"], dhl: ["dhl.com"], fedex: ["fedex.com"], usps: ["usps.com"],
    coinbase: ["coinbase.com"], binance: ["binance.com"], instagram: ["instagram.com"],
    facebook: ["facebook.com", "fb.com"], linkedin: ["linkedin.com"], dropbox: ["dropbox.com"],
    docusign: ["docusign.com", "docusign.net"], office365: ["office.com", "microsoft.com"],
    outlook: ["outlook.com", "live.com", "microsoft.com"], icloud: ["icloud.com", "apple.com"],
    whatsapp: ["whatsapp.com"], sbi: ["sbi.co.in", "onlinesbi.sbi"], hdfc: ["hdfcbank.com"],
    icici: ["icicibank.com"], paytm: ["paytm.com"], irctc: ["irctc.co.in"]
  };
  const RISKY_TLDS = new Set([
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "work", "support", "zip", "mov",
    "icu", "cyou", "rest", "country", "buzz", "monster", "sbs", "cam", "loan", "date", "men", "bid"
  ]);
  const SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd", "ow.ly", "shorturl.at",
    "goo.gl", "buff.ly", "tiny.cc", "lnkd.in", "s.id", "v.gd"
  ]);
  const SECOND_LEVEL_CC = new Set(["co", "com", "org", "net", "gov", "ac", "edu", "ne", "or", "go"]);

  const FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "num_dots", "num_hyphens_host",
    "num_digits_host", "digit_ratio_url", "num_subdomains", "has_ip_host", "has_at_symbol",
    "has_punycode", "num_special_chars", "path_depth", "risky_tld", "is_shortener", "is_https",
    "has_port", "entropy_host", "entropy_path", "num_suspicious_words", "brand_in_host_not_official",
    "brand_in_path_not_official", "double_slash_in_path", "num_percent_encodings",
    "longest_host_token", "num_query_params", "has_embedded_url"
  ];

  function shannonEntropy(str) {
    if (!str) return 0;
    const freq = {};
    for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
    let h = 0;
    const n = str.length;
    for (const k in freq) {
      const p = freq[k] / n;
      h -= p * Math.log2(p);
    }
    return h;
  }

  function registrableDomain(hostname) {
    const labels = hostname.split(".").filter(Boolean);
    if (labels.length <= 2) return hostname;
    const tld = labels[labels.length - 1];
    const sld = labels[labels.length - 2];
    if (tld.length === 2 && SECOND_LEVEL_CC.has(sld)) return labels.slice(-3).join(".");
    return labels.slice(-2).join(".");
  }

  function isIpHost(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":") || /^0x[0-9a-f]+$/i.test(host);
  }

  function parseUrlSafe(raw) {
    try {
      return new URL(/^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : "http://" + raw);
    } catch (e) {
      return null;
    }
  }

  /** Returns an array of numbers aligned with FEATURE_NAMES. Unparseable URLs give all zeros. */
  function extractUrlFeatures(rawUrl) {
    const url = String(rawUrl || "").trim();
    const u = parseUrlSafe(url);
    if (!u) return FEATURE_NAMES.map(() => 0);

    const host = u.hostname.toLowerCase();
    const path = u.pathname || "";
    const query = (u.search || "").replace(/^\?/, "");
    const lowerAll = (host + path + "?" + query).toLowerCase();
    const reg = registrableDomain(host);
    const labels = host.split(".").filter(Boolean);
    const hostDigits = (host.match(/\d/g) || []).length;
    const urlDigits = (url.match(/\d/g) || []).length;
    const tld = labels[labels.length - 1] || "";

    let brandInHost = 0;
    let brandInPath = 0;
    const hostNoSep = host.replace(/[-_.]/g, "");
    const pathLower = (path + "?" + query).toLowerCase().replace(/[-_.]/g, "");
    for (const b of BRAND_TOKENS) {
      const official = (BRAND_OFFICIAL[b] || []).some((d) => reg === d || host.endsWith("." + d));
      if (official) continue;
      if (hostNoSep.includes(b)) brandInHost = 1;
      if (pathLower.includes(b)) brandInPath = 1;
    }

    let suspiciousWords = 0;
    for (const w of SUSPICIOUS_WORDS) if (lowerAll.includes(w)) suspiciousWords += 1;

    const specialChars = (url.match(/[^a-zA-Z0-9]/g) || []).length;
    const queryParams = query ? query.split("&").filter(Boolean).length : 0;
    const longestToken = labels.reduce((m, l) => Math.max(m, l.length), 0);

    return [
      url.length,
      host.length,
      path.length,
      query.length,
      (host.match(/\./g) || []).length,
      (host.match(/-/g) || []).length,
      hostDigits,
      url.length ? urlDigits / url.length : 0,
      Math.max(0, labels.length - (reg.split(".").length)),
      isIpHost(host) ? 1 : 0,
      url.includes("@") ? 1 : 0,
      host.includes("xn--") ? 1 : 0,
      specialChars,
      path.split("/").filter(Boolean).length,
      RISKY_TLDS.has(tld) ? 1 : 0,
      SHORTENERS.has(host) || SHORTENERS.has(reg) ? 1 : 0,
      u.protocol === "https:" ? 1 : 0,
      u.port ? 1 : 0,
      shannonEntropy(host),
      shannonEntropy(path),
      suspiciousWords,
      brandInHost,
      brandInPath,
      path.includes("//") ? 1 : 0,
      (url.match(/%[0-9a-fA-F]{2}/g) || []).length,
      longestToken,
      queryParams,
      /(https?:\/\/|https?%3a%2f%2f)/i.test(path + "?" + query) ? 1 : 0
    ];
  }

  const api = {
    FEATURE_NAMES, extractUrlFeatures, registrableDomain, parseUrlSafe,
    BRAND_TOKENS, BRAND_OFFICIAL, SHORTENERS, RISKY_TLDS
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.PGFeatures = api;
})(typeof self !== "undefined" ? self : globalThis);
