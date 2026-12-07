/**
 * content/qr.js — Quishing (QR-code phishing) scanner
 *
 * Text scanners never see links hidden inside QR images. This module draws every reasonably
 * sized <img>/<canvas> on the page into an off-screen canvas, decodes any QR code with jsQR
 * (lib/jsQR.min.js) or, when that file is absent, the browser's native BarcodeDetector,
 * and returns the decoded payloads so the background pipeline can score the URLs.
 *
 * Limits (reported honestly in the result): images served cross-origin WITHOUT CORS headers
 * (e.g. many webmail image proxies) taint the canvas and cannot be read by any extension
 * without extra host permissions. Those are counted in `unreadable`.
 */
(function () {
  "use strict";
  if (window.__pgQrLoaded) return;
  window.__pgQrLoaded = true;

  const MAX_IMAGES = 30;
  const MAX_SIDE = 900;

  function classifyPayload(payload) {
    const p = payload.trim();
    if (/^https?:\/\//i.test(p)) return "url";
    if (/^(www\.)[a-z0-9-]+\./i.test(p)) return "url-no-scheme";
    if (/^wifi:/i.test(p)) return "wifi";
    if (/^(tel|sms|smsto|mms):/i.test(p)) return "phone-sms";
    if (/^mailto:/i.test(p)) return "mailto";
    if (/^(bitcoin|ethereum|litecoin|monero|upi):/i.test(p)) return "payment";
    if (/^(otpauth|intent|market):/i.test(p)) return "app-intent";
    return "text";
  }

  function loadCorsCopy(src) {
    return new Promise((resolve) => {
      const img = new Image();
      const timer = setTimeout(() => resolve(null), 4000);
      img.crossOrigin = "anonymous";
      img.onload = () => { clearTimeout(timer); resolve(img); };
      img.onerror = () => { clearTimeout(timer); resolve(null); };
      img.src = src;
    });
  }

  function drawToImageData(source, w, h) {
    const scale = Math.min(1, MAX_SIDE / Math.max(w, h));
    const cw = Math.max(1, Math.round(w * scale));
    const ch = Math.max(1, Math.round(h * scale));
    const canvas = document.createElement("canvas");
    canvas.width = cw;
    canvas.height = ch;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.fillStyle = "#fff"; // transparent PNG QR codes decode poorly on black
    ctx.fillRect(0, 0, cw, ch);
    ctx.drawImage(source, 0, 0, cw, ch);
    return { canvas, imageData: ctx.getImageData(0, 0, cw, ch) }; // throws SecurityError if tainted
  }

  async function decode(canvas, imageData, detector) {
    if (typeof window.jsQR === "function") {
      const res = window.jsQR(imageData.data, imageData.width, imageData.height, { inversionAttempts: "attemptBoth" });
      return res && res.data ? [res.data] : [];
    }
    if (detector) {
      const found = await detector.detect(canvas);
      return found.map((f) => f.rawValue).filter(Boolean);
    }
    return [];
  }

  async function scanQrCodes(root) {
    const scope = root || document;
    let detector = null;
    let engine = typeof window.jsQR === "function" ? "jsQR" : "none";
    if (engine === "none" && typeof window.BarcodeDetector === "function") {
      try {
        detector = new window.BarcodeDetector({ formats: ["qr_code"] });
        engine = "BarcodeDetector";
      } catch (e) { /* unsupported on this platform */ }
    }

    const result = { engine, scanned: 0, unreadable: 0, codes: [] };
    if (engine === "none") return result;

    const candidates = [];
    for (const img of scope.querySelectorAll("img")) {
      if (!img.complete) continue;
      const w = img.naturalWidth, h = img.naturalHeight;
      if (w < 60 || h < 60 || w > 4000 || h > 4000) continue;
      if (Math.abs(w / h - 1) > 0.35 && w < 300) continue; // QR codes are roughly square
      candidates.push({ el: img, w, h, kind: "img" });
    }
    for (const c of scope.querySelectorAll("canvas")) {
      if (c.width >= 60 && c.height >= 60) candidates.push({ el: c, w: c.width, h: c.height, kind: "canvas" });
    }

    const seen = new Set();
    for (const cand of candidates.slice(0, MAX_IMAGES)) {
      result.scanned += 1;
      let drawn = null;
      try {
        drawn = drawToImageData(cand.el, cand.w, cand.h);
      } catch (e) {
        if (cand.kind === "img" && cand.el.currentSrc) {
          const copy = await loadCorsCopy(cand.el.currentSrc);
          if (copy) {
            try { drawn = drawToImageData(copy, copy.naturalWidth, copy.naturalHeight); } catch (e2) { drawn = null; }
          }
        }
        if (!drawn) { result.unreadable += 1; continue; }
      }
      try {
        const payloads = await decode(drawn.canvas, drawn.imageData, detector);
        for (const payload of payloads) {
          if (seen.has(payload)) continue;
          seen.add(payload);
          result.codes.push({
            payload: payload.slice(0, 2000),
            kind: classifyPayload(payload),
            source: cand.kind,
            alt: (cand.el.alt || cand.el.getAttribute?.("title") || "").slice(0, 80)
          });
        }
      } catch (e) { /* decoder failure on one image must not abort the scan */ }
    }
    return result;
  }

  window.__pgQr = { scanQrCodes, classifyPayload };
})();
