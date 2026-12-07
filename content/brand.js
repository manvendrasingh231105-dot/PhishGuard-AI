/**
 * content/brand.js — DOM cues for visual brand-impersonation detection
 *
 * Collects what a human would use to decide "this page looks like Microsoft/PayPal/...":
 * title, headings, logo <img> alt/src, login-form wording, copyright line, favicon (+ SHA-256).
 * The decision (does the cue's brand match the hosting domain?) is made in background.js.
 */
(function () {
  "use strict";
  if (window.__pgBrandLoaded) return;
  window.__pgBrandLoaded = true;

  async function sha256Hex(buf) {
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
    return Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function faviconInfo() {
    const link = document.querySelector('link[rel~="icon"], link[rel="shortcut icon"], link[rel="apple-touch-icon"]');
    let href = null;
    try { href = link ? link.href : new URL("/favicon.ico", location.origin).href; } catch (e) { return { href: null, sha256: null }; }
    let sha256 = null;
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 3000);
      const resp = await fetch(href, { signal: ctl.signal, credentials: "omit" });
      clearTimeout(timer);
      if (resp.ok) {
        const buf = await resp.arrayBuffer();
        if (buf.byteLength > 0 && buf.byteLength < 300000) sha256 = await sha256Hex(buf);
      }
    } catch (e) { /* CORS or network: hash stays null */ }
    return { href, sha256 };
  }

  function text(el, max) {
    return ((el && (el.innerText || el.textContent)) || "").replace(/\s+/g, " ").trim().slice(0, max || 120);
  }

  async function collectBrandCues() {
    const headings = Array.from(document.querySelectorAll("h1, h2")).slice(0, 4).map((h) => text(h, 100)).filter(Boolean);

    const logoCues = [];
    for (const img of document.querySelectorAll("img")) {
      const hay = `${img.alt || ""} ${img.id || ""} ${img.className || ""} ${(img.getAttribute("src") || "").split("/").pop()}`;
      if (/logo|brand|icon-?(ms|office)|signin/i.test(hay) || (img.alt && img.alt.length < 40 && img.naturalWidth > 0 && img.naturalWidth < 400)) {
        logoCues.push(hay.trim().slice(0, 100));
        if (logoCues.length >= 6) break;
      }
    }

    const formCues = [];
    for (const form of document.querySelectorAll("form")) {
      if (!form.querySelector('input[type="password"], input[type="email"], input[name*="user" i]')) continue;
      const bits = [];
      form.querySelectorAll("label, button, input[placeholder], input[type=submit]").forEach((n) => {
        bits.push(text(n, 40) || n.getAttribute("placeholder") || n.value || "");
      });
      formCues.push(bits.filter(Boolean).join(" | ").slice(0, 200));
      if (formCues.length >= 3) break;
    }

    const footer = document.querySelector("footer") || document.body;
    const copyMatch = (footer.innerText || "").match(/(?:©|\(c\)|copyright)\s*(?:\d{4}\s*)?([^\n.|]{2,60})/i);

    const metaSite = document.querySelector('meta[property="og:site_name"], meta[name="application-name"]');
    const favicon = await faviconInfo();

    return {
      title: (document.title || "").slice(0, 150),
      headings,
      siteName: metaSite ? (metaSite.content || "").slice(0, 80) : "",
      logoCues,
      formCues,
      copyright: copyMatch ? copyMatch[1].trim() : "",
      faviconHref: favicon.href,
      faviconSha256: favicon.sha256,
      hasPasswordInput: document.querySelectorAll('input[type="password"]').length > 0
    };
  }

  window.__pgBrand = { collectBrandCues };
})();
