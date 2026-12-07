/**
 * content/interceptor.js — Click-time link interception ("Detour Warning Modal")
 *
 * After a scan, popup.js sends ARM_INTERCEPTOR with the risky links found on the page.
 * From then on, clicking one of those links is blocked (preventDefault) and a full-screen
 * warning is shown with the real destination, redirect result, domain age and risk reasons.
 * Nothing is injected into the page DOM except a closed shadow-root overlay, and no
 * permission beyond activeTab+scripting is needed (the guard is armed per scanned tab).
 */
(function () {
  "use strict";
  if (window.__pgInterceptorLoaded) return;
  window.__pgInterceptorLoaded = true;

  let armed = new Map();      // normalized href -> { reasons[], severity }
  let bypass = new Set();     // hrefs the user chose to open anyway
  let overlayHost = null;

  function norm(href) {
    try { return new URL(href, location.href).href; } catch (e) { return String(href || ""); }
  }

  function closeOverlay() {
    if (overlayHost) { overlayHost.remove(); overlayHost = null; }
  }

  function el(tag, props, children) {
    const n = document.createElement(tag);
    Object.assign(n, props || {});
    for (const c of children || []) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    return n;
  }

  const CSS = `
    :host { all: initial; }
    .backdrop { position: fixed; inset: 0; z-index: 2147483647; background: rgba(120, 10, 10, .92);
      display: flex; align-items: center; justify-content: center; font-family: system-ui, -apple-system, Segoe UI, sans-serif; }
    .card { background: #fff; color: #1b1b1f; width: min(560px, 92vw); max-height: 90vh; overflow: auto; border-radius: 14px;
      padding: 26px 28px; box-shadow: 0 20px 60px rgba(0,0,0,.5); }
    h1 { margin: 0 0 6px; font-size: 22px; color: #b3261e; }
    p { margin: 6px 0; font-size: 14px; line-height: 1.45; }
    .label { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: #666; margin-top: 14px; }
    .mono { font-family: ui-monospace, Consolas, monospace; font-size: 13px; background: #f4f4f6; padding: 8px 10px; border-radius: 8px;
      word-break: break-all; margin-top: 4px; }
    ul { margin: 6px 0 0 18px; padding: 0; font-size: 13.5px; }
    .row { display: flex; gap: 10px; margin-top: 20px; flex-wrap: wrap; }
    button { font: inherit; font-size: 14px; border-radius: 8px; padding: 10px 16px; cursor: pointer; border: 1px solid #ccc; background: #fff; }
    button.safe { background: #1a7f37; color: #fff; border-color: #1a7f37; font-weight: 600; }
    button.risky { color: #b3261e; border-color: #e0b4b0; }
    .tag { display: inline-block; font-size: 12px; padding: 2px 8px; border-radius: 99px; background: #fde7e5; color: #b3261e; margin-right: 6px; }
    .muted { color: #666; font-size: 12.5px; }
  `;

  function showOverlay(anchor, info) {
    closeOverlay();
    overlayHost = document.createElement("div");
    const root = overlayHost.attachShadow({ mode: "closed" });
    root.appendChild(el("style", { textContent: CSS }));

    const resolved = el("div", { className: "mono", textContent: "Checking where this link really goes…" });
    const meta = el("p", { className: "muted", textContent: "" });

    const reasonsList = el("ul", {}, (info.reasons || ["Flagged as risky by PhishGuard AI"]).slice(0, 5).map((r) => el("li", { textContent: r })));

    const goBack = el("button", { className: "safe", textContent: "← Go back to safety" });
    const proceed = el("button", { className: "risky", textContent: "Proceed anyway (not recommended)" });
    goBack.addEventListener("click", closeOverlay);
    proceed.addEventListener("click", () => {
      const href = norm(anchor.href);
      bypass.add(href);
      closeOverlay();
      if (anchor.target === "_blank") window.open(href, "_blank", "noopener,noreferrer");
      else location.assign(href);
    });

    const card = el("div", { className: "card", role: "alertdialog" }, [
      el("h1", { textContent: "⚠ PhishGuard stopped this link" }),
      el("p", { textContent: "This link was flagged as dangerous when you scanned this page. Phishing links steal passwords and install malware." }),
      el("div", { className: "label", textContent: "Link text shown to you" }),
      el("div", { className: "mono", textContent: (anchor.innerText || anchor.textContent || "(no text)").trim().slice(0, 140) }),
      el("div", { className: "label", textContent: "It actually points to" }),
      el("div", { className: "mono", textContent: anchor.href }),
      el("div", { className: "label", textContent: "Final destination after redirects" }),
      resolved,
      meta,
      el("div", { className: "label", textContent: "Why it was flagged" }),
      reasonsList,
      el("div", { className: "row" }, [goBack, proceed])
    ]);
    const backdrop = el("div", { className: "backdrop" }, [card]);
    backdrop.addEventListener("keydown", (e) => { if (e.key === "Escape") closeOverlay(); });
    root.appendChild(backdrop);
    document.documentElement.appendChild(overlayHost);
    goBack.focus();

    // Ask the service worker to unshorten the link and look up domain age (best effort).
    chrome.runtime.sendMessage({ type: "RESOLVE_LINK", href: anchor.href }, (resp) => {
      if (chrome.runtime.lastError || !resp || !resp.ok) {
        resolved.textContent = "Could not resolve (offline or blocked) — treat the address above as the destination.";
        return;
      }
      const r = resp.result;
      resolved.textContent = r.finalUrl || anchor.href;
      const bits = [];
      if (r.unwrappedFrom) bits.push(`Wrapper redirect to: ${r.unwrappedFrom}`);
      if (r.redirected) bits.push("Redirected: yes");
      if (r.domainAgeDays !== null && r.domainAgeDays !== undefined) bits.push(`Domain age: ${r.domainAgeDays} day(s)`);
      if (r.registrar) bits.push(`Registrar: ${r.registrar}`);
      if (typeof r.mlProb === "number") bits.push(`On-device ML phishing probability: ${(r.mlProb * 100).toFixed(0)}%`);
      meta.textContent = bits.join(" · ");
    });
  }

  function onClick(event) {
    if (!armed.size) return;
    if (event.type === "auxclick" && event.button !== 1) return;
    const path = event.composedPath ? event.composedPath() : [];
    const anchor = path.find((n) => n && n.tagName === "A" && n.href) || (event.target.closest && event.target.closest("a[href]"));
    if (!anchor) return;
    const href = norm(anchor.href);
    if (bypass.has(href)) return;
    const info = armed.get(href);
    if (!info) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    showOverlay(anchor, info);
  }

  window.addEventListener("click", onClick, true);
  window.addEventListener("auxclick", onClick, true);

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message && message.type === "ARM_INTERCEPTOR") {
      armed = new Map();
      for (const item of message.items || []) armed.set(norm(item.href), { reasons: item.reasons || [], severity: item.severity || "high" });
      sendResponse({ ok: true, armed: armed.size });
      return false;
    }
    if (message && message.type === "DISARM_INTERCEPTOR") {
      armed = new Map();
      closeOverlay();
      sendResponse({ ok: true });
      return false;
    }
    return false;
  });
})();
