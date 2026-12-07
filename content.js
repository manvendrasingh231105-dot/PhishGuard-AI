/**
 * content.js — Page & Email Data Extractor
 *
 * How this works:
 * When you click "Scan Current Page" in the extension popup, Chrome injects this script
 * into the active tab using the `scripting` + `activeTab` permissions.
 * This script reads the webpage's DOM (Document Object Model) to extract:
 *   1. Sender email address (if viewing an email in Gmail or a page with mailto/sender info)
 *   2. Email subject or page title
 *   3. Visible body text (for keyword & AI semantic analysis)
 *   4. All clickable <a> link URLs and their visible link text
 *   5. Any attachment or downloadable filenames
 *
 * Notice the guard `window.__phishGuardContentLoaded`:
 * Because the user might click "Scan" multiple times on the same tab, this prevents
 * registering duplicate message listeners if the script is injected more than once.
 */

if (!window.__phishGuardContentLoaded) {
  window.__phishGuardContentLoaded = true;

  /**
   * Checks if an element is actually visible on the page.
   * Phishing emails sometimes hide dummy text with `display: none`; ignoring hidden
   * elements keeps our extracted text accurate.
   */
  function isElementVisible(el) {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    return (
      style.display !== "none" &&
      style.visibility !== "hidden" &&
      el.offsetParent !== null
    );
  }

  /**
   * Extracts a clean email address from a string using a regular expression.
   */
  function extractEmailFromText(text) {
    if (!text) return null;
    const match = text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
    return match ? match[0].toLowerCase() : null;
  }

  /**
   * Collects <a> links inside a given root element (either the Gmail email body
   * or the entire document body on regular websites).
   */
  function extractLinks(rootElement) {
    const anchors = Array.from((rootElement || document).querySelectorAll("a[href]"));
    const links = [];
    const seen = new Set();

    for (const anchor of anchors) {
      const rawHref = anchor.getAttribute("href") || "";
      const resolvedHref = anchor.href || rawHref;
      const visibleText = (anchor.innerText || anchor.textContent || "").trim();

      // Skip empty or same-page hash links (like "#top")
      if (!rawHref || rawHref.startsWith("#")) continue;

      // Deduplicate identical (href + visibleText) pairs so we don't send duplicates
      const dedupeKey = `${resolvedHref}|${visibleText}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      links.push({
        href: resolvedHref,
        text: visibleText.slice(0, 200)
      });

      // Cap at 100 links to keep analysis fast and within API payload limits
      if (links.length >= 100) break;
    }

    return links;
  }

  /**
   * Computes a lowercase hex SHA-256 hash of an ArrayBuffer using the browser's
   * built-in Web Crypto API (no external libraries, file bytes never leave the device).
   */
  async function sha256Hex(arrayBuffer) {
    const hashBuffer = await crypto.subtle.digest("SHA-256", arrayBuffer);
    const bytes = new Uint8Array(hashBuffer);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  /**
   * Identifies a file's real type from its first bytes ("magic numbers"), so a .pdf that is
   * really a Windows executable (MZ header) or an HTML page can be caught regardless of its name.
   */
  function sniffMagic(bytes) {
    const b = bytes;
    if (b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a) return "pe_executable";
    if (b.length >= 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return "elf_executable";
    if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04) return "zip_container";
    if (b.length >= 4 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) return "pdf";
    if (b.length >= 4 && b[0] === 0xd0 && b[1] === 0xcf && b[2] === 0x11 && b[3] === 0xe0) return "ole_legacy_office";
    if (b.length >= 4 && b[0] === 0x52 && b[1] === 0x61 && b[2] === 0x72 && b[3] === 0x21) return "rar";
    if (b.length >= 4 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return "png";
    if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "jpeg";
    if (b.length >= 4 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38) return "gif";
    const head = new TextDecoder("utf-8", { fatal: false }).decode(b.slice(0, 64)).trimStart().toLowerCase();
    if (/^(<!doctype html|<html|<script|<svg|<\?xml)/.test(head)) return "html_or_svg";
    return "unknown";
  }

  // At most 5 same-origin downloads are fingerprinted per scan (keeps scans fast and polite).
  let fingerprintBudget = 5;

  /**
   * Downloads a SAME-ORIGIN file (e.g. a Gmail attachment, using the user's own session),
   * hashes it locally with SHA-256 and sniffs its magic bytes. Bytes never leave the browser;
   * only the hash is later looked up on VirusTotal.
   */
  async function fingerprintSameOriginFile(url) {
    if (!url || fingerprintBudget <= 0) return null;
    let parsed;
    try { parsed = new URL(url, window.location.href); } catch { return null; }
    if (parsed.origin !== window.location.origin) return null;
    fingerprintBudget -= 1;
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 8000);
      const resp = await fetch(parsed.href, { credentials: "include", signal: ctl.signal });
      clearTimeout(timer);
      if (!resp.ok) return null;
      const declared = Number(resp.headers.get("content-length") || 0);
      if (declared > 15 * 1024 * 1024) return null;
      const buf = await resp.arrayBuffer();
      if (buf.byteLength > 15 * 1024 * 1024) return null;
      return { sha256: await sha256Hex(buf), magic: sniffMagic(new Uint8Array(buf.slice(0, 64))), size: buf.byteLength };
    } catch {
      return null;
    }
  }

  /**
   * Finds potential attachment or downloadable document details on a general webpage,
   * including <a download>, file-extension links, <embed>/<object>, and <input type="file">.
   */
  async function extractGeneralAttachments(rootElement) {
    const detailsMap = new Map();
    const riskyOrDocExtensions =
      /\.(pdf|docx?|docm|xlsx?|xlsm|pptx?|pptm|dotm|zip|rar|7z|iso|img|exe|msi|scr|bat|cmd|ps1|js|vbs|hta|html?|svg|apk|dmg|lnk)$/i;

    const addDetail = (entry) => {
      if (!entry?.name) return;
      const key = `${entry.name}|${entry.url || ""}`;
      if (!detailsMap.has(key)) {
        detailsMap.set(key, entry);
      }
    };

    // 1. Check links with `download`, `data:`/`blob:` payloads, or document/executable extensions
    const anchors = Array.from((rootElement || document).querySelectorAll("a[href]"));
    for (const a of anchors) {
      const rawHref = a.getAttribute("href") || "";
      const downloadAttr = a.getAttribute("download");

      if (/^(data|blob):/i.test(rawHref)) {
        const name = (downloadAttr && downloadAttr.trim()) || "embedded_download";
        let sha256 = null;
        try {
          if (rawHref.startsWith("data:") && rawHref.length < 2_000_000) {
            const resp = await fetch(rawHref);
            sha256 = await sha256Hex(await resp.arrayBuffer());
          }
        } catch {
          // Ignore unreadable data/blob URIs
        }
        addDetail({ name, mimeType: null, url: rawHref.slice(0, 120), sha256, source: "embedded_uri" });
        continue;
      }

      if (downloadAttr && downloadAttr.trim()) {
        const fp = await fingerprintSameOriginFile(a.href);
        addDetail({
          name: downloadAttr.trim(),
          mimeType: a.getAttribute("type") || null,
          url: a.href,
          sha256: fp ? fp.sha256 : null,
          magic: fp ? fp.magic : null,
          source: "download_link"
        });
        continue;
      }

      try {
        const url = new URL(a.href, window.location.href);
        const lastSegment = decodeURIComponent(url.pathname.split("/").pop() || "");
        if (lastSegment && riskyOrDocExtensions.test(lastSegment)) {
          const fp = await fingerprintSameOriginFile(url.href);
          addDetail({
            name: lastSegment,
            mimeType: a.getAttribute("type") || null,
            url: url.href,
            sha256: fp ? fp.sha256 : null,
            magic: fp ? fp.magic : null,
            source: "document_link"
          });
        }
      } catch {
        // Ignore malformed URLs here; background.js heuristics will still inspect raw hrefs
      }
    }

    // 2. Check embedded documents (<embed>, <object>)
    const embeddedDocs = Array.from(
      (rootElement || document).querySelectorAll("embed[src], object[data]")
    );
    for (const el of embeddedDocs) {
      const src = el.getAttribute("src") || el.getAttribute("data") || "";
      if (!src) continue;
      try {
        const url = new URL(src, window.location.href);
        const lastSegment = decodeURIComponent(url.pathname.split("/").pop() || "") || "embedded_document";
        addDetail({
          name: lastSegment,
          mimeType: el.getAttribute("type") || null,
          url: url.href,
          sha256: null,
          source: "embedded_object"
        });
      } catch {
        // Ignore malformed URLs
      }
    }

    // 3. Check any <input type="file"> elements with selected files (hash locally via Web Crypto)
    const fileInputs = Array.from(document.querySelectorAll('input[type="file"]'));
    for (const input of fileInputs) {
      if (!input.files) continue;
      for (const file of input.files) {
        if (!file.name) continue;
        let sha256 = null;
        try {
          if (file.size <= 15 * 1024 * 1024) {
            sha256 = await sha256Hex(await file.arrayBuffer());
          }
        } catch {
          // Ignore file read errors
        }
        addDetail({
          name: file.name,
          mimeType: file.type || null,
          url: null,
          sha256,
          source: "file_input"
        });
      }
    }

    return Array.from(detailsMap.values()).slice(0, 25);
  }

  /**
   * Specialized extractor for Gmail web view (https://mail.google.com).
   * Gmail puts email headers, body, and attachments in specific DOM elements.
   */
  async function extractGmailData() {
    // 1. Sender Email & Display Name: Gmail stores the actual email address in `email`
    //    and the display name in `name` / textContent on span.gD.
    let senderEmail = null;
    let senderDisplayName = null;
    const senderCandidates = Array.from(
      document.querySelectorAll("span.gD[email], span[email], [data-hovercard-id*='@']")
    ).filter(isElementVisible);

    // If a thread has multiple messages, the last visible sender is usually the newest reply
    if (senderCandidates.length > 0) {
      const targetSender = senderCandidates[senderCandidates.length - 1];
      senderEmail =
        targetSender.getAttribute("email") ||
        extractEmailFromText(targetSender.getAttribute("data-hovercard-id")) ||
        extractEmailFromText(targetSender.textContent);
      senderDisplayName = (
        targetSender.getAttribute("name") ||
        targetSender.textContent ||
        ""
      ).trim() || null;
    }

    // 2. Subject: Gmail renders the thread subject in <h2 class="hP">
    const subjectEl = document.querySelector("h2.hP");
    const subject = subjectEl ? subjectEl.innerText.trim() : document.title;

    // 3. Email Body: Gmail renders the sanitized email HTML inside `.a3s.aiL` (or `.a3s`)
    const bodyContainers = Array.from(
      document.querySelectorAll(".a3s.aiL, .a3s")
    ).filter(isElementVisible);

    const activeBodyEl =
      bodyContainers.length > 0
        ? bodyContainers[bodyContainers.length - 1]
        : document.body;

    // Visible text only: hidden/white-on-white/zero-size text is separated out so it can be
    // reported as evidence (and can never reach the AI prompt as a prompt-injection).
    const sanitized = window.__pgSanitizer.sanitizeTextTree(activeBodyEl, 4000);
    const bodyText = sanitized.visibleText;

    // 4. Links inside the active email body (avoids Gmail navigation sidebar links)
    const links = extractLinks(activeBodyEl);

    // 5. Attachment filenames & metadata in Gmail:
    //    Gmail uses `.aZo .aV3` for attachment chip titles and `download_url` attributes.
    const detailMap = new Map();
    const gmailAttachmentEls = document.querySelectorAll(
      ".aZo .aV3, .aQy .aQA span, [download_url]"
    );

    for (const el of gmailAttachmentEls) {
      if (!isElementVisible(el)) continue;

      const downloadUrlAttr = el.getAttribute("download_url");
      if (downloadUrlAttr) {
        // Gmail format is typically "mime/type:filename:https://..."
        const parts = downloadUrlAttr.split(":");
        if (parts.length >= 2 && parts[1]) {
          const name = parts[1].trim();
          const mimeType = parts[0] ? parts[0].trim() : null;
          const url = parts.length >= 3 ? parts.slice(2).join(":").trim() : null;
          const fp = await fingerprintSameOriginFile(url);
          detailMap.set(name, {
            name, mimeType, url,
            sha256: fp ? fp.sha256 : null,
            magic: fp ? fp.magic : null,
            source: "gmail_attachment"
          });
          continue;
        }
      }

      const textName = (el.innerText || el.textContent || "").trim();
      if (textName && textName.includes(".") && !detailMap.has(textName)) {
        detailMap.set(textName, {
          name: textName,
          mimeType: null,
          url: null,
          sha256: null,
          source: "gmail_attachment"
        });
      }
    }

    // Also include any document/file links found inside the email body
    const bodyDocs = await extractGeneralAttachments(activeBodyEl);
    for (const doc of bodyDocs) {
      if (!detailMap.has(doc.name)) {
        detailMap.set(doc.name, doc);
      }
    }

    const attachmentDetails = Array.from(detailMap.values()).slice(0, 25);

    return {
      sourceType: bodyContainers.length > 0 ? "gmail_email" : "gmail_inbox",
      isGmail: true,
      url: window.location.href,
      pageDomain: window.location.hostname,
      senderEmail: senderEmail ? senderEmail.toLowerCase() : null,
      senderDisplayName,
      subject: subject || "(No Subject)",
      bodyText,
      links,
      attachments: attachmentDetails.map((d) => d.name),
      attachmentDetails,
      hiddenContent: {
        hiddenCharCount: sanitized.hiddenCharCount,
        samples: sanitized.hiddenSamples,
        injectionHits: sanitized.injectionHits
      }
    };
  }

  /**
   * General webpage extractor (works on SMS/smishing web portals, webmail, login pages,
   * news sites, or any generic URL).
   */
  async function extractGeneralPageData() {
    // Try to find a sender email from mailto: links or obvious sender/header elements
    let senderEmail = null;
    let senderDisplayName = null;
    const mailtoLink = document.querySelector('a[href^="mailto:"]');
    if (mailtoLink) {
      senderEmail = extractEmailFromText(mailtoLink.getAttribute("href"));
      senderDisplayName = (mailtoLink.textContent || "").trim() || null;
    }

    if (!senderEmail) {
      const headerCandidate = document.querySelector(
        '[data-sender], .sender, .from, [class*="sender"], [class*="from"]'
      );
      if (headerCandidate) {
        senderEmail = extractEmailFromText(headerCandidate.textContent);
        senderDisplayName = (headerCandidate.textContent || "").trim().slice(0, 80) || null;
      }
    }

    // Prefer <main> or <article> text if available, otherwise fall back to document.body
    const mainContent =
      document.querySelector("main, article, [role='main']") || document.body;

    const h1 = document.querySelector("h1");
    const subject =
      document.title?.trim() || (h1 ? h1.innerText.trim() : window.location.hostname);

    const sanitized = window.__pgSanitizer.sanitizeTextTree(mainContent || document.body, 4000);
    const bodyText = sanitized.visibleText;

    const attachmentDetails = await extractGeneralAttachments(document);

    return {
      sourceType: "webpage",
      isGmail: false,
      url: window.location.href,
      pageDomain: window.location.hostname,
      senderEmail,
      senderDisplayName,
      subject,
      bodyText,
      links: extractLinks(document),
      attachments: attachmentDetails.map((d) => d.name),
      attachmentDetails,
      hiddenContent: {
        hiddenCharCount: sanitized.hiddenCharCount,
        samples: sanitized.hiddenSamples,
        injectionHits: sanitized.injectionHits
      }
    };
  }

  /**
   * Collects lightweight structural page signals that help detect credential-harvesting
   * forms, cross-domain form exfiltration, hidden iframes, and obfuscated/malicious scripts.
   */
  function extractPageSignals() {
    const hasPasswordInput = document.querySelectorAll('input[type="password"]').length > 0;
    const externalFormActions = [];

    for (const form of Array.from(document.querySelectorAll("form[action]"))) {
      try {
        const actionUrl = new URL(form.getAttribute("action"), window.location.href);
        if (actionUrl.hostname && actionUrl.hostname !== window.location.hostname) {
          externalFormActions.push(actionUrl.hostname);
        }
      } catch {
        // Ignore malformed form actions
      }
      if (externalFormActions.length >= 5) break;
    }

    let hiddenIframeCount = 0;
    const externalIframeDomains = new Set();
    for (const frame of Array.from(document.querySelectorAll("iframe"))) {
      const style = window.getComputedStyle(frame);
      const rect = frame.getBoundingClientRect();
      if (
        style.display === "none" ||
        style.visibility === "hidden" ||
        rect.width <= 2 ||
        rect.height <= 2
      ) {
        hiddenIframeCount += 1;
      }
      const src = frame.getAttribute("src");
      if (src) {
        try {
          const frameUrl = new URL(src, window.location.href);
          if (frameUrl.hostname && frameUrl.hostname !== window.location.hostname) {
            externalIframeDomains.add(frameUrl.hostname);
          }
        } catch {
          // Ignore invalid iframe src
        }
      }
    }

    // Check inline <script> blocks on general webpages for common obfuscation / malware hooks
    const suspiciousScriptPatterns = [];
    if (window.location.hostname !== "mail.google.com") {
      const scriptText = Array.from(document.querySelectorAll("script:not([src])"))
        .slice(0, 20)
        .map((s) => s.textContent || "")
        .join("\n")
        .slice(0, 40000);

      const checks = [
        { label: "eval(atob(...)) obfuscation", regex: /\beval\s*\(\s*atob\s*\(/i },
        { label: "unescape/charCode script decoding", regex: /document\.write\s*\(\s*unescape\s*\(|String\.fromCharCode\s*\((?:\s*\d+\s*,){8,}/i },
        { label: "Clipboard command hijacking (ClickFix)", regex: /clipboard\.writeText[\s\S]{0,200}(powershell|mshta|cmd\.exe|curl\s+|wget\s+)/i },
        { label: "Crypto wallet transaction/approval hook", regex: /\b(eth_sendTransaction|setApprovalForAll|personal_sign)\b/i }
      ];

      for (const c of checks) {
        if (c.regex.test(scriptText)) {
          suspiciousScriptPatterns.push(c.label);
        }
      }
    }

    return {
      hasPasswordInput,
      externalFormActions,
      hiddenIframeCount,
      externalIframeDomains: Array.from(externalIframeDomains).slice(0, 8),
      suspiciousScriptPatterns
    };
  }

  /**
   * Main extraction router: picks Gmail-specific selectors when on mail.google.com,
   * otherwise uses the general webpage extractor.
   */
  async function extractActivePageData() {
    fingerprintBudget = 5;
    const isGmail = window.location.hostname === "mail.google.com";
    const data = isGmail ? await extractGmailData() : await extractGeneralPageData();
    data.pageSignals = extractPageSignals();

    // Quishing: decode QR codes in images/canvases and treat decoded URLs as links to analyse.
    try {
      let qrRoot = document;
      if (isGmail) {
        const bodies = Array.from(document.querySelectorAll(".a3s.aiL, .a3s")).filter(isElementVisible);
        if (bodies.length) qrRoot = bodies[bodies.length - 1];
      }
      data.qr = await window.__pgQr.scanQrCodes(qrRoot);
      for (const code of data.qr.codes) {
        if ((code.kind === "url" || code.kind === "url-no-scheme") && data.links.length < 120) {
          const href = code.kind === "url" ? code.payload : "http://" + code.payload;
          data.links.push({ href, text: "[QR code]", qr: true });
        }
      }
    } catch (e) {
      data.qr = { engine: "none", scanned: 0, unreadable: 0, codes: [], error: String(e && e.message || e) };
    }

    // Visual brand-impersonation cues (not meaningful on the webmail UI itself).
    if (!isGmail) {
      try { data.brandCues = await window.__pgBrand.collectBrandCues(); } catch (e) { data.brandCues = null; }
    }
    return data;
  }

  // Listen for extraction requests from popup.js
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message && message.type === "EXTRACT_PAGE_DATA") {
      extractActivePageData()
        .then((data) => sendResponse({ ok: true, data }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : "Failed to extract page content."
          })
        );
      // Keep the message channel open for async SHA-256 attachment hashing
      return true;
    }
    return false;
  });
}
