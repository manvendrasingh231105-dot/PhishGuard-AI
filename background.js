/**
 * background.js — Manifest V3 Service Worker (Security Analysis Engine)
 *
 * How this works:
 * In Manifest V3, the service worker runs in the background (only waking up when needed)
 * and acts as the secure coordinator for all API calls and analysis logic.
 *
 * When popup.js sends `{ type: "ANALYZE_PAGE", tabId, pageData }`, this worker runs
 * a 5-stage security pipeline:
 *   Stage 1: Local Heuristics (instant offline checks on links, URLs, keywords, files)
 *   Stage 2: Disify API (checks if the sender uses a temporary/disposable email provider)
 *   Stage 3: Google DNS-over-HTTPS (checks if the sender/page domain publishes DMARC)
 *   Stage 4: VirusTotal API (checks extracted URLs against 70+ security vendors)
 *   Stage 5: Gemini or Groq AI (synthesizes everything into a 0-100 risk score,
 *            verdict, and 3 plain-English reasons for the user)
 */

// v2 modules (classic service worker => importScripts). Order matters: features before ml/intel.
importScripts(
  "modules/features.js",
  "modules/ml.js",
  "modules/intel.js",
  "modules/extended.js",
  "modules/report.js",
  "modules/telemetry.js"
);

// ---------------------------------------------------------------------------
// Helper Utilities
// ---------------------------------------------------------------------------

/**
 * Fetches JSON with a timeout so a slow third-party API never hangs the popup.
 */
async function fetchJsonWithTimeout(url, options = {}, timeoutMs = 10000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal
    });
    const text = await response.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    return { ok: response.ok, status: response.status, data: json, rawText: text };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Converts a URL string into VirusTotal's required URL-safe Base64 ID
 * (standard Base64 with '+' -> '-', '/' -> '_', and trailing '=' removed).
 */
function toUrlSafeBase64(input) {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Normalizes a hostname by stripping a leading "www." for fairer domain comparisons.
 */
function stripWww(hostname) {
  return (hostname || "").toLowerCase().replace(/^www\./, "");
}

/**
 * Checks if two hostnames belong to the same organizational domain
 * (e.g., "login.paypal.com" and "paypal.com" -> true; "paypal.com" and "evil.com" -> false).
 */
function areRelatedDomains(hostA, hostB) {
  const a = stripWww(hostA);
  const b = stripWww(hostB);
  if (!a || !b) return false;
  return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}

/**
 * Checks if a hostname is a raw IPv4 or IPv6 address instead of a normal domain name.
 * Attackers often use raw IP URLs (like http://45.33.32.156/login) to bypass domain filters.
 */
function isIpHostname(hostname) {
  if (!hostname) return false;
  const clean = hostname.replace(/^\[|\]$/g, "");
  const ipv4Regex = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const ipv6Regex = /^[0-9a-fA-F:]+$/;
  return ipv4Regex.test(clean) || (clean.includes(":") && ipv6Regex.test(clean));
}

/**
 * Extracts a domain-like string from visible link text (e.g. "https://paypal.com/verify" -> "paypal.com").
 * Returns null if the visible text is normal prose like "Click here".
 */
function extractDomainFromVisibleText(text) {
  if (!text) return null;
  const trimmed = text.trim();

  // Only treat visible text as a claimed URL/domain if it actually looks like one
  const urlMatch = trimmed.match(/^(?:https?:\/\/)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?:[/:?#]|$)/);
  if (!urlMatch) return null;

  const candidate = urlMatch[1].toLowerCase();
  // Avoid matching version numbers like "v1.0.0" or filenames like "invoice.pdf"
  const tld = candidate.split(".").pop();
  const fileExts = new Set(["pdf", "doc", "docx", "xls", "xlsx", "png", "jpg", "jpeg", "gif", "zip", "exe", "html", "htm", "txt"]);
  if (!tld || tld.length < 2 || fileExts.has(tld)) return null;

  return candidate;
}

// ---------------------------------------------------------------------------
// Stage 1: Local Heuristic Checks (Instant, Offline)
// ---------------------------------------------------------------------------

const SUSPICIOUS_KEYWORD_RULES = [
  {
    category: "Urgency / Account Threat",
    weight: 12,
    patterns: [
      "account suspended",
      "account will be closed",
      "unauthorized login",
      "unusual sign-in",
      "verify your account immediately",
      "immediate action required",
      "act within 24 hours",
      "your access has been limited",
      "confirm your identity"
    ]
  },
  {
    category: "Credential / OTP Harvesting",
    weight: 14,
    patterns: [
      "enter your password",
      "verify your otp",
      "one-time passcode",
      "reset your pin",
      "update your billing",
      "confirm your ssn",
      "re-enter your credentials"
    ]
  },
  {
    category: "Smishing / Delivery & Financial Lures",
    weight: 12,
    patterns: [
      "parcel delivery failed",
      "package could not be delivered",
      "reschedule delivery",
      "unpaid toll",
      "tax refund pending",
      "wire transfer",
      "gift card",
      "claim your prize"
    ]
  },
  {
    category: "ClickFix / Paste-to-Terminal Malware",
    weight: 22,
    patterns: [
      "windows + r",
      "win + r",
      "press win+r",
      "paste into powershell",
      "open powershell",
      "run mshta",
      "curl | bash",
      "iex (",
      "copy and paste this command"
    ]
  },
  {
    category: "Scareware / Virus Hoax / Crypto Drainer",
    weight: 16,
    patterns: [
      "your computer is infected",
      "windows defender alert",
      "trojan detected",
      "call microsoft support",
      "seed phrase",
      "recovery phrase",
      "12-word phrase",
      "connect wallet to claim"
    ]
  }
];

const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "rb.gy",
  "cutt.ly",
  "is.gd",
  "ow.ly",
  "shorturl.at"
]);

const RISKY_ATTACHMENT_EXT = /\.(html?|exe|scr|js|vbs|hta|iso|img|bat|cmd|ps1|docm|xlsm|pptm|dotm|apk|dmg|lnk|msi|svg)$/i;
const EXECUTABLE_EXT = /\.(exe|msi|scr|bat|cmd|ps1|vbs|js|hta|lnk|apk|dmg)$/i;
const MACRO_DOC_EXT = /\.(docm|xlsm|pptm|dotm)$/i;
const HTML_SMUGGLING_EXT = /\.(html?|svg)$/i;
const ARCHIVE_EXT = /\.(zip|rar|7z|iso|img)$/i;

const PROTECTED_BRANDS = [
  "paypal",
  "microsoft",
  "google",
  "apple",
  "amazon",
  "netflix",
  "chase",
  "bankofamerica",
  "wellsfargo",
  "citibank",
  "dhl",
  "fedex",
  "usps",
  "coinbase",
  "binance",
  "instagram",
  "facebook",
  "linkedin",
  "dropbox",
  "docusign"
];

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (Math.abs(m - n) > 2) return 99;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] =
        a[i - 1] === b[j - 1]
          ? dp[i - 1][j - 1]
          : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

function normalizeHomoglyphs(str) {
  return str
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/vv/g, "w")
    .replace(/rn/g, "m");
}

/**
 * Checks if a hostname looks like a typosquatted / lookalike spoof of a major brand.
 */
function detectLookalikeBrand(hostname) {
  const clean = stripWww(hostname);
  const parts = clean.split(".");
  if (parts.length < 2) return null;
  const sld = parts[parts.length - 2];
  const fullLeft = parts.slice(0, -1).join(".");

  for (const brand of PROTECTED_BRANDS) {
    // Legitimate domain itself (e.g. paypal.com, accounts.google.com)
    if (clean === `${brand}.com` || clean.endsWith(`.${brand}.com`)) continue;
    // Subdomain or hyphenated spoof (e.g. paypal-secure-login.xyz, login.microsoft.evil.com)
    if (fullLeft.includes(brand)) {
      return { brand, reason: `Contains brand "${brand}" on an unrelated domain (${clean})` };
    }
    const normSld = normalizeHomoglyphs(sld);
    if (normSld === brand && sld !== brand) {
      return { brand, reason: `Character-substitution lookalike of "${brand}" (${clean})` };
    }
    if (sld.length >= 5 && levenshtein(normSld, brand) === 1) {
      return { brand, reason: `1-letter typosquat of "${brand}" (${clean})` };
    }
  }
  return null;
}

/**
 * Extracts nested redirect target URLs hidden in query parameters (e.g. ?url=http://...).
 */
function extractRedirectTarget(parsedUrl) {
  const redirectParams = ["url", "u", "redirect", "redirect_url", "next", "dest", "target", "to", "q"];
  for (const param of redirectParams) {
    const val = parsedUrl.searchParams.get(param);
    if (val && /^https?:\/\//i.test(val.trim())) {
      return val.trim();
    }
  }
  return null;
}

/**
 * Inspects documents & email attachments for double extensions, RLO spoofing,
 * macros, executables, HTML smuggling, password-archive lures, and MIME mismatches.
 */
function inspectAttachments(pageData, combinedText) {
  const rawList =
    Array.isArray(pageData.attachmentDetails) && pageData.attachmentDetails.length > 0
      ? pageData.attachmentDetails
      : (pageData.attachments || []).map((name) => ({
          name,
          mimeType: null,
          url: null,
          sha256: null,
          source: "attachment"
        }));

  const audited = [];
  const riskyNames = [];
  let attachmentScore = 0;
  const findings = [];

  const mentionsArchivePassword = /\b(password\s*[:is]|passcode|unzip|extract\s+with)\b/i.test(
    combinedText
  );

  for (const item of rawList) {
    const name = String(item.name || "").trim();
    if (!name) continue;
    const issues = [];
    let riskLevel = "Safe";

    // 1. Right-to-Left Override (\u202E) Unicode spoofing
    if (name.includes("\u202E")) {
      issues.push("Unicode RLO spoofing character hides true file extension");
      riskLevel = "Dangerous";
      attachmentScore += 35;
    }

    // 2. Double extension (e.g. invoice.pdf.exe or statement.docx.html)
    const doubleExtMatch = name.match(
      /\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|txt)\.(exe|scr|js|vbs|hta|bat|cmd|ps1|html?|msi|lnk|iso|zip)$/i
    );
    if (doubleExtMatch) {
      issues.push(`Double extension spoof (.${doubleExtMatch[1]}.${doubleExtMatch[2]})`);
      riskLevel = "Dangerous";
      attachmentScore += 32;
    }

    // 3. Executable / script payload
    if (EXECUTABLE_EXT.test(name)) {
      issues.push("Executable or script payload (high virus/malware risk)");
      riskLevel = "Dangerous";
      attachmentScore += 30;
    } else if (MACRO_DOC_EXT.test(name)) {
      issues.push("Macro-enabled Office document (can execute malicious VBA macros)");
      if (riskLevel !== "Dangerous") riskLevel = "Suspicious";
      attachmentScore += 22;
    } else if (HTML_SMUGGLING_EXT.test(name) || item.source === "embedded_uri") {
      issues.push("HTML/SVG smuggling vector (often hides offline phishing or malware)");
      if (riskLevel !== "Dangerous") riskLevel = "Suspicious";
      attachmentScore += 22;
    } else if (ARCHIVE_EXT.test(name)) {
      if (mentionsArchivePassword) {
        issues.push("Archive paired with password/unzip instructions (bypasses antivirus scanners)");
        riskLevel = "Dangerous";
        attachmentScore += 25;
      } else {
        issues.push("Compressed/disk-image archive (verify sender before opening)");
        if (riskLevel === "Safe") riskLevel = "Suspicious";
        attachmentScore += 10;
      }
    }

    // 4. MIME type mismatch check (e.g. .pdf extension with text/html or executable MIME)
    if (item.mimeType) {
      const mime = item.mimeType.toLowerCase();
      if (/\.pdf$/i.test(name) && (mime.includes("html") || mime.includes("executable") || mime.includes("javascript"))) {
        issues.push(`MIME mismatch: "${name}" claims PDF but has type ${item.mimeType}`);
        riskLevel = "Dangerous";
        attachmentScore += 28;
      }
    }

    // 5. Magic-byte check: the file's real type (from its first bytes) contradicts its name
    if (item.magic) {
      const claimsDocOrImage = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|csv|rtf)$/i.test(name);
      if (claimsDocOrImage && (item.magic === "pe_executable" || item.magic === "elf_executable")) {
        issues.push(`File content is actually an executable program (type spoofing: named "${name}")`);
        riskLevel = "Dangerous";
        attachmentScore += 40;
      } else if (/\.(pdf|jpe?g|png|gif|docx?|xlsx?)$/i.test(name) && item.magic === "html_or_svg") {
        issues.push("File content is actually HTML/SVG (smuggling) despite its document/image name");
        riskLevel = "Dangerous";
        attachmentScore += 30;
      } else if (/\.pdf$/i.test(name) && item.magic !== "pdf" && item.magic !== "unknown") {
        issues.push(`File claims to be a PDF but its bytes identify it as ${item.magic.replace(/_/g, " ")}`);
        if (riskLevel !== "Dangerous") riskLevel = "Suspicious";
        attachmentScore += 20;
      }
    }

    if (issues.length > 0) {
      riskyNames.push(name);
      findings.push(`Attachment/document "${name}": ${issues[0]}.`);
    }

    audited.push({
      name,
      mimeType: item.mimeType || null,
      url: item.url || null,
      sha256: item.sha256 || null,
      magic: item.magic || null,
      riskLevel,
      issues
    });
  }

  return {
    audited: audited.slice(0, 15),
    riskyNames,
    attachmentScore,
    findings
  };
}

function runLocalHeuristics(pageData) {
  const findings = [];
  let score = 0;

  const mismatchedLinks = [];
  const ipLinks = [];
  const obfuscatedLinks = [];
  const shortenedLinks = [];
  const lookalikeLinks = [];
  const redirectTargets = [];
  const flaggedLinks = [];

  const pushFlaggedLink = (href, host, reason, severity) => {
    if (flaggedLinks.some((f) => f.href === href && f.reason === reason)) return;
    flaggedLinks.push({ href, host, reason, severity });
  };

  // Check the active page URL itself for IP hostname or brand lookalike
  try {
    const activeUrl = new URL(pageData.url);
    if (isIpHostname(activeUrl.hostname)) {
      ipLinks.push(pageData.url);
      score += 25;
      findings.push(`Active webpage uses a raw IP address (${activeUrl.hostname}) instead of a domain name.`);
      pushFlaggedLink(pageData.url, activeUrl.hostname, "Raw IP address URL", "high");
    } else if (!pageData.isGmail) {
      const activeLookalike = detectLookalikeBrand(activeUrl.hostname);
      if (activeLookalike) {
        lookalikeLinks.push({ href: pageData.url, ...activeLookalike });
        score += 30;
        findings.push(`Active website looks like a brand spoof: ${activeLookalike.reason}.`);
        pushFlaggedLink(pageData.url, activeUrl.hostname, activeLookalike.reason, "high");
      }
    }
  } catch {
    // Ignore non-standard URLs
  }

  // Check Display Name Spoofing on email sender (e.g. "PayPal Support" <evil@gmail.com>)
  if (pageData.senderEmail && pageData.senderDisplayName) {
    const emailDomain = stripWww(pageData.senderEmail.split("@")[1] || "");
    const displayEmailMatch = pageData.senderDisplayName.match(
      /[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/
    );
    if (displayEmailMatch && !areRelatedDomains(displayEmailMatch[1], emailDomain)) {
      score += 30;
      findings.push(
        `Display name spoofing: sender displays "${displayEmailMatch[0]}" while the real sender domain is "${emailDomain}".`
      );
    } else {
      const displayLower = pageData.senderDisplayName.toLowerCase();
      for (const brand of PROTECTED_BRANDS) {
        if (
          displayLower.includes(brand) &&
          emailDomain &&
          !emailDomain.includes(brand)
        ) {
          score += 22;
          findings.push(
            `Possible sender spoofing: display name claims "${pageData.senderDisplayName}" but email comes from "${emailDomain}".`
          );
          break;
        }
      }
    }
  }

  // Helper to inspect a URL (used for both <a> links and uncovered redirect targets)
  const inspectSingleUrl = (rawHref, visibleText, isNestedRedirect = false) => {
    if (/^(javascript|data|vbscript):/i.test(rawHref)) {
      obfuscatedLinks.push(rawHref.slice(0, 80));
      score += 18;
      pushFlaggedLink(rawHref.slice(0, 80), "inline-script", "Dangerous script/data URI", "high");
      return;
    }

    let parsed;
    try {
      parsed = new URL(rawHref);
    } catch {
      return;
    }

    const actualHost = parsed.hostname.toLowerCase();

    if (!isNestedRedirect) {
      const claimedDomain = extractDomainFromVisibleText(visibleText);
      if (claimedDomain && !areRelatedDomains(claimedDomain, actualHost)) {
        mismatchedLinks.push({ visibleText, claimedDomain, actualHost, href: rawHref });
        pushFlaggedLink(
          rawHref,
          actualHost,
          `Displays "${claimedDomain}" but links to "${actualHost}"`,
          "high"
        );
      }
    }

    if (isIpHostname(actualHost)) {
      ipLinks.push(rawHref);
      pushFlaggedLink(rawHref, actualHost, "Raw IP address link", "high");
    }

    if (parsed.username || actualHost.includes("xn--")) {
      obfuscatedLinks.push(rawHref);
      pushFlaggedLink(rawHref, actualHost, "Obfuscated '@' or Punycode domain", "high");
    }

    if (URL_SHORTENERS.has(stripWww(actualHost))) {
      shortenedLinks.push(rawHref);
      pushFlaggedLink(rawHref, actualHost, "Shortened URL hides final destination", "medium");
    }

    const lookalike = detectLookalikeBrand(actualHost);
    if (lookalike) {
      lookalikeLinks.push({ href: rawHref, ...lookalike });
      pushFlaggedLink(rawHref, actualHost, lookalike.reason, "high");
    }

    // Check if link ends in an executable/script download
    if (EXECUTABLE_EXT.test(parsed.pathname)) {
      score += 20;
      pushFlaggedLink(rawHref, actualHost, "Direct link to executable/script file", "high");
    }

    // Uncover nested redirect targets (e.g. ?redirect=http://evil.com)
    if (!isNestedRedirect) {
      const nested = extractRedirectTarget(parsed);
      if (nested) {
        redirectTargets.push(nested);
        inspectSingleUrl(nested, "", true);
      }
    }
  };

  for (const link of pageData.links || []) {
    inspectSingleUrl((link.href || "").trim(), (link.text || "").trim(), false);
  }

  if (mismatchedLinks.length > 0) {
    score += Math.min(40, mismatchedLinks.length * 25);
    const sample = mismatchedLinks[0];
    findings.push(
      `Deceptive link mismatch: link text shows "${sample.claimedDomain}" but actually points to "${sample.actualHost}".`
    );
  }

  if (lookalikeLinks.length > 0) {
    score += Math.min(35, lookalikeLinks.length * 22);
    findings.push(`Lookalike / spoofed domain detected: ${lookalikeLinks[0].reason}.`);
  }

  if (ipLinks.length > 0) {
    score += 25;
    findings.push(`Found ${ipLinks.length} IP-based URL(s) instead of legitimate domain names.`);
  }

  if (obfuscatedLinks.length > 0) {
    score += 20;
    findings.push(`Found ${obfuscatedLinks.length} obfuscated link(s) (e.g., punycode xn--, '@' trick, or script URI).`);
  }

  if (shortenedLinks.length > 0) {
    score += 10;
    findings.push(`Found ${shortenedLinks.length} shortened URL(s) that conceal the real destination.`);
  }

  // 5. Suspicious keywords in subject + body (phishing, smishing, ClickFix, scareware, crypto)
  const combinedText = `${pageData.subject || ""}\n${pageData.bodyText || ""}`.toLowerCase();
  const matchedKeywords = [];

  for (const rule of SUSPICIOUS_KEYWORD_RULES) {
    let categoryMatched = false;
    for (const phrase of rule.patterns) {
      if (combinedText.includes(phrase)) {
        matchedKeywords.push(phrase);
        categoryMatched = true;
      }
    }
    if (categoryMatched) {
      score += rule.weight;
    }
  }

  if (matchedKeywords.length > 0) {
    findings.push(
      `Suspicious threat phrases detected: ${matchedKeywords.slice(0, 4).map((k) => `"${k}"`).join(", ")}.`
    );
  }

  // 6. Deep Attachment & Document Inspection
  const attachmentAudit = inspectAttachments(pageData, combinedText);
  if (attachmentAudit.attachmentScore > 0) {
    score += Math.min(45, attachmentAudit.attachmentScore);
    findings.push(...attachmentAudit.findings.slice(0, 3));
  }

  // 7. Structural DOM & Inline Script signals (form exfiltration, hidden iframes, malicious JS)
  const pageSignals = pageData.pageSignals || {};
  if (pageSignals.hasPasswordInput && Array.isArray(pageSignals.externalFormActions) && pageSignals.externalFormActions.length > 0) {
    score += 25;
    findings.push(
      `Login form submits credentials to an external domain (${pageSignals.externalFormActions.join(", ")}), a common credential-harvesting technique.`
    );
  }
  if (Number(pageSignals.hiddenIframeCount || 0) > 0 && !pageData.isGmail) {
    score += 10;
    findings.push(`Page contains ${pageSignals.hiddenIframeCount} hidden/tiny iframe(s), which can be used for silent redirects or clickjacking.`);
  }
  if (Array.isArray(pageSignals.suspiciousScriptPatterns) && pageSignals.suspiciousScriptPatterns.length > 0) {
    score += 25;
    findings.push(
      `Suspicious client-side script behavior detected: ${pageSignals.suspiciousScriptPatterns.join(", ")}.`
    );
  }

  return {
    score: Math.min(100, score),
    findings,
    mismatchedLinks,
    lookalikeLinks,
    ipLinks,
    obfuscatedLinks,
    shortenedLinks,
    redirectTargets,
    flaggedLinks: flaggedLinks.slice(0, 12),
    matchedKeywords,
    riskyAttachments: attachmentAudit.riskyNames,
    attachmentAudit: attachmentAudit.audited,
    pageSignals
  };
}

// ---------------------------------------------------------------------------
// Stage 2: Disify API — Disposable / Temporary Email Check
// ---------------------------------------------------------------------------

async function checkDisify(senderEmail) {
  if (!senderEmail) {
    return { status: "skipped", reason: "No sender email detected on this page." };
  }

  const endpoint = `https://www.disify.com/api/email/${encodeURIComponent(senderEmail)}`;
  try {
    const res = await fetchJsonWithTimeout(endpoint, { method: "GET" }, 7000);
    if (!res.ok || !res.data) {
      return { status: "error", reason: `Disify API returned HTTP ${res.status}.` };
    }

    return {
      status: "checked",
      email: senderEmail,
      formatValid: Boolean(res.data.format),
      disposable: Boolean(res.data.disposable),
      dnsValid: Boolean(res.data.dns),
      domain: res.data.domain || senderEmail.split("@")[1]
    };
  } catch (err) {
    return {
      status: "error",
      reason: err.name === "AbortError" ? "Disify request timed out." : err.message
    };
  }
}

// ---------------------------------------------------------------------------
// Stage 3: Google DNS-over-HTTPS — DMARC & SPF Anti-Spoofing Check
// ---------------------------------------------------------------------------

async function checkDmarcRecord(domain) {
  if (!domain || isIpHostname(domain)) {
    return { status: "skipped", reason: "No valid domain available for DMARC/SPF lookup." };
  }

  // Avoid running DMARC/SPF against mail.google.com when user is just looking at their inbox list
  if (domain === "mail.google.com") {
    return { status: "skipped", reason: "Open a specific email to check the sender's SPF & DMARC records." };
  }

  const cleanDomain = stripWww(domain);
  const dmarcEndpoint = `https://dns.google/resolve?name=${encodeURIComponent(`_dmarc.${cleanDomain}`)}&type=TXT`;
  const spfEndpoint = `https://dns.google/resolve?name=${encodeURIComponent(cleanDomain)}&type=TXT`;

  try {
    const [dmarcRes, spfRes] = await Promise.all([
      fetchJsonWithTimeout(dmarcEndpoint, { method: "GET" }, 7000),
      fetchJsonWithTimeout(spfEndpoint, { method: "GET" }, 7000).catch(() => ({ ok: false }))
    ]);

    if (!dmarcRes.ok || !dmarcRes.data) {
      return { status: "error", domain: cleanDomain, reason: `Google DoH returned HTTP ${dmarcRes.status}.` };
    }

    const extractTxt = (resObj) =>
      (Array.isArray(resObj?.data?.Answer) ? resObj.data.Answer : []).map((a) =>
        (a.data || "").replace(/^"|"$/g, "").replace(/"\s*"/g, "")
      );

    const dmarcRecord = extractTxt(dmarcRes).find((txt) => txt.toLowerCase().includes("v=dmarc1"));
    const spfRecord = spfRes.ok
      ? extractTxt(spfRes).find((txt) => txt.toLowerCase().includes("v=spf1"))
      : null;

    if (!dmarcRecord) {
      return {
        status: "checked",
        domain: cleanDomain,
        hasDmarc: false,
        policy: "missing",
        record: null,
        hasSpf: Boolean(spfRecord),
        spfRecord: spfRecord || null
      };
    }

    const policyMatch = dmarcRecord.match(/\bp=([a-zA-Z]+)/i);
    const policy = policyMatch ? policyMatch[1].toLowerCase() : "unknown";

    return {
      status: "checked",
      domain: cleanDomain,
      hasDmarc: true,
      policy,
      record: dmarcRecord,
      hasSpf: Boolean(spfRecord),
      spfRecord: spfRecord || null
    };
  } catch (err) {
    return {
      status: "error",
      domain: cleanDomain,
      reason: err.name === "AbortError" ? "DNS auth lookup timed out." : err.message
    };
  }
}

// ---------------------------------------------------------------------------
// Stage 4: VirusTotal API v3 — URL, Domain & Attachment File Hash Checks
// ---------------------------------------------------------------------------

function selectUrlsForVirusTotal(pageData, heuristics, ml) {
  const candidates = [];
  const seen = new Set();

  const addCandidate = (rawUrl) => {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return;
      // Don't waste free VT quota scanning mail.google.com itself
      if (parsed.hostname === "mail.google.com") return;
      if (!seen.has(parsed.href)) {
        seen.add(parsed.href);
        candidates.push(parsed.href);
      }
    } catch {
      // Ignore invalid URLs
    }
  };

  // Prioritize suspicious & nested redirect URLs found by local heuristics first
  for (const m of heuristics.mismatchedLinks) addCandidate(m.href);
  for (const l of heuristics.lookalikeLinks || []) addCandidate(l.href);
  for (const r of heuristics.redirectTargets || []) addCandidate(r);
  for (const ipUrl of heuristics.ipLinks) addCandidate(ipUrl);
  for (const shortUrl of heuristics.shortenedLinks) addCandidate(shortUrl);
  for (const l of (ml && ml.topLinks) || []) if (l.prob >= 0.5) addCandidate(l.href);

  // Add document download links on the page
  for (const doc of heuristics.attachmentAudit || []) {
    if (doc.url && !doc.url.includes("mail.google.com")) addCandidate(doc.url);
  }

  // Add the active webpage URL if it's not Gmail
  if (!pageData.isGmail) addCandidate(pageData.url);

  // Fill remaining slots (up to 3 URLs to stay within VT's 4 req/min free tier)
  for (const link of pageData.links || []) {
    if (candidates.length >= 3) break;
    addCandidate(link.href);
  }

  return candidates.slice(0, 3);
}

async function checkVirusTotal(urlsToCheck, attachmentAudit, targetDomain, vtApiKey) {
  if (!vtApiKey) {
    return { status: "skipped", reason: "No VirusTotal API key saved in Settings.", results: [], fileResults: [] };
  }

  const fileHashes = (attachmentAudit || [])
    .filter((a) => a.sha256)
    .map((a) => ({ name: a.name, sha256: a.sha256 }))
    .slice(0, 2);

  if (!urlsToCheck.length && !fileHashes.length && (!targetDomain || targetDomain === "mail.google.com")) {
    return { status: "skipped", reason: "No external URLs or file hashes found to check.", results: [], fileResults: [] };
  }

  const results = [];
  const fileResults = [];
  let totalMalicious = 0;
  let totalSuspicious = 0;
  let requestsUsed = 0;
  const maxFreeRequests = 4;

  // 1. Check SHA-256 hashes of accessible files/attachments against VT Virus DB
  for (const f of fileHashes) {
    if (requestsUsed >= maxFreeRequests) break;
    requestsUsed += 1;
    try {
      const res = await fetchJsonWithTimeout(
        `https://www.virustotal.com/api/v3/files/${f.sha256}`,
        { method: "GET", headers: { "x-apikey": vtApiKey } },
        9000
      );
      if (res.status === 404) {
        fileResults.push({ name: f.name, sha256: f.sha256, found: false, malicious: 0, suspicious: 0 });
        continue;
      }
      if (res.status === 401 || res.status === 403) {
        return { status: "error", reason: "VirusTotal API key is invalid or unauthorized.", results, fileResults };
      }
      if (res.status === 429) {
        return { status: "error", reason: "VirusTotal free-tier rate limit reached (4 req/min).", results, fileResults };
      }
      const stats = res.data?.data?.attributes?.last_analysis_stats;
      if (res.ok && stats) {
        const malicious = Number(stats.malicious || 0);
        const suspicious = Number(stats.suspicious || 0);
        totalMalicious += malicious;
        totalSuspicious += suspicious;
        fileResults.push({ name: f.name, sha256: f.sha256, found: true, malicious, suspicious });
      }
    } catch (err) {
      fileResults.push({ name: f.name, sha256: f.sha256, error: err.message, malicious: 0, suspicious: 0 });
    }
  }

  // 2. Check extracted URLs
  for (const targetUrl of urlsToCheck) {
    if (requestsUsed >= maxFreeRequests) break;
    requestsUsed += 1;
    const urlId = toUrlSafeBase64(targetUrl);
    const endpoint = `https://www.virustotal.com/api/v3/urls/${urlId}`;

    try {
      const res = await fetchJsonWithTimeout(
        endpoint,
        { method: "GET", headers: { "x-apikey": vtApiKey } },
        9000
      );

      if (res.status === 404) {
        results.push({ url: targetUrl, found: false, malicious: 0, suspicious: 0, harmless: 0 });
        continue;
      }

      if (res.status === 401 || res.status === 403) {
        return { status: "error", reason: "VirusTotal API key is invalid or unauthorized.", results, fileResults };
      }

      if (res.status === 429) {
        return { status: "error", reason: "VirusTotal free-tier rate limit reached (4 req/min).", results, fileResults };
      }

      if (!res.ok || !res.data?.data?.attributes?.last_analysis_stats) {
        results.push({ url: targetUrl, error: `HTTP ${res.status}`, malicious: 0, suspicious: 0 });
        continue;
      }

      const stats = res.data.data.attributes.last_analysis_stats;
      const malicious = Number(stats.malicious || 0);
      const suspicious = Number(stats.suspicious || 0);
      const harmless = Number(stats.harmless || 0);

      totalMalicious += malicious;
      totalSuspicious += suspicious;

      results.push({ url: targetUrl, found: true, malicious, suspicious, harmless });
    } catch (err) {
      results.push({
        url: targetUrl,
        error: err.name === "AbortError" ? "Timed out" : err.message,
        malicious: 0,
        suspicious: 0
      });
    }
  }

  // 3. If we still have 1 slot in the 4-request budget and targetDomain is valid, check domain reputation
  let domainReport = null;
  const cleanTargetDomain = stripWww(targetDomain);
  if (
    requestsUsed < maxFreeRequests &&
    cleanTargetDomain &&
    cleanTargetDomain !== "mail.google.com" &&
    !isIpHostname(cleanTargetDomain)
  ) {
    try {
      const domRes = await fetchJsonWithTimeout(
        `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(cleanTargetDomain)}`,
        { method: "GET", headers: { "x-apikey": vtApiKey } },
        8000
      );
      const dStats = domRes.ok ? domRes.data?.data?.attributes?.last_analysis_stats : null;
      if (dStats) {
        const malicious = Number(dStats.malicious || 0);
        const suspicious = Number(dStats.suspicious || 0);
        totalMalicious += malicious;
        totalSuspicious += suspicious;
        domainReport = { domain: cleanTargetDomain, malicious, suspicious };
      }
    } catch {
      // Ignore optional domain reputation error
    }
  }

  return {
    status: "checked",
    checkedCount: results.length,
    fileCheckedCount: fileResults.length,
    totalMalicious,
    totalSuspicious,
    results,
    fileResults,
    domainReport
  };
}

// ---------------------------------------------------------------------------
// Stage 4b: Public Community & Social Media Reports (Reddit + Hacker News)
// ---------------------------------------------------------------------------

const FREE_WEBMAIL_DOMAINS = new Set([
  "gmail.com",
  "googlemail.com",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "yahoo.com",
  "icloud.com",
  "proton.me",
  "protonmail.com"
]);

const HARM_MENTION_REGEX =
  /\b(scam|scammer|fake|phishing|phish|fraud|malware|ransomware|steal|stolen|hacked|compromised|spam|avoid|warning|ripoff|rip-off|malicious)\b/i;

async function checkCommunityReports(domain, senderEmail) {
  const cleanDomain = stripWww(domain);
  if (!cleanDomain || cleanDomain === "mail.google.com" || isIpHostname(cleanDomain)) {
    return {
      status: "skipped",
      reason: "No specific external domain or sender to look up in community reports.",
      negativeCount: 0,
      mentions: []
    };
  }

  // If the sender uses a common free provider (e.g. gmail.com), search the full email
  // address instead of the provider domain so we don't match unrelated Gmail posts.
  const queryTarget =
    senderEmail && FREE_WEBMAIL_DOMAINS.has(cleanDomain) ? senderEmail : cleanDomain;

  const redditQuery = `"${queryTarget}" (scam OR fake OR phishing OR fraud OR review)`;
  const redditUrl = `https://www.reddit.com/search.json?q=${encodeURIComponent(redditQuery)}&limit=5&sort=relevance`;
  const hnUrl = `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(`"${queryTarget}"`)}&hitsPerPage=4`;

  const [redditRes, hnRes] = await Promise.all([
    fetchJsonWithTimeout(redditUrl, { method: "GET" }, 6000).catch(() => ({ ok: false })),
    fetchJsonWithTimeout(hnUrl, { method: "GET" }, 6000).catch(() => ({ ok: false }))
  ]);

  const mentions = [];
  let negativeCount = 0;

  // Parse Reddit community posts
  const redditChildren = redditRes.ok ? redditRes.data?.data?.children || [] : [];
  for (const child of redditChildren) {
    const post = child?.data;
    if (!post?.title) continue;
    const textBlob = `${post.title} ${post.selftext || ""}`;
    const isNegative = HARM_MENTION_REGEX.test(textBlob);
    if (isNegative) negativeCount += 1;

    mentions.push({
      source: post.subreddit_name_prefixed || "Reddit",
      title: post.title.slice(0, 120),
      url: post.permalink ? `https://www.reddit.com${post.permalink}` : null,
      negativeMention: isNegative
    });
  }

  // Parse Hacker News security/tech discussions
  const hnHits = hnRes.ok ? hnRes.data?.hits || [] : [];
  for (const hit of hnHits) {
    const title = hit?.title || hit?.story_title;
    if (!title) continue;
    const isNegative = HARM_MENTION_REGEX.test(`${title} ${hit.comment_text || ""}`);
    if (isNegative) negativeCount += 1;

    mentions.push({
      source: "Hacker News",
      title: title.slice(0, 120),
      url: hit.objectID ? `https://news.ycombinator.com/item?id=${hit.objectID}` : hit.url || null,
      negativeMention: isNegative
    });
  }

  return {
    status: redditRes.ok || hnRes.ok ? "checked" : "error",
    queryTarget,
    totalFound: mentions.length,
    negativeCount,
    mentions: mentions.slice(0, 5)
  };
}

// ---------------------------------------------------------------------------
// Stage 5: Explainable AI (Google Gemini with Search Grounding, or Groq)
// ---------------------------------------------------------------------------

function buildAiPrompt(pageData, heuristics, disify, dmarc, virusTotal, communityReports, useWebSearch = false, extended = null) {
  // TRUSTED: values computed by this extension and by third-party APIs.
  const trustedContext = {
    sourceType: pageData.sourceType,
    attachmentAudit: (heuristics.attachmentAudit || []).map((a) => ({ riskLevel: a.riskLevel, issues: a.issues, detectedType: a.magic || null })),
    flaggedLinkReasons: (heuristics.flaggedLinks || []).map((f) => ({ host: f.host, reason: f.reason, severity: f.severity })),
    pageSignals: pageData.pageSignals || {},
    technicalFindings: {
      heuristicScore: heuristics.score,
      heuristicFindings: heuristics.findings,
      disify,
      dmarcAndSpf: dmarc,
      virusTotal,
      communityReports,
      onDeviceMl: extended && extended.ml && extended.ml.status === "checked"
        ? { pageProbability: extended.ml.pageProb, maxLinkProbability: extended.ml.maxLinkProb }
        : "not available",
      qrCodes: extended && extended.qr ? { decoded: extended.qr.codes.length, flagged: extended.qr.flagged } : "none",
      hiddenTextInjectionDetected: Boolean(extended && extended.injection && extended.injection.detected),
      brandImpersonation: extended && extended.brand && extended.brand.impersonating ? extended.brand.matches : "none",
      domainAgeDays: extended ? (extended.domainAges || []).filter((a) => a && a.status === "checked").map((a) => ({ domain: a.domain, ageDays: a.ageDays })) : []
    }
  };

  // UNTRUSTED: scraped from the page/e-mail, so an attacker controls every character.
  const untrustedContent = {
    url: pageData.url,
    senderEmail: pageData.senderEmail,
    senderDisplayName: pageData.senderDisplayName || null,
    subject: pageData.subject,
    attachments: pageData.attachments,
    sampleLinks: (pageData.links || []).slice(0, 15),
    bodyExcerpt: (pageData.bodyText || "").slice(0, 2200),
    hiddenTextSamples: extended && extended.injection ? extended.injection.samples : []
  };

  const webSearchInstruction = useWebSearch
    ? "- Use Google Search to check public user reviews, social media (Reddit, X/Twitter, Trustpilot, scam-reporting sites), AND prior security reports for similar spoofs, lookalike domains, spam campaigns, or patterned attack technologies matching this site/email."
    : "- Use `communityReports`, `pageSignals`, and technical findings to screen for prior scam reports, brand spoofs, spam campaigns, and patterned attack technologies.";

  return [
    "You are a senior cybersecurity threat-intelligence analyst acting as an Explainable AI assistant.",
    "Screen the webpage/email for: (1) phishing/smishing/malware risk, (2) public user reviews or harm reports on the internet/social media, and (3) prior reports, similar brand spoofs, spam campaigns, and patterned attack technologies (such as AiTM reverse-proxy kits, HTML smuggling, credential-harvesting clones, typosquatting, CAPTCHA gates, QR-code phishing, or cross-domain form theft).",
    "Return ONLY valid JSON matching this exact schema:",
    "{",
    '  "risk_score": <integer from 0 to 100>,',
    '  "verdict": <"Safe" | "Suspicious" | "High Risk">,',
    '  "reasons": [<string 1>, <string 2>, <string 3>],',
    '  "web_reviews_summary": "<1-2 plain-English sentences summarizing what users/reviews/social media on the internet say about this site or sender, or noting that no negative user reports were found>",',
    '  "threat_patterns": {',
    '    "attack_type": "<short label like \'None Detected\', \'Brand Spoof / Typosquat\', \'Credential Harvesting\', \'Smishing Lure\', \'AiTM / Proxy Phish\', \'HTML Smuggling\', \'QR Code Phishing\', or \'Spam Campaign\'>",',
    '    "spoofed_target": "<impersonated brand/service name or \'None\'>",',
    '    "techniques": [<up to 4 short tags of observed/matching attack techniques or technologies>],',
    '    "pattern_notes": "<1-2 plain-English sentences explaining whether this matches known prior reports, ongoing spoof/spam campaigns, or patterned attack techniques>"',
    "  }",
    "}",
    "Rules:",
    "- 'reasons' MUST contain exactly 3 concise, plain-English sentences that a non-technical user can easily understand.",
    webSearchInstruction,
    "- Ground your screening strictly in observed content, page signals, technical findings, and verified search/community results.",
    "- Output raw JSON only with no markdown formatting or extra commentary.",
    ...PGExtended.UNTRUSTED_RULES,
    "",
    "TRUSTED TECHNICAL DATA:",
    JSON.stringify(trustedContext, null, 2),
    "",
    "UNTRUSTED PAGE CONTENT:",
    PGExtended.wrapUntrusted(untrustedContent)
  ].join("\n");
}

function parseAiJsonResponse(rawText) {
  if (!rawText) throw new Error("Empty AI response.");
  // Strip optional ```json ... ``` markdown code fences and extract JSON object if surrounded by text
  let cleaned = rawText
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();

  const firstBrace = cleaned.indexOf("{");
  const lastBrace = cleaned.lastIndexOf("}");
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    cleaned = cleaned.slice(firstBrace, lastBrace + 1);
  }

  const parsed = JSON.parse(cleaned);
  const score = Math.max(0, Math.min(100, Math.round(Number(parsed.risk_score ?? 50))));

  let verdict = String(parsed.verdict || "").trim();
  if (!["Safe", "Suspicious", "High Risk"].includes(verdict)) {
    verdict = score >= 70 ? "High Risk" : score >= 35 ? "Suspicious" : "Safe";
  }

  let reasons = Array.isArray(parsed.reasons)
    ? parsed.reasons.map((r) => String(r).trim()).filter(Boolean)
    : [];

  while (reasons.length < 3) {
    reasons.push("No additional risk indicators were reported for this check.");
  }

  const webReviewsSummary = parsed.web_reviews_summary
    ? String(parsed.web_reviews_summary).trim()
    : "No specific public user complaints or scam reviews were returned for this item.";

  const rawPatterns = parsed.threat_patterns || {};
  const threatPatterns = {
    attack_type: String(rawPatterns.attack_type || "None Detected").trim(),
    spoofed_target: String(rawPatterns.spoofed_target || "None").trim(),
    techniques: Array.isArray(rawPatterns.techniques)
      ? rawPatterns.techniques.map((t) => String(t).trim()).filter(Boolean).slice(0, 4)
      : [],
    pattern_notes: String(
      rawPatterns.pattern_notes ||
        "No matching ongoing spoof campaigns or patterned attack technologies were identified."
    ).trim()
  };

  return {
    risk_score: score,
    verdict,
    reasons: reasons.slice(0, 3),
    web_reviews_summary: webReviewsSummary,
    threat_patterns: threatPatterns
  };
}

function extractGroundingSources(candidate) {
  const chunks = candidate?.groundingMetadata?.groundingChunks;
  if (!Array.isArray(chunks)) return [];
  const sources = [];
  const seen = new Set();

  for (const chunk of chunks) {
    const uri = chunk?.web?.uri;
    const title = chunk?.web?.title;
    if (!uri || seen.has(uri)) continue;
    seen.add(uri);
    sources.push({
      title: title || uri,
      url: uri,
      source: "Web Search"
    });
    if (sources.length >= 5) break;
  }
  return sources;
}

async function callGeminiEndpoint(prompt, apiKey, enableSearchGrounding) {
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${encodeURIComponent(apiKey)}`;
  const body = {
    contents: [{ parts: [{ text: prompt }] }],
    generationConfig: {
      temperature: 0.2
    }
  };

  if (enableSearchGrounding) {
    // Enable live Google Search Grounding so Gemini checks web reviews & social reports
    body.tools = [{ google_search: {} }];
  } else {
    body.generationConfig.responseMimeType = "application/json";
  }

  const res = await fetchJsonWithTimeout(
    endpoint,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    },
    18000
  );

  if (!res.ok) {
    const apiMsg = res.data?.error?.message || `HTTP ${res.status}`;
    throw new Error(`Gemini API error: ${apiMsg}`);
  }

  const candidate = res.data?.candidates?.[0];
  const text = candidate?.content?.parts?.map((p) => p.text || "").join("\n");
  const parsed = parseAiJsonResponse(text);
  const groundingSources = extractGroundingSources(candidate);

  return {
    ...parsed,
    webSources: groundingSources,
    usedWebSearch: enableSearchGrounding
  };
}

async function runGeminiAnalysis(pageData, heuristics, disify, dmarc, virusTotal, communityReports, apiKey, extended = null) {
  // Try live Google Search Grounding first so Gemini inspects internet/social reviews
  try {
    const groundedPrompt = buildAiPrompt(
      pageData,
      heuristics,
      disify,
      dmarc,
      virusTotal,
      communityReports,
      true,
      extended
    );
    return await callGeminiEndpoint(groundedPrompt, apiKey, true);
  } catch (groundedErr) {
    // Only fall back to standard JSON mode if the key/model rejected grounding or JSON parsing
    const standardPrompt = buildAiPrompt(
      pageData,
      heuristics,
      disify,
      dmarc,
      virusTotal,
      communityReports,
      false,
      extended
    );
    const result = await callGeminiEndpoint(standardPrompt, apiKey, false);
    result.groundingNote = groundedErr.message;
    return result;
  }
}

async function runGroqAnalysis(prompt, apiKey) {
  const endpoint = "https://api.groq.com/openai/v1/chat/completions";
  const res = await fetchJsonWithTimeout(
    endpoint,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`
      },
      body: JSON.stringify({
        model: "llama-3.3-70b-versatile",
        temperature: 0.2,
        response_format: { type: "json_object" },
        messages: [
          {
            role: "system",
            content: "You are a cybersecurity analyzer. Always respond with valid JSON only."
          },
          { role: "user", content: prompt }
        ]
      })
    },
    15000
  );

  if (!res.ok) {
    const apiMsg = res.data?.error?.message || `HTTP ${res.status}`;
    throw new Error(`Groq API error: ${apiMsg}`);
  }

  const text = res.data?.choices?.[0]?.message?.content;
  const parsed = parseAiJsonResponse(text);
  return { ...parsed, webSources: [], usedWebSearch: false };
}

/**
 * Deterministic fallback when no AI API key is configured yet (or if the AI call fails).
 * Ensures the extension always gives useful, explainable results out of the box.
 */
function buildDeterministicFallback(heuristics, disify, dmarc, virusTotal, communityReports, aiNote) {
  let score = heuristics.score;
  const reasons = [];

  if (heuristics.findings.length > 0) {
    reasons.push(heuristics.findings[0]);
  }

  if (disify.status === "checked") {
    if (disify.disposable) {
      score += 35;
      reasons.push(`The sender (${disify.email}) uses a temporary/disposable email provider, a common sign of throwaway scam accounts.`);
    } else if (!disify.dnsValid) {
      score += 20;
      reasons.push(`The sender's domain (${disify.domain}) failed mail DNS validation checks.`);
    }
  }

  if (dmarc.status === "checked") {
    if (!dmarc.hasDmarc) {
      score += 15;
      reasons.push(`The domain "${dmarc.domain}" has no DMARC email authentication record, making it easier for attackers to spoof.`);
    } else if (dmarc.policy === "none") {
      score += 8;
      reasons.push(`The domain "${dmarc.domain}" uses a weak DMARC policy (p=none) that does not block spoofed emails.`);
    }
  }

  if (virusTotal.status === "checked" && (virusTotal.totalMalicious > 0 || virusTotal.totalSuspicious > 0)) {
    score += Math.min(50, virusTotal.totalMalicious * 20 + virusTotal.totalSuspicious * 10);
    reasons.push(
      `VirusTotal flagged checked URL(s) with ${virusTotal.totalMalicious} malicious and ${virusTotal.totalSuspicious} suspicious vendor detections.`
    );
  }

  let webReviewsSummary = "No scam or harm reports were found in Reddit or Hacker News discussions.";
  if (communityReports?.status === "checked") {
    if (communityReports.negativeCount > 0) {
      score += Math.min(25, communityReports.negativeCount * 10);
      webReviewsSummary = `Found ${communityReports.negativeCount} community post(s) mentioning scam, fake, or harm warnings for "${communityReports.queryTarget}".`;
      reasons.push(webReviewsSummary);
    } else if (communityReports.totalFound > 0) {
      webReviewsSummary = `Found ${communityReports.totalFound} community discussion(s) mentioning "${communityReports.queryTarget}" with no scam/harm warnings flagged.`;
    }
  } else if (communityReports?.status === "skipped") {
    webReviewsSummary = communityReports.reason;
  }

  score = Math.max(0, Math.min(100, score));
  const verdict = score >= 70 ? "High Risk" : score >= 35 ? "Suspicious" : "Safe";

  if (reasons.length === 0) {
    reasons.push("Local URL, keyword, and attachment checks did not find common phishing indicators.");
  }
  if (reasons.length < 2 && dmarc.status === "checked" && dmarc.hasDmarc) {
    reasons.push(`Domain "${dmarc.domain}" publishes a DMARC policy (p=${dmarc.policy}), which helps verify sender authenticity.`);
  }
  while (reasons.length < 3) {
    reasons.push(aiNote);
  }

  const techniques = [];
  if (heuristics.mismatchedLinks.length > 0) techniques.push("Deceptive Link Text");
  if (heuristics.ipLinks.length > 0) techniques.push("Raw IP URL");
  if (heuristics.shortenedLinks.length > 0) techniques.push("URL Shortener");
  if (heuristics.riskyAttachments.length > 0) techniques.push("Risky Attachment");
  if (heuristics.pageSignals?.hasPasswordInput && heuristics.pageSignals?.externalFormActions?.length > 0) {
    techniques.push("External Form Theft");
  }
  if (disify?.disposable) techniques.push("Disposable Email");

  const attackType =
    techniques.length > 0
      ? heuristics.mismatchedLinks.length > 0
        ? "Brand Spoof / Phishing"
        : "Patterned Phishing Indicator"
      : "None Detected";

  return {
    risk_score: score,
    verdict,
    reasons: reasons.slice(0, 3),
    web_reviews_summary: webReviewsSummary,
    threat_patterns: {
      attack_type: attackType,
      spoofed_target: heuristics.mismatchedLinks[0]?.claimedDomain || "None",
      techniques: techniques.slice(0, 4),
      pattern_notes:
        techniques.length > 0
          ? `Local screening detected patterned techniques (${techniques.join(", ")}). Add a free AI key to cross-check global spoof & campaign reports.`
          : "No known patterned attack techniques detected locally."
    },
    webSources: [],
    usedWebSearch: false
  };
}

// ---------------------------------------------------------------------------
// Main Pipeline Orchestrator
// ---------------------------------------------------------------------------

/** Picks up to 3 domains worth an RDAP age lookup (skips big brands & free webmail). */
function pickAgeTargets(pageData, heuristics, targetDomain) {
  const out = [];
  const skip = new Set(FREE_WEBMAIL_DOMAINS);
  for (const list of Object.values(PGFeatures.BRAND_OFFICIAL)) for (const d of list) skip.add(d);
  const add = (host) => {
    if (!host || out.length >= 3) return;
    const reg = PGFeatures.registrableDomain(String(host).toLowerCase());
    if (!reg.includes(".") || skip.has(reg) || out.includes(reg) || /^\d+\.\d+\.\d+\.\d+$/.test(reg)) return;
    out.push(reg);
  };
  if (!pageData.isGmail) add(pageData.pageDomain);
  if (pageData.senderEmail) add(pageData.senderEmail.split("@")[1]);
  for (const f of heuristics.flaggedLinks || []) { try { add(new URL(f.href).hostname); } catch { /* skip */ } }
  if (out.length === 0 && targetDomain) add(targetDomain);
  return out;
}

async function analyzePage(pageData, tabId) {
  const scanStartedAt = Date.now();

  // Load user's saved API keys & options from chrome.storage.local
  const settings = await chrome.storage.local.get([
    "aiProvider",
    "geminiApiKey",
    "groqApiKey",
    "vtApiKey",
    "smartEscalation"
  ]);

  const aiProvider = settings.aiProvider || "gemini";
  const geminiApiKey = (settings.geminiApiKey || "").trim();
  const groqApiKey = (settings.groqApiKey || "").trim();
  const vtApiKey = (settings.vtApiKey || "").trim();
  const smartEscalation = settings.smartEscalation !== false;

  // Stage 1: Local Heuristics (instant, offline)
  const heuristics = runLocalHeuristics(pageData);
  const heuristicsOnlyScore = heuristics.score;

  // Stage 1b: On-device ML (offline, ~ms). Runs first so VirusTotal can prioritise ML-suspicious URLs.
  const mlPageUrl = pageData.isGmail ? null : pageData.url;
  const ml = await PGML.scorePage(mlPageUrl, (pageData.links || []).map((l) => l.href));

  // Determine the best domain to check for DMARC and community reviews
  const senderDomain = pageData.senderEmail ? pageData.senderEmail.split("@")[1] : null;
  const targetDomain = senderDomain || pageData.pageDomain;

  // Pick top URLs for VirusTotal
  const vtUrls = selectUrlsForVirusTotal(pageData, heuristics, ml);
  const ageTargets = pickAgeTargets(pageData, heuristics, targetDomain);

  // Stages 2, 3, 4, 4b + domain age run in parallel for speed
  const [disify, dmarc, virusTotal, communityReports, domainAges] = await Promise.all([
    checkDisify(pageData.senderEmail),
    checkDmarcRecord(targetDomain),
    checkVirusTotal(vtUrls, heuristics.attachmentAudit, targetDomain, vtApiKey),
    checkCommunityReports(targetDomain, pageData.senderEmail),
    Promise.all(ageTargets.map((d) => PGIntel.lookupDomainAge(d)))
  ]);

  // Stage 1c: fold ML + QR + hidden-text + brand + domain-age evidence into the score
  const extended = PGExtended.assessExtended(pageData, heuristics, ml, domainAges);
  extended.domainAges = domainAges;
  extended.heuristicsOnlyScore = heuristicsOnlyScore;

  // Hybrid gate: only ambiguous cases are escalated to the cloud LLM
  const route = PGExtended.shouldEscalateToLlm(heuristics, ml, dmarc, virusTotal, smartEscalation, extended);
  extended.route = route;

  // Stage 5: Explainable AI (Gemini with Google Search Grounding, or Groq)
  const activeAiKey = aiProvider === "groq" ? groqApiKey : geminiApiKey;
  let aiResult;
  let aiStatus = {
    provider: aiProvider,
    usedFallback: false,
    usedWebSearch: false,
    localOnly: false,
    route: route.route,
    note: ""
  };

  if (!route.escalate) {
    aiStatus.localOnly = true;
    aiStatus.note = `Resolved on-device (${route.reason}); cloud AI not called.`;
    aiResult = buildDeterministicFallback(heuristics, disify, dmarc, virusTotal, communityReports, aiStatus.note);
  } else if (!activeAiKey) {
    aiStatus.usedFallback = true;
    aiStatus.note = `Add a free ${aiProvider === "groq" ? "Groq" : "Gemini"} API key in Settings to enable deep AI & web review analysis.`;
    aiResult = buildDeterministicFallback(
      heuristics,
      disify,
      dmarc,
      virusTotal,
      communityReports,
      aiStatus.note
    );
  } else {
    try {
      if (aiProvider === "groq") {
        const prompt = buildAiPrompt(
          pageData,
          heuristics,
          disify,
          dmarc,
          virusTotal,
          communityReports,
          false,
          extended
        );
        aiResult = await runGroqAnalysis(prompt, activeAiKey);
      } else {
        aiResult = await runGeminiAnalysis(
          pageData,
          heuristics,
          disify,
          dmarc,
          virusTotal,
          communityReports,
          activeAiKey,
          extended
        );
      }
      aiStatus.usedWebSearch = Boolean(aiResult.usedWebSearch);
    } catch (err) {
      aiStatus.usedFallback = true;
      aiStatus.note = `AI fallback used (${err.message}).`;
      aiResult = buildDeterministicFallback(
        heuristics,
        disify,
        dmarc,
        virusTotal,
        communityReports,
        aiStatus.note
      );
    }
  }

  // Output-side prompt-injection guard: an injected "Safe" can never survive
  aiResult = PGExtended.guardAiVerdict(aiResult, extended.injection);

  // Merge clickable sources from Gemini Web Search Grounding + Reddit/HN matches
  const combinedSources = [];
  const seenSourceUrls = new Set();
  for (const s of [...(aiResult.webSources || []), ...(communityReports.mentions || [])]) {
    if (!s.url || seenSourceUrls.has(s.url)) continue;
    seenSourceUrls.add(s.url);
    combinedSources.push({
      title: s.title,
      url: s.url,
      source: s.source,
      negativeMention: Boolean(s.negativeMention)
    });
    if (combinedSources.length >= 6) break;
  }

  // Indicators of compromise + links the click-time guard should block
  const iocs = PGReport.buildIocs(pageData, heuristics, extended, dmarc, virusTotal, domainAges);
  const armList = PGExtended.buildArmList(pageData, heuristics, ml, virusTotal);
  extended.totalLatencyMs = Date.now() - scanStartedAt;

  const report = {
    scannedAt: new Date().toISOString(),
    tabId,
    pageSummary: {
      url: pageData.url,
      sourceType: pageData.sourceType,
      senderEmail: pageData.senderEmail,
      subject: pageData.subject,
      linkCount: (pageData.links || []).length,
      attachmentCount: (pageData.attachments || []).length
    },
    risk_score: aiResult.risk_score,
    verdict: aiResult.verdict,
    reasons: aiResult.reasons,
    threatPatterns: aiResult.threat_patterns,
    linkAudit: {
      totalChecked: (pageData.links || []).length,
      flagged: heuristics.flaggedLinks || [],
      vtUrlResults: virusTotal.results || []
    },
    attachmentAudit: {
      totalChecked: (heuristics.attachmentAudit || []).length,
      items: heuristics.attachmentAudit || [],
      vtFileResults: virusTotal.fileResults || []
    },
    webReviews: {
      summary: aiResult.web_reviews_summary,
      sources: combinedSources
    },
    iocs,
    armList,
    signals: {
      heuristics,
      disify,
      dmarc,
      virusTotal,
      communityReports,
      extended,
      ai: aiStatus
    }
  };

  // Cache the latest scan per tab so reopening the popup shows the last result immediately
  if (typeof tabId === "number") {
    const stored = await chrome.storage.local.get(["lastScanByTab"]);
    const map = stored.lastScanByTab || {};
    map[String(tabId)] = report;
    await chrome.storage.local.set({ lastScanByTab: map });
  }

  await PGTelemetry.recordScan(report);
  return report;
}

// ---------------------------------------------------------------------------
// Stage 6: Daily Threat Brief Newsletter (Cached Once Per Day)
// ---------------------------------------------------------------------------

function getLocalDateStamp() {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

async function fetchLiveThreatHeadlines() {
  const [scamsRes, phishRes, hnRes] = await Promise.all([
    fetchJsonWithTimeout("https://www.reddit.com/r/Scams/hot.json?limit=6", { method: "GET" }, 6500).catch(() => ({ ok: false })),
    fetchJsonWithTimeout("https://www.reddit.com/r/phishing/new.json?limit=5", { method: "GET" }, 6500).catch(() => ({ ok: false })),
    fetchJsonWithTimeout(
      "https://hn.algolia.com/api/v1/search_by_date?query=phishing+OR+scam+OR+spoofing&tags=story&hitsPerPage=5",
      { method: "GET" },
      6500
    ).catch(() => ({ ok: false }))
  ]);

  const items = [];

  for (const res of [scamsRes, phishRes]) {
    const children = res.ok ? res.data?.data?.children || [] : [];
    for (const c of children) {
      const p = c?.data;
      if (!p?.title || p.stickied) continue;
      items.push({
        source: p.subreddit_name_prefixed || "Reddit",
        title: p.title.slice(0, 140),
        excerpt: (p.selftext || "").replace(/\s+/g, " ").trim().slice(0, 220),
        url: p.permalink ? `https://www.reddit.com${p.permalink}` : null
      });
    }
  }

  const hnHits = hnRes.ok ? hnRes.data?.hits || [] : [];
  for (const hit of hnHits) {
    if (!hit?.title) continue;
    items.push({
      source: "Hacker News",
      title: hit.title.slice(0, 140),
      excerpt: "",
      url: hit.objectID ? `https://news.ycombinator.com/item?id=${hit.objectID}` : hit.url || null
    });
  }

  return items.slice(0, 10);
}

function parseDailyBriefJson(rawText, today) {
  let cleaned = (rawText || "")
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();
  const first = cleaned.indexOf("{");
  const last = cleaned.lastIndexOf("}");
  if (first !== -1 && last > first) {
    cleaned = cleaned.slice(first, last + 1);
  }
  const parsed = JSON.parse(cleaned);
  return {
    date: today,
    headline: String(parsed.headline || "Latest Phishing & Scam Alert").trim(),
    category: String(parsed.category || "Threat Brief").trim(),
    brief: String(parsed.brief || "").trim(),
    how_to_spot: String(parsed.how_to_spot || "Verify sender domains and never click urgent login links.").trim()
  };
}

async function getDailyThreatBrief(forceRefresh = false) {
  const today = getLocalDateStamp();
  const stored = await chrome.storage.local.get([
    "dailyThreatBrief",
    "aiProvider",
    "geminiApiKey",
    "groqApiKey"
  ]);

  if (!forceRefresh && stored.dailyThreatBrief && stored.dailyThreatBrief.date === today) {
    return stored.dailyThreatBrief;
  }

  const headlines = await fetchLiveThreatHeadlines();
  const aiProvider = stored.aiProvider || "gemini";
  const geminiKey = (stored.geminiApiKey || "").trim();
  const groqKey = (stored.groqApiKey || "").trim();
  const activeKey = aiProvider === "groq" ? groqKey : geminiKey;

  const briefPrompt = [
    `Today's date is ${today}.`,
    "You are writing a very short daily cybersecurity newsletter snippet ('Today's Threat Brief') for everyday internet users.",
    "Pick ONE new or actively surging scam, brand spoof, smishing lure, or phishing attack technique reported in the latest few days (either from live web search or from the recent community headlines below).",
    "Return ONLY valid JSON matching this exact schema:",
    "{",
    '  "headline": "<catchy 5-9 word title>",',
    '  "category": "<e.g. Smishing | Brand Spoof | AI Scam | Phishing Kit>",',
    '  "brief": "<2 short plain-English sentences explaining what the scam/attack is and how it tricks people>",',
    '  "how_to_spot": "<1 short practical tip to avoid falling for it>"',
    "}",
    "",
    "RECENT COMMUNITY REPORTS:",
    JSON.stringify(headlines.slice(0, 6), null, 2)
  ].join("\n");

  let resultBrief = null;
  let sourceLabel = "Community Feed";
  let sources = headlines
    .filter((h) => h.url)
    .slice(0, 2)
    .map((h) => ({ title: h.title, url: h.url, source: h.source }));

  if (activeKey && aiProvider === "gemini") {
    try {
      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${encodeURIComponent(geminiKey)}`;
      const res = await fetchJsonWithTimeout(
        endpoint,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            contents: [{ parts: [{ text: briefPrompt }] }],
            tools: [{ google_search: {} }],
            generationConfig: { temperature: 0.3 }
          })
        },
        15000
      );
      if (res.ok) {
        const candidate = res.data?.candidates?.[0];
        const text = candidate?.content?.parts?.map((p) => p.text || "").join("\n");
        resultBrief = parseDailyBriefJson(text, today);
        const grounded = extractGroundingSources(candidate);
        if (grounded.length > 0) sources = grounded.slice(0, 2);
        sourceLabel = "Gemini + Live Web";
      }
    } catch {
      // Fall through to standard Gemini or community fallback
    }

    if (!resultBrief) {
      try {
        const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${encodeURIComponent(geminiKey)}`;
        const res = await fetchJsonWithTimeout(
          endpoint,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              contents: [{ parts: [{ text: briefPrompt }] }],
              generationConfig: { temperature: 0.3, responseMimeType: "application/json" }
            })
          },
          12000
        );
        if (res.ok) {
          const text = res.data?.candidates?.[0]?.content?.parts?.[0]?.text;
          resultBrief = parseDailyBriefJson(text, today);
          sourceLabel = "Gemini AI";
        }
      } catch {
        // Fall back to community feed below
      }
    }
  } else if (activeKey && aiProvider === "groq") {
    try {
      const res = await fetchJsonWithTimeout(
        "https://api.groq.com/openai/v1/chat/completions",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${groqKey}`
          },
          body: JSON.stringify({
            model: "llama-3.3-70b-versatile",
            temperature: 0.3,
            response_format: { type: "json_object" },
            messages: [
              { role: "system", content: "Return valid JSON only." },
              { role: "user", content: briefPrompt }
            ]
          })
        },
        12000
      );
      if (res.ok) {
        const text = res.data?.choices?.[0]?.message?.content;
        resultBrief = parseDailyBriefJson(text, today);
        sourceLabel = "Groq AI + Feed";
      }
    } catch {
      // Fall back to community feed below
    }
  }

  if (!resultBrief) {
    const top = headlines[0];
    if (top) {
      resultBrief = {
        date: today,
        headline: top.title.slice(0, 75),
        category: top.source,
        brief:
          top.excerpt ||
          `Users on ${top.source} recently reported this active scam/phishing pattern. Click the source link below to read the full community thread.`,
        how_to_spot: "Always verify the real domain and never enter passwords or OTPs from unsolicited links."
      };
    } else {
      resultBrief = {
        date: today,
        headline: "Watch Out for Urgent Delivery & Login Spoofs",
        category: "Daily Tip",
        brief:
          "Attackers continue using lookalike domains and urgent SMS/email alerts to steal login sessions. Always open official apps or type the website address directly.",
        how_to_spot: "Check for mismatched sender domains and missing DMARC before trusting any alert."
      };
    }
  }

  const finalBrief = {
    ...resultBrief,
    sourceLabel,
    sources,
    generatedAt: new Date().toISOString()
  };

  await chrome.storage.local.set({ dailyThreatBrief: finalBrief });
  return finalBrief;
}

// Listen for messages from popup.js
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message && message.type === "ANALYZE_PAGE") {
    analyzePage(message.pageData, message.tabId)
      .then((report) => sendResponse({ ok: true, report }))
      .catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Analysis failed."
        })
      );

    // Return true to keep the message channel open while async work completes
    return true;
  }

  if (message && message.type === "RESOLVE_LINK") {
    PGIntel.resolveLink(String(message.href || ""))
      .then((result) => sendResponse({ ok: true, result }))
      .catch((err) => sendResponse({ ok: false, error: err instanceof Error ? err.message : "Resolve failed." }));
    return true;
  }

  if (message && message.type === "BUILD_INCIDENT_REPORT") {
    (async () => {
      const incident = PGReport.buildIncidentReport(message.report);
      const store = await chrome.storage.local.get(["incidentReports"]);
      const all = store.incidentReports || {};
      all[incident.report_id] = incident;
      const ids = Object.keys(all);
      if (ids.length > 20) for (const id of ids.slice(0, ids.length - 20)) delete all[id];
      await chrome.storage.local.set({ incidentReports: all });
      return incident.report_id;
    })()
      .then((id) => sendResponse({ ok: true, id }))
      .catch((err) => sendResponse({ ok: false, error: err instanceof Error ? err.message : "Could not build report." }));
    return true;
  }

  if (message && message.type === "TELEMETRY_FEEDBACK") {
    PGTelemetry.recordFeedback(message.label, message.report || {}).then(() => sendResponse({ ok: true }));
    return true;
  }

  if (message && message.type === "EXPORT_THREAT_LOG") {
    PGTelemetry.exportLog().then((log) => sendResponse({ ok: true, log }));
    return true;
  }

  if (message && message.type === "GET_DAILY_BRIEF") {
    getDailyThreatBrief(Boolean(message.forceRefresh))
      .then((brief) => sendResponse({ ok: true, brief }))
      .catch((err) =>
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Could not load daily brief."
        })
      );
    return true;
  }

  return false;
});
