/**
 * popup.js — Extension Popup Controller
 *
 * How this works:
 * 1. Controls the Scanner / Settings tabs.
 * 2. When "Scan Current Page" is clicked:
 *      a) Finds the active browser tab using `chrome.tabs.query`
 *      b) Injects `content.js` into that tab using `chrome.scripting.executeScript`
 *      c) Asks `content.js` for the extracted email/page data via `chrome.tabs.sendMessage`
 *      d) Sends that extracted data to `background.js` (`ANALYZE_PAGE`)
 *      e) Renders the Risk Meter, Signal Badges, and 3 Explainable AI Reasons
 * 3. Saves API keys and user feedback ("Mark as Safe" / "Report Phishing") to `chrome.storage.local`.
 */

document.addEventListener("DOMContentLoaded", () => {
  // -------------------------------------------------------------------------
  // DOM Element References
  // -------------------------------------------------------------------------
  const tabScanner = document.getElementById("tab-scanner");
  const tabSettings = document.getElementById("tab-settings");
  const viewScanner = document.getElementById("view-scanner");
  const viewSettings = document.getElementById("view-settings");

  const btnScan = document.getElementById("btn-scan");
  const btnScanText = document.getElementById("btn-scan-text");
  const statusBanner = document.getElementById("status-banner");
  const emptyState = document.getElementById("empty-state");
  const resultsContainer = document.getElementById("results-container");

  const riskScoreEl = document.getElementById("risk-score");
  const verdictBadgeEl = document.getElementById("verdict-badge");
  const meterFillEl = document.getElementById("meter-fill");

  const metaSenderEl = document.getElementById("meta-sender");
  const metaSubjectEl = document.getElementById("meta-subject");
  const metaCountsEl = document.getElementById("meta-counts");

  const sigHeuristics = document.getElementById("sig-heuristics");
  const sigDisify = document.getElementById("sig-disify");
  const sigDmarc = document.getElementById("sig-dmarc");
  const sigVt = document.getElementById("sig-vt");
  const sigAi = document.getElementById("sig-ai");
  const sigCommunity = document.getElementById("sig-community");

  const reasonsListEl = document.getElementById("reasons-list");
  const reviewsSummaryEl = document.getElementById("reviews-summary");
  const reviewsSourcesEl = document.getElementById("reviews-sources");

  const patternTypeEl = document.getElementById("pattern-type");
  const patternTargetEl = document.getElementById("pattern-target");
  const patternTechniquesEl = document.getElementById("pattern-techniques");
  const patternNotesEl = document.getElementById("pattern-notes");

  const auditSummaryBadgeEl = document.getElementById("audit-summary-badge");
  const auditListEl = document.getElementById("audit-list");

  const briefMetaEl = document.getElementById("brief-meta");
  const briefHeadlineEl = document.getElementById("brief-headline");
  const briefBodyEl = document.getElementById("brief-body");
  const briefTipEl = document.getElementById("brief-tip");
  const briefSourcesEl = document.getElementById("brief-sources");
  const btnRefreshBrief = document.getElementById("btn-refresh-brief");

  const btnMarkSafe = document.getElementById("btn-mark-safe");
  const btnReportPhishing = document.getElementById("btn-report-phishing");
  const feedbackStatusEl = document.getElementById("feedback-status");
  const feedbackCountEl = document.getElementById("feedback-count");

  // Settings Elements
  const settingsForm = document.getElementById("settings-form");
  const aiProviderEl = document.getElementById("ai-provider");
  const geminiKeyEl = document.getElementById("gemini-key");
  const groqKeyEl = document.getElementById("groq-key");
  const vtKeyEl = document.getElementById("vt-key");
  const settingsStatusEl = document.getElementById("settings-status");
  const settingsFeedbackSummaryEl = document.getElementById("settings-feedback-summary");
  const btnClearFeedback = document.getElementById("btn-clear-feedback");

  let latestReport = null;

  // -------------------------------------------------------------------------
  // Tab Switching
  // -------------------------------------------------------------------------
  function switchTab(tabName) {
    const isScanner = tabName === "scanner";
    tabScanner.classList.toggle("active", isScanner);
    tabSettings.classList.toggle("active", !isScanner);
    tabScanner.setAttribute("aria-selected", String(isScanner));
    tabSettings.setAttribute("aria-selected", String(!isScanner));

    viewScanner.classList.toggle("active", isScanner);
    viewSettings.classList.toggle("active", !isScanner);
  }

  tabScanner.addEventListener("click", () => switchTab("scanner"));
  tabSettings.addEventListener("click", () => switchTab("settings"));

  // -------------------------------------------------------------------------
  // Helper UI Functions
  // -------------------------------------------------------------------------
  function showBanner(message) {
    statusBanner.textContent = message;
    statusBanner.classList.remove("hidden");
  }

  function hideBanner() {
    statusBanner.classList.add("hidden");
    statusBanner.textContent = "";
  }

  function setPill(el, label, tone) {
    el.textContent = label;
    el.className = `pill ${tone}`;
  }

  function setScanningState(isScanning) {
    btnScan.disabled = isScanning;
    btnScanText.textContent = isScanning ? "Scanning page & APIs..." : "Scan Current Page";
  }

  // -------------------------------------------------------------------------
  // Render Analysis Report into the Scanner UI
  // -------------------------------------------------------------------------
  function renderReport(report) {
    latestReport = report;
    emptyState.classList.add("hidden");
    resultsContainer.classList.remove("hidden");
    feedbackStatusEl.classList.add("hidden");

    const score = Math.max(0, Math.min(100, Number(report.risk_score || 0)));
    riskScoreEl.textContent = String(score);
    meterFillEl.style.width = `${score}%`;

    // Color-code the Risk Meter & Verdict Badge
    if (score >= 70 || report.verdict === "High Risk") {
      verdictBadgeEl.textContent = "High Risk";
      verdictBadgeEl.className = "verdict-badge danger";
      meterFillEl.style.backgroundColor = "var(--danger)";
    } else if (score >= 35 || report.verdict === "Suspicious") {
      verdictBadgeEl.textContent = "Suspicious";
      verdictBadgeEl.className = "verdict-badge suspicious";
      meterFillEl.style.backgroundColor = "var(--warn)";
    } else {
      verdictBadgeEl.textContent = "Safe";
      verdictBadgeEl.className = "verdict-badge safe";
      meterFillEl.style.backgroundColor = "var(--safe)";
    }

    // Target Metadata
    const summary = report.pageSummary || {};
    metaSenderEl.textContent = summary.senderEmail || "None detected on page";
    metaSenderEl.title = summary.senderEmail || "";
    metaSubjectEl.textContent = summary.subject || summary.url || "—";
    metaSubjectEl.title = summary.subject || summary.url || "";
    metaCountsEl.textContent = `${summary.linkCount || 0} links · ${summary.attachmentCount || 0} attachments`;

    // Signal Pills
    const { heuristics, disify, dmarc, virusTotal, communityReports, ai } = report.signals || {};

    if (heuristics) {
      if (heuristics.score >= 40) setPill(sigHeuristics, "Flagged", "bad");
      else if (heuristics.score > 0) setPill(sigHeuristics, "Warnings", "warn");
      else setPill(sigHeuristics, "Clean", "ok");
    }

    if (disify) {
      if (disify.status === "skipped") setPill(sigDisify, "Skipped", "neutral");
      else if (disify.status === "error") setPill(sigDisify, "Error", "warn");
      else if (disify.disposable) setPill(sigDisify, "Disposable", "bad");
      else if (!disify.dnsValid) setPill(sigDisify, "Bad DNS", "warn");
      else setPill(sigDisify, "Legit", "ok");
    }

    if (dmarc) {
      if (dmarc.status === "skipped") setPill(sigDmarc, "Skipped", "neutral");
      else if (dmarc.status === "error") setPill(sigDmarc, "Error", "warn");
      else if (!dmarc.hasDmarc && !dmarc.hasSpf) setPill(sigDmarc, "No SPF/DMARC", "bad");
      else if (!dmarc.hasDmarc) setPill(sigDmarc, "No DMARC", "bad");
      else if (!dmarc.hasSpf) setPill(sigDmarc, "No SPF", "warn");
      else if (dmarc.policy === "none") setPill(sigDmarc, "p=none", "warn");
      else setPill(sigDmarc, `Pass (${dmarc.policy})`, "ok");
    }

    if (virusTotal) {
      if (virusTotal.status === "skipped") setPill(sigVt, "No Key", "neutral");
      else if (virusTotal.status === "error") setPill(sigVt, "Error", "warn");
      else if (virusTotal.totalMalicious > 0) setPill(sigVt, `${virusTotal.totalMalicious} Malicious`, "bad");
      else if (virusTotal.totalSuspicious > 0) setPill(sigVt, `${virusTotal.totalSuspicious} Suspicious`, "warn");
      else setPill(sigVt, "Clean", "ok");
    }

    if (ai) {
      if (ai.usedFallback) setPill(sigAi, "Fallback", "warn");
      else if (ai.usedWebSearch) setPill(sigAi, "Gemini + Web", "ok");
      else setPill(sigAi, ai.provider === "groq" ? "Groq AI" : "Gemini AI", "ok");
    }

    if (communityReports) {
      if (communityReports.status === "skipped") setPill(sigCommunity, "Skipped", "neutral");
      else if (communityReports.negativeCount > 0) setPill(sigCommunity, `${communityReports.negativeCount} Warnings`, "bad");
      else if (ai?.usedWebSearch) setPill(sigCommunity, "Web Checked", "ok");
      else if (communityReports.status === "error") setPill(sigCommunity, "Limited", "neutral");
      else setPill(sigCommunity, "No Reports", "ok");
    }

    // Explainable AI: 3 Plain-English Reasons
    reasonsListEl.innerHTML = "";
    const reasons = Array.isArray(report.reasons) ? report.reasons : [];
    for (const reason of reasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsListEl.appendChild(li);
    }

    // Internet & Social Media Reviews
    const webReviews = report.webReviews || {};
    reviewsSummaryEl.textContent =
      webReviews.summary || "No public user reviews or scam reports were returned for this item.";
    reviewsSourcesEl.innerHTML = "";

    const validSources = (webReviews.sources || []).filter(
      (src) => src && typeof src.url === "string" && /^https?:\/\//i.test(src.url)
    );

    if (validSources.length > 0) {
      reviewsSourcesEl.classList.remove("hidden");
      for (const src of validSources) {
        const li = document.createElement("li");
        const link = document.createElement("a");
        link.href = src.url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = src.title || src.url;
        link.title = src.url;

        const tag = document.createElement("span");
        tag.className = "source-tag";
        tag.textContent = src.negativeMention ? `⚠ ${src.source}` : src.source || "Web";

        li.appendChild(link);
        li.appendChild(tag);
        reviewsSourcesEl.appendChild(li);
      }
    } else {
      reviewsSourcesEl.classList.add("hidden");
    }

    // AI Attack Pattern & Spoof Screening
    const patterns = report.threatPatterns || {};
    patternTypeEl.textContent = patterns.attack_type || "None Detected";
    patternTargetEl.textContent = patterns.spoofed_target || "None";
    patternNotesEl.textContent =
      patterns.pattern_notes ||
      "No matching ongoing spoof campaigns or patterned attack technologies were identified.";

    patternTechniquesEl.innerHTML = "";
    const techniques = Array.isArray(patterns.techniques) ? patterns.techniques : [];
    for (const tech of techniques) {
      const chip = document.createElement("span");
      chip.className = "tech-chip";
      chip.textContent = tech;
      patternTechniquesEl.appendChild(chip);
    }

    // Links, Documents & Attachments Audit
    const linkAudit = report.linkAudit || {};
    const attachmentAudit = report.attachmentAudit || {};
    const flaggedLinks = Array.isArray(linkAudit.flagged) ? linkAudit.flagged : [];
    const auditedDocs = Array.isArray(attachmentAudit.items) ? attachmentAudit.items : [];
    const vtUrlHits = (linkAudit.vtUrlResults || []).filter(
      (u) => u.malicious > 0 || u.suspicious > 0
    );
    const vtFileHits = (attachmentAudit.vtFileResults || []).filter(
      (f) => f.malicious > 0 || f.suspicious > 0
    );

    auditSummaryBadgeEl.textContent = `${linkAudit.totalChecked || 0} links · ${attachmentAudit.totalChecked || 0} files`;
    auditListEl.innerHTML = "";

    const addAuditRow = (target, badgeText, badgeTone, reason) => {
      const li = document.createElement("li");
      li.className = "audit-item";

      const top = document.createElement("div");
      top.className = "audit-item-top";

      const nameEl = document.createElement("span");
      nameEl.className = "audit-target";
      nameEl.textContent = target;
      nameEl.title = target;

      const pill = document.createElement("span");
      pill.className = `pill ${badgeTone}`;
      pill.textContent = badgeText;

      top.appendChild(nameEl);
      top.appendChild(pill);
      li.appendChild(top);

      if (reason) {
        const reasonEl = document.createElement("span");
        reasonEl.className = "audit-reason";
        reasonEl.textContent = reason;
        li.appendChild(reasonEl);
      }

      auditListEl.appendChild(li);
    };

    for (const vt of vtUrlHits.slice(0, 4)) {
      addAuditRow(
        vt.url,
        `${vt.malicious} VT Malicious`,
        vt.malicious > 0 ? "bad" : "warn",
        `VirusTotal vendors flagged this URL (${vt.malicious} malicious, ${vt.suspicious} suspicious).`
      );
    }

    for (const vtFile of vtFileHits.slice(0, 3)) {
      addAuditRow(
        vtFile.name,
        `${vtFile.malicious} VT Virus`,
        vtFile.malicious > 0 ? "bad" : "warn",
        `File SHA-256 hash matched ${vtFile.malicious} antivirus detection(s) on VirusTotal.`
      );
    }

    for (const link of flaggedLinks.slice(0, 5)) {
      addAuditRow(
        link.host || link.href,
        link.severity === "high" ? "Risky Link" : "Shortener",
        link.severity === "high" ? "bad" : "warn",
        link.reason
      );
    }

    for (const doc of auditedDocs.slice(0, 5)) {
      const tone =
        doc.riskLevel === "Dangerous" ? "bad" : doc.riskLevel === "Suspicious" ? "warn" : "ok";
      const hashNote = doc.sha256 ? ` (SHA-256 checked)` : "";
      addAuditRow(
        doc.name,
        doc.riskLevel,
        tone,
        doc.issues?.length ? doc.issues[0] : `No risky file extension or spoofing indicators${hashNote}.`
      );
    }

    if (auditListEl.children.length === 0) {
      addAuditRow(
        "All inspected links & documents",
        "Safe",
        "ok",
        "No malicious links, redirects, spoofs, viruses, or risky attachments were detected."
      );
    }
  }

  // -------------------------------------------------------------------------
  // Scan Workflow
  // -------------------------------------------------------------------------
  async function scanCurrentTab() {
    hideBanner();
    setScanningState(true);

    try {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!activeTab || typeof activeTab.id !== "number") {
        throw new Error("Could not find an active browser tab.");
      }

      const tabUrl = activeTab.url || "";
      if (
        tabUrl.startsWith("chrome://") ||
        tabUrl.startsWith("edge://") ||
        tabUrl.startsWith("chrome-extension://") ||
        tabUrl.startsWith("https://chromewebstore.google.com")
      ) {
        throw new Error(
          "Chrome blocks extensions from scanning internal browser pages. Open Gmail or a normal website and try again."
        );
      }

      // 1. Inject content.js into the active tab (safe to call repeatedly)
      await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        files: ["content.js"]
      });

      // 2. Ask content.js to extract the page/email content
      const extractResp = await chrome.tabs.sendMessage(activeTab.id, {
        type: "EXTRACT_PAGE_DATA"
      });

      if (!extractResp || !extractResp.ok) {
        throw new Error(extractResp?.error || "Failed to read data from the active tab.");
      }

      // 3. Send extracted data to background.js for the 5-stage analysis
      const analysisResp = await chrome.runtime.sendMessage({
        type: "ANALYZE_PAGE",
        tabId: activeTab.id,
        pageData: extractResp.data
      });

      if (!analysisResp || !analysisResp.ok) {
        throw new Error(analysisResp?.error || "Background analysis failed.");
      }

      renderReport(analysisResp.report);
    } catch (err) {
      showBanner(err instanceof Error ? err.message : "Unexpected error while scanning.");
    } finally {
      setScanningState(false);
    }
  }

  btnScan.addEventListener("click", scanCurrentTab);

  // -------------------------------------------------------------------------
  // User Feedback ("Mark as Safe" / "Report Phishing")
  // -------------------------------------------------------------------------
  async function refreshFeedbackCounts() {
    const { userFeedback = [] } = await chrome.storage.local.get(["userFeedback"]);
    const total = userFeedback.length;
    const phishingCount = userFeedback.filter((item) => item.userLabel === "phishing").length;
    const safeCount = userFeedback.filter((item) => item.userLabel === "safe").length;

    feedbackCountEl.textContent = `${total} saved`;
    settingsFeedbackSummaryEl.textContent =
      total === 0
        ? "No feedback entries saved yet."
        : `${total} total entries saved locally (${safeCount} marked safe, ${phishingCount} reported as phishing).`;
  }

  async function saveUserFeedback(label) {
    if (!latestReport) return;

    const { userFeedback = [] } = await chrome.storage.local.get(["userFeedback"]);
    const entry = {
      url: latestReport.pageSummary?.url || "",
      senderEmail: latestReport.pageSummary?.senderEmail || null,
      subject: latestReport.pageSummary?.subject || "",
      riskScore: latestReport.risk_score,
      aiVerdict: latestReport.verdict,
      userLabel: label,
      timestamp: new Date().toISOString()
    };

    userFeedback.unshift(entry);
    // Keep the most recent 200 entries so local storage stays lightweight
    await chrome.storage.local.set({ userFeedback: userFeedback.slice(0, 200) });

    feedbackStatusEl.textContent =
      label === "safe"
        ? "Saved: You marked this item as Safe."
        : "Saved: You reported this item as Phishing.";
    feedbackStatusEl.style.color = label === "safe" ? "var(--safe)" : "var(--warn)";
    feedbackStatusEl.classList.remove("hidden");

    await refreshFeedbackCounts();
  }

  btnMarkSafe.addEventListener("click", () => saveUserFeedback("safe"));
  btnReportPhishing.addEventListener("click", () => saveUserFeedback("phishing"));

  btnClearFeedback.addEventListener("click", async () => {
    await chrome.storage.local.set({ userFeedback: [] });
    await refreshFeedbackCounts();
  });

  // -------------------------------------------------------------------------
  // Settings Persistence (chrome.storage.local)
  // -------------------------------------------------------------------------
  async function loadSettings() {
    const saved = await chrome.storage.local.get([
      "aiProvider",
      "geminiApiKey",
      "groqApiKey",
      "vtApiKey"
    ]);
    aiProviderEl.value = saved.aiProvider || "gemini";
    geminiKeyEl.value = saved.geminiApiKey || "";
    groqKeyEl.value = saved.groqApiKey || "";
    vtKeyEl.value = saved.vtApiKey || "";
  }

  settingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    await chrome.storage.local.set({
      aiProvider: aiProviderEl.value,
      geminiApiKey: geminiKeyEl.value.trim(),
      groqApiKey: groqKeyEl.value.trim(),
      vtApiKey: vtKeyEl.value.trim()
    });

    settingsStatusEl.textContent = "Settings saved locally to chrome.storage.local!";
    settingsStatusEl.classList.remove("hidden");
    setTimeout(() => settingsStatusEl.classList.add("hidden"), 3000);
  });

  // Show/Hide toggles for API key fields
  for (const btn of document.querySelectorAll(".toggle-vis")) {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.dataset.target);
      if (!target) return;
      const isPassword = target.type === "password";
      target.type = isPassword ? "text" : "password";
      btn.textContent = isPassword ? "Hide" : "Show";
    });
  }

  // -------------------------------------------------------------------------
  // Daily Threat Brief (Newsletter)
  // -------------------------------------------------------------------------
  function renderDailyBrief(brief) {
    briefMetaEl.textContent = `${brief.date || "Today"} · ${brief.category || "Threat Brief"} · ${brief.sourceLabel || "Feed"}`;
    briefHeadlineEl.textContent = brief.headline || "Latest Security Alert";
    briefBodyEl.textContent = brief.brief || "";

    if (brief.how_to_spot) {
      briefTipEl.textContent = `Tip: ${brief.how_to_spot}`;
      briefTipEl.classList.remove("hidden");
    } else {
      briefTipEl.classList.add("hidden");
    }

    briefSourcesEl.innerHTML = "";
    const validLinks = (brief.sources || []).filter(
      (s) => s && typeof s.url === "string" && /^https?:\/\//i.test(s.url)
    );
    if (validLinks.length > 0) {
      briefSourcesEl.classList.remove("hidden");
      for (const s of validLinks) {
        const a = document.createElement("a");
        a.href = s.url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = `Read (${s.source || "Source"}) ↗`;
        a.title = s.title || s.url;
        briefSourcesEl.appendChild(a);
      }
    } else {
      briefSourcesEl.classList.add("hidden");
    }
  }

  async function loadDailyBrief(forceRefresh = false) {
    btnRefreshBrief.disabled = true;
    if (forceRefresh) {
      briefMetaEl.textContent = "Refreshing today's brief...";
    }
    try {
      const resp = await chrome.runtime.sendMessage({
        type: "GET_DAILY_BRIEF",
        forceRefresh
      });
      if (resp && resp.ok && resp.brief) {
        renderDailyBrief(resp.brief);
      } else {
        briefHeadlineEl.textContent = "Daily Threat Brief unavailable offline";
      }
    } catch {
      briefHeadlineEl.textContent = "Could not load Daily Threat Brief";
    } finally {
      btnRefreshBrief.disabled = false;
    }
  }

  btnRefreshBrief.addEventListener("click", () => loadDailyBrief(true));

  // -------------------------------------------------------------------------
  // Initial Load: Restore Settings, Feedback Count, Brief, & Cached Tab Scan
  // -------------------------------------------------------------------------
  async function init() {
    await Promise.all([loadSettings(), refreshFeedbackCounts(), loadDailyBrief(false)]);

    try {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (activeTab && typeof activeTab.id === "number") {
        const { lastScanByTab = {} } = await chrome.storage.local.get(["lastScanByTab"]);
        const cached = lastScanByTab[String(activeTab.id)];
        // Only show cached result if the tab is still on the same URL
        if (cached && cached.pageSummary?.url === activeTab.url) {
          renderReport(cached);
        }
      }
    } catch {
      // Ignore cache restore errors
    }
  }

  init();
});
