# PhishGuard AI — Chrome Extension (Manifest V3)

A beginner-friendly, zero-build-tool Chrome Extension built with Vanilla HTML, CSS, and JavaScript that detects phishing emails, smishing links, and malicious webpages in real time.

## Files Overview

- `manifest.json` — Manifest V3 configuration (`storage`, `activeTab`, `scripting` permissions + API host permissions).
- `content.js` — Runs on the active tab to extract sender email, subject, body text, `<a>` links, and attachment filenames (supports both Gmail and regular webpages).
- `background.js` — Service worker running local heuristics, Disify API, Google DNS-over-HTTPS (DMARC), VirusTotal API, and Google Gemini / Groq Explainable AI.
- `popup.html`, `popup.css`, `popup.js` — Extension UI with Risk Meter, Security Check badges, 3 plain-English AI reasons, Settings tab, and local user feedback buttons.

---

## Step 1: Get Your Free API Keys

> **Note:** Local heuristics, Disify, and Google DMARC work immediately with **no API keys**. Adding free VirusTotal + Gemini (or Groq) keys unlocks vendor URL reputation and deep AI text analysis.

1. **Google Gemini API Key (Free Tier — Recommended)**
   - Go to [https://aistudio.google.com/apikey](https://aistudio.google.com/apikey)
   - Sign in with your Google account and click **Create API key**.
   - Copy the key (starts with `AIza...`).

2. **Groq API Key (Optional Free Alternative to Gemini)**
   - Go to [https://console.groq.com/keys](https://console.groq.com/keys)
   - Sign in and click **Create API Key**.
   - Copy the key (starts with `gsk_...`).

3. **VirusTotal API Key (Free Tier)**
   - Go to [https://www.virustotal.com/](https://www.virustotal.com/) and create a free account.
   - Click your profile icon in the top-right corner → **API Key**.
   - Copy your 64-character personal API key.

4. **Disify & Google DNS-over-HTTPS**
   - Both are completely free public APIs—no account or key needed!

---

## Step 2: Load the Extension into Google Chrome

1. Open Google Chrome and navigate to `chrome://extensions/` in the address bar.
2. Turn **ON** the **Developer mode** toggle in the top-right corner.
3. Click the **Load unpacked** button in the top-left corner.
4. Select this folder: `phishguard-extension`.
5. Pin **PhishGuard AI** to your Chrome toolbar (puzzle-piece icon → pin icon).

---

## Step 3: Configure & Test

1. Click the **PhishGuard AI** icon in the toolbar.
2. Switch to the **Settings** tab, choose Gemini or Groq, paste your API keys, and click **Save Settings**.
3. Open an email in Gmail (`https://mail.google.com`) or any webpage, switch back to the **Scanner** tab, and click **Scan Current Page**.
