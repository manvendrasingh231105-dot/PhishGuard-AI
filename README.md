# PhishGuard AI v2 — Chrome Extension (Manifest V3)

Vanilla JS, zero build tools. v2 adds QR-phishing detection, an on-device ML model, hidden-text prompt-injection defence, brand-impersonation detection, click-time link blocking, SOC-style incident reports, a telemetry dashboard and a benchmark/ablation suite.

## What's new (mapped to your roadmap)

| Roadmap item | Where |
|---|---|
| Quishing scanner (jsQR) | `content/qr.js` (+ `lib/jsQR.min.js`) |
| DOM brand-impersonation | `content/brand.js` + `modules/extended.js` |
| Attachment inspection (SHA-256, double ext, macros, **magic-byte type spoofing**) | `content.js`, `background.js` |
| On-device ML classifier | `ml/train_model.py` -> `model/url_rf.json` -> `modules/ml.js` |
| Smart escalation (only ambiguous pages go to the LLM) | `modules/extended.js` `shouldEscalateToLlm` |
| Prompt-injection defence | `content/sanitizer.js` (input) + nonce delimiters + `guardAiVerdict` (output) |
| Click-time interception | `content/interceptor.js` |
| Incident report (JSON / PDF / abuse e-mail) | `report.html`, `modules/report.js` |
| Analytics dashboard | `dashboard/` + `dashboard/supabase_schema.sql` |
| Benchmark + ablation study | `bench/run_benchmark.js` |

## Setup

1. **QR decoder (once):** run `sh get_jsqr.sh`, or download <https://cdnjs.cloudflare.com/ajax/libs/jsQR/1.4.0/jsQR.min.js> into `lib/jsQR.min.js`. Without it the scanner falls back to the browser's `BarcodeDetector`, which Chrome on Windows/Linux often lacks.
2. **ML model (once):** download a labelled URL dataset (e.g. UCI *PhiUSIIL Phishing URL* — full URLs for both classes) separately; the 54 MB dataset is not tracked in this repository. For PhiUSIIL, save its CSV as `data/phiusiil.csv`, then run
   `pip install scikit-learn numpy` and
   `python ml/train_model.py --data data/phiusiil.csv --url-col URL --label-col label --phish-value 0`
   (PhiUSIIL uses label 0 for phishing; for a plain `url,label` CSV with 1 = phishing omit those flags).
   This writes `model/url_rf.json`, `ml/out/metrics.json` and the held-out `ml/out/test_split.csv`. Needs Node on PATH (it reuses `modules/features.js`). With `pip install skl2onnx` it also writes `model/url_rf.onnx` (optional, not used by the extension).
   Without a model the extension still works; the ML pill shows "No model".
3. Load the folder via `chrome://extensions` -> Developer mode -> Load unpacked. Add your Gemini/Groq/VirusTotal keys in Settings.

## Checks you can run

```
node tests/run_tests.js            # 23 offline end-to-end tests of the real pipeline
python tests/dom_test.py           # content scripts in real Chromium (needs playwright)
python ml/parity_test.py --data data.csv   # JSON forest == scikit-learn probabilities
node bench/run_benchmark.js --data ml/out/test_split.csv     # ablation table for your report
node bench/run_benchmark.js --data ml/out/test_split.csv --full --sleep-ms 16000 --limit 100   # + APIs & LLM (set GEMINI_API_KEY / VT_API_KEY)
```

Benchmark configurations: **A** heuristics only, **B** ML only, **C** hybrid local, **D** full pipeline. Report accuracy, precision, recall, F1, FPR, ROC-AUC and latency from `bench/out/results.md`. VirusTotal's free tier (4 requests/min) makes a full 1,000-sample run of D slow; use `--limit` or a paid key.

## Dashboard

Open `dashboard/index.html`. Either load the JSON exported from Settings -> Local Threat Log, or create a free Supabase project, run `dashboard/supabase_schema.sql`, then enter the URL + anon key in both the extension (Settings -> Share anonymous threat telemetry) and the dashboard. Only domain, verdict, score, attack type and brand are sent.

## Known limits (be upfront about these in your viva)

* Click-time guard blocks links found risky *at scan time* on that tab (no always-on permission needed). Rescan after navigation.
* Redirect resolving reveals only the final URL, not each hop, and contacts the link's server once (cookie-free) after you click.
* QR decoding fails on cross-origin images that block canvas access (many webmail image proxies); the popup reports how many were unreadable.
* Sender IP is not available from the page; paste headers into the report page to extract it.
* MalwareBazaar is not integrated (abuse.ch now requires an auth key); file hashes are checked on VirusTotal.
* Verify the CERT-In reporting address on cert-in.org.in before sending.

---
## API keys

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

## Loading: Load the Extension into Google Chrome

1. Open Google Chrome and navigate to `chrome://extensions/` in the address bar.
2. Turn **ON** the **Developer mode** toggle in the top-right corner.
3. Click the **Load unpacked** button in the top-left corner.
4. Select this folder: `phishguard-extension`.
5. Pin **PhishGuard AI** to your Chrome toolbar (puzzle-piece icon → pin icon).

---

## Test: Configure & Test

1. Click the **PhishGuard AI** icon in the toolbar.
2. Switch to the **Settings** tab, choose Gemini or Groq, paste your API keys, and click **Save Settings**.
3. Open an email in Gmail (`https://mail.google.com`) or any webpage, switch back to the **Scanner** tab, and click **Scan Current Page**.
