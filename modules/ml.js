/**
 * modules/ml.js — On-device Random Forest URL classifier (zero dependencies)
 *
 * The forest is trained offline by ml/train_model.py and exported to model/url_rf.json
 * as flat arrays per tree. Inference is a plain loop over the trees, so it runs in
 * well under a millisecond per URL inside the service worker — no WASM, no network,
 * no URL ever leaves the browser for this stage.
 *
 * (train_model.py can also emit an ONNX file if `skl2onnx` is installed; the JSON
 *  runtime is the default because it needs no extra libraries inside the extension.)
 */
(function (root) {
  "use strict";

  let cachedModel = null;      // parsed model or false when unavailable
  let loadPromise = null;

  function validateModel(m, featureNames) {
    if (!m || !Array.isArray(m.trees) || m.trees.length === 0) return "Model file has no trees.";
    if (Array.isArray(featureNames) && Array.isArray(m.feature_names)) {
      if (m.feature_names.length !== featureNames.length ||
          m.feature_names.some((n, i) => n !== featureNames[i])) {
        return "Model features do not match modules/features.js — retrain the model.";
      }
    }
    return null;
  }

  /** Loads model/url_rf.json from the extension package (cached). */
  function load() {
    if (cachedModel !== null) return Promise.resolve(cachedModel || null);
    if (loadPromise) return loadPromise;
    loadPromise = (async () => {
      try {
        const resp = await fetch(chrome.runtime.getURL("model/url_rf.json"));
        if (!resp.ok) throw new Error("model/url_rf.json not found");
        const model = await resp.json();
        const err = validateModel(model, root.PGFeatures && root.PGFeatures.FEATURE_NAMES);
        if (err) throw new Error(err);
        cachedModel = model;
        return model;
      } catch (e) {
        cachedModel = false;
        loadPromise = null;
        root.__pgModelError = e && e.message ? e.message : String(e);
        return null;
      }
    })();
    return loadPromise;
  }

  /** Probability (0-1) that a feature vector is phishing, averaged over all trees. */
  function predictFeatures(model, x) {
    let sum = 0;
    for (const tree of model.trees) {
      let node = 0;
      while (tree.f[node] >= 0) {
        // scikit-learn compares float32 feature values against the float64 threshold
        node = Math.fround(x[tree.f[node]]) <= tree.t[node] ? tree.l[node] : tree.r[node];
      }
      sum += tree.v[node];
    }
    return sum / model.trees.length;
  }

  function predictUrlWith(model, url) {
    return predictFeatures(model, root.PGFeatures.extractUrlFeatures(url));
  }

  /**
   * Scores the page URL and the extracted links.
   * Returns { status, pageProb, maxLinkProb, topLinks[], latencyMs, urlsScored }.
   */
  async function scorePage(pageUrl, linkUrls) {
    const model = await load();
    if (!model) {
      return { status: "unavailable", reason: root.__pgModelError || "Model not installed.", pageProb: null, maxLinkProb: null, topLinks: [], latencyMs: 0, urlsScored: 0 };
    }
    const t0 = (typeof performance !== "undefined" ? performance.now() : Date.now());
    let pageProb = null;
    if (pageUrl && /^https?:/i.test(pageUrl)) pageProb = predictUrlWith(model, pageUrl);

    const seen = new Set();
    const scored = [];
    for (const href of linkUrls || []) {
      if (!/^https?:/i.test(href) || seen.has(href)) continue;
      seen.add(href);
      scored.push({ href, prob: predictUrlWith(model, href) });
      if (scored.length >= 150) break;
    }
    scored.sort((a, b) => b.prob - a.prob);
    const t1 = (typeof performance !== "undefined" ? performance.now() : Date.now());
    return {
      status: "checked",
      pageProb,
      maxLinkProb: scored.length ? scored[0].prob : null,
      topLinks: scored.slice(0, 5),
      latencyMs: Math.round((t1 - t0) * 100) / 100,
      urlsScored: scored.length + (pageProb === null ? 0 : 1),
      trainedOn: model.meta && model.meta.n_train ? model.meta.n_train : null
    };
  }

  const api = { load, predictFeatures, predictUrlWith, scorePage, validateModel };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.PGML = api;
})(typeof self !== "undefined" ? self : globalThis);
