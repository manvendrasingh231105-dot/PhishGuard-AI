#!/usr/bin/env node
/**
 * bench/run_benchmark.js — evaluation suite + ablation study for your project report
 *
 * Usage:
 *   node bench/run_benchmark.js --data ml/out/test_split.csv [--model model/url_rf.json]
 *                               [--threshold 35] [--limit 1000]
 *                               [--full --sleep-ms 16000]      # adds the full API+LLM pipeline
 *
 * Dataset: CSV with header `url,label` (label 1 = phishing, 0 = legitimate). Use the HELD-OUT
 * file written by ml/train_model.py (ml/out/test_split.csv) so the ML model never saw it.
 *
 * Ablation configurations:
 *   A  Heuristics only            (rules from background.js)
 *   B  On-device ML only          (random forest, p >= 0.5)
 *   C  Hybrid local               (heuristics + ML evidence fusion, offline)
 *   D  Full pipeline  (--full)    (C + DMARC/VirusTotal/RDAP/community + Gemini/Groq; needs keys+network)
 *
 * Metrics: accuracy, precision, recall, F1, false-positive rate, ROC-AUC, mean/p95 latency (ms).
 */
"use strict";
const fs = require("fs");
const path = require("path");
const { createExtensionContext, urlPageData, ROOT } = require("./harness");

function arg(name, def) {
  const i = process.argv.indexOf("--" + name);
  if (i === -1) return def;
  const v = process.argv[i + 1];
  return v === undefined || v.startsWith("--") ? true : v;
}

function parseCsv(file) {
  const lines = fs.readFileSync(file, "utf8").split(/\r?\n/).filter(Boolean);
  const header = lines[0].toLowerCase().split(",");
  const ui = header.indexOf("url"), li = header.indexOf("label");
  if (ui < 0 || li < 0) throw new Error("CSV needs a header with columns: url,label");
  return lines.slice(1).map((l) => {
    // url may contain commas inside quotes; handle the simple quoted case
    const m = l.match(/^"((?:[^"]|"")*)",(\d)$/) || l.match(/^(.*),(\d)$/);
    return m ? { url: m[1].replace(/""/g, '"'), label: Number(m[2]) } : null;
  }).filter(Boolean);
}

function metrics(rows, thr) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const r of rows) {
    const pred = r.score >= thr ? 1 : 0;
    if (pred && r.label) tp++; else if (pred && !r.label) fp++; else if (!pred && !r.label) tn++; else fn++;
  }
  const div = (a, b) => (b ? a / b : 0);
  const precision = div(tp, tp + fp), recall = div(tp, tp + fn);
  return {
    n: rows.length, tp, fp, tn, fn,
    accuracy: div(tp + tn, rows.length), precision, recall,
    f1: div(2 * precision * recall, precision + recall), fpr: div(fp, fp + tn)
  };
}

function rocAuc(rows) {
  const pos = rows.filter((r) => r.label === 1), neg = rows.filter((r) => r.label === 0);
  if (!pos.length || !neg.length) return null;
  const sorted = rows.slice().sort((a, b) => a.score - b.score);
  let rankSum = 0;
  for (let i = 0; i < sorted.length;) {   // average ranks for ties
    let j = i;
    while (j + 1 < sorted.length && sorted[j + 1].score === sorted[i].score) j++;
    const avg = (i + j) / 2 + 1;
    for (let k = i; k <= j; k++) if (sorted[k].label === 1) rankSum += avg;
    i = j + 1;
  }
  return (rankSum - (pos.length * (pos.length + 1)) / 2) / (pos.length * neg.length);
}

function latencyStats(ms) {
  if (!ms.length) return { mean: 0, p95: 0 };
  const s = ms.slice().sort((a, b) => a - b);
  return { mean: s.reduce((a, b) => a + b, 0) / s.length, p95: s[Math.min(s.length - 1, Math.floor(s.length * 0.95))] };
}

(async function main() {
  const dataFile = arg("data");
  if (!dataFile || dataFile === true) { console.error("--data <csv> is required"); process.exit(2); }
  const thr = Number(arg("threshold", 35));
  let rows = parseCsv(path.resolve(dataFile));
  const limit = Number(arg("limit", 0));
  if (limit > 0) rows = rows.slice(0, limit);
  const full = Boolean(arg("full", false));
  const modelPath = path.resolve(arg("model", path.join(ROOT, "model", "url_rf.json")));
  console.log(`Benchmark on ${rows.length} samples (${rows.filter((r) => r.label).length} phishing / ${rows.filter((r) => !r.label).length} legitimate), threshold=${thr}`);

  const env = createExtensionContext({
    modelPath,
    storage: full ? { geminiApiKey: process.env.GEMINI_API_KEY || "", groqApiKey: process.env.GROQ_API_KEY || "", vtApiKey: process.env.VT_API_KEY || "", aiProvider: process.env.GROQ_API_KEY && !process.env.GEMINI_API_KEY ? "groq" : "gemini" } : {},
    fetch: full ? (url, init) => fetch(url, init) : undefined
  });
  const { runLocalHeuristics, assessExtended } = {
    runLocalHeuristics: env.get("runLocalHeuristics"),
    assessExtended: env.get("PGExtended").assessExtended
  };
  const PGML = env.get("PGML");
  const model = await PGML.load();
  console.log(model ? `ML model loaded (${model.trees.length} trees)` : "ML model NOT found -> configurations B and C are skipped (train one with ml/train_model.py)");

  const A = [], B = [], C = [], D = [];
  const lat = { A: [], B: [], C: [], D: [] };
  const analyzePage = env.get("analyzePage");

  for (let i = 0; i < rows.length; i++) {
    const { url, label } = rows[i];
    const pd = urlPageData(url);

    let t = performance.now();
    const hA = runLocalHeuristics(pd);
    lat.A.push(performance.now() - t);
    A.push({ label, score: hA.score });

    if (model) {
      t = performance.now();
      const p = PGML.predictUrlWith(model, url);
      lat.B.push(performance.now() - t);
      B.push({ label, score: p * 100 });

      t = performance.now();
      const h = runLocalHeuristics(pd);
      const ml = { status: "checked", pageProb: p, maxLinkProb: p, topLinks: [{ href: url, prob: p }] };
      assessExtended(pd, h, ml, []);
      lat.C.push(performance.now() - t);
      C.push({ label, score: h.score });
    }

    if (full) {
      t = performance.now();
      try {
        const rep = await analyzePage(pd, undefined);
        D.push({ label, score: rep.risk_score });
      } catch (e) { D.push({ label, score: 0, error: true }); }
      lat.D.push(performance.now() - t);
      const sleep = Number(arg("sleep-ms", 0));
      if (sleep) await new Promise((r) => setTimeout(r, sleep));
    }
    if ((i + 1) % 250 === 0) console.log(`  ... ${i + 1}/${rows.length}`);
  }

  const table = [];
  const add = (name, set, key, scoreThr) => {
    if (!set.length) return;
    const m = metrics(set, scoreThr);
    table.push({ config: name, ...m, auc: rocAuc(set), latency_ms_mean: latencyStats(lat[key]).mean, latency_ms_p95: latencyStats(lat[key]).p95 });
  };
  add("A  Heuristics only", A, "A", thr);
  add("B  On-device ML only", B, "B", 50);
  add("C  Hybrid local (heuristics + ML)", C, "C", thr);
  add("D  Full pipeline (APIs + LLM)", D, "D", thr);

  const pct = (x) => (x * 100).toFixed(2) + "%";
  const md = [
    "| Configuration | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | Mean latency (ms) | p95 (ms) |",
    "|---|---|---|---|---|---|---|---|---|",
    ...table.map((r) => `| ${r.config} | ${pct(r.accuracy)} | ${pct(r.precision)} | ${pct(r.recall)} | ${pct(r.f1)} | ${pct(r.fpr)} | ${r.auc === null ? "n/a" : r.auc.toFixed(4)} | ${r.latency_ms_mean.toFixed(3)} | ${r.latency_ms_p95.toFixed(3)} |`)
  ].join("\n");
  console.log("\n" + md + "\n");

  const outDir = path.join(__dirname, "out");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "results.json"), JSON.stringify({ dataset: path.basename(String(dataFile)), samples: rows.length, threshold: thr, results: table }, null, 2));
  fs.writeFileSync(path.join(outDir, "results.md"), md + "\n");
  console.log("Saved bench/out/results.json and results.md");
})().catch((e) => { console.error(e); process.exit(1); });
