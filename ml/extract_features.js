#!/usr/bin/env node
/**
 * ml/extract_features.js — batch feature extraction using the SAME code as the extension.
 * Usage: node ml/extract_features.js urls.txt > features.json
 *   (urls.txt = one URL per line; output = JSON array of feature arrays, same order)
 */
const fs = require("fs");
const path = require("path");
const { extractUrlFeatures, FEATURE_NAMES } = require(path.join(__dirname, "..", "modules", "features.js"));

const file = process.argv[2];
if (!file) {
  console.error("usage: node extract_features.js <urls.txt>");
  process.exit(2);
}
const urls = fs.readFileSync(file, "utf8").split(/\r?\n/);
const rows = urls.map((u) => extractUrlFeatures(u));
process.stdout.write(JSON.stringify({ feature_names: FEATURE_NAMES, rows }));
