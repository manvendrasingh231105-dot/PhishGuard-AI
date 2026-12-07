/**
 * bench/harness.js — loads the REAL extension code (background.js + modules) inside a Node
 * `vm` sandbox with stubbed Chrome APIs. Used by the benchmark runner and the tests, so
 * what you measure is exactly what ships in the extension.
 */
"use strict";
const fs = require("fs");
const path = require("path");
const { pathToFileURL } = require("url");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");

function createExtensionContext(opts = {}) {
  const storage = Object.assign({}, opts.storage || {});
  const fetchImpl = opts.fetch || (async () => { throw new Error("network disabled in harness"); });
  const modelPath = opts.modelPath || path.join(ROOT, "model", "url_rf.json");

  const chrome = {
    runtime: {
      getURL: (p) => pathToFileURL(path.join(ROOT, p)).href,
      onMessage: { addListener() {} },
      sendMessage: async () => ({})
    },
    storage: {
      local: {
        async get(keys) {
          if (keys === null || keys === undefined) return Object.assign({}, storage);
          const arr = Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Object.keys(keys);
          const out = {};
          for (const k of arr) if (k in storage) out[k] = storage[k];
          return out;
        },
        async set(obj) { Object.assign(storage, obj); },
        async remove(k) { for (const key of [].concat(k)) delete storage[key]; }
      }
    }
  };

  const sandbox = {
    chrome, console, URL, URLSearchParams, TextEncoder, TextDecoder, AbortController, setTimeout, clearTimeout,
    crypto: require("crypto").webcrypto, performance, Promise, Date, Math, JSON,
    fetch: async (url, init) => {
      const u = String(url);
      if (u.startsWith("file://") && u.endsWith("model/url_rf.json")) {
        if (!fs.existsSync(modelPath)) return { ok: false, status: 404, json: async () => ({}) };
        const text = fs.readFileSync(modelPath, "utf8");
        return { ok: true, status: 200, json: async () => JSON.parse(text) };
      }
      return fetchImpl(url, init);
    }
  };
  sandbox.importScripts = (...files) => {
    for (const f of files) vm.runInContext(fs.readFileSync(path.join(ROOT, f), "utf8"), ctx, { filename: f });
  };
  const ctx = vm.createContext(sandbox);
  vm.runInContext("var self = this;", ctx);
  vm.runInContext(fs.readFileSync(path.join(ROOT, "background.js"), "utf8"), ctx, { filename: "background.js" });

  const get = (name) => vm.runInContext(name, ctx);
  return { ctx, storage, get, chrome };
}

/** Builds the pageData object content.js would produce for a URL-only sample. */
function urlPageData(url) {
  let host = "";
  try { host = new URL(url).hostname; } catch (e) { /* ignore */ }
  return {
    sourceType: "webpage", isGmail: false, url, pageDomain: host, senderEmail: null, senderDisplayName: null,
    subject: "", bodyText: "", links: [{ href: url, text: url }], attachments: [], attachmentDetails: [],
    pageSignals: {}, hiddenContent: null, qr: null, brandCues: null
  };
}

module.exports = { createExtensionContext, urlPageData, ROOT };
