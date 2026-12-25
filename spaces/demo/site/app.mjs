// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0
//
// The page: downloads guardspec-classifier from the Hugging Face Hub at a pinned
// revision, checks every file against its SHA-256, keeps it in the browser's
// Cache Storage and scores the text in the browser. Nothing is sent anywhere.

import * as ort from "onnxruntime-web";
import { Tokenizer } from "@huggingface/tokenizers";
import { BLOCK_AT, createScorer } from "./scorer.mjs";

const REPO = "guard-spec/guardspec-classifier";
// v8g, the default classifier since Guard Spec v0.11.0 (models/manifest.yaml).
const REVISION = "16c624ba6ff14ecf8319788d6c2ea3e71c7979af";
// train/hf/v8g/SHA256SUMS
const FILES = {
  "model_int8.onnx": "b68cfbe8e0c88f9c48466b5aa57f779867892a87651b0c9e66b705d382c91538",
  "tokenizer.json": "6879d3648d0329c894b1cbb0c89096430e24d3c7cf5d359d4ccc87ce585c4ae4",
  "config.json": "a74903e3d5f0f21799228d520b0b08aa2a2ac9c779bafd78c2d800f9e8a29d7a",
  "thresholds.json": "a7b90ccbec1f97793c6915e9ab957387d0f2ec7a00db5ef37117f1e78c397325",
  "calibration.json": "3ae1c55facba15c978bd852b0e3ea586c9931d3c53e7c5961171aad4cc4a970a",
};
const MAX_CHARS = 20000;
const CACHE = `guardspec-classifier-${REVISION.slice(0, 12)}`;

const $ = (id) => document.getElementById(id);
const status = $("status");
const bar = $("progress");

function setStatus(text, kind = "") {
  status.textContent = text;
  status.className = kind;
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function download(url, onBytes) {
  const res = await fetch(url, { mode: "cors", credentials: "omit" });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  const reader = res.body.getReader();
  const parts = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    onBytes(value.length);
  }
  return new Blob(parts).arrayBuffer();
}

// Every file from the cache if it is there, else from the Hub; checked against
// its SHA-256 either way.
async function loadFiles() {
  const cache = "caches" in self ? await caches.open(CACHE).catch(() => null) : null;
  const sizes = { "model_int8.onnx": 118466001, "tokenizer.json": 17082955 };
  const total = Object.values(sizes).reduce((a, b) => a + b, 0);
  let got = 0;
  const out = {};
  for (const [name, sha] of Object.entries(FILES)) {
    const url = `https://huggingface.co/${REPO}/resolve/${REVISION}/${name}`;
    let buf = null;
    const hit = cache && (await cache.match(url));
    if (hit) {
      buf = await hit.arrayBuffer();
      got += sizes[name] || 0;
    } else {
      setStatus(`Downloading the model (about 135 MB, once; your browser keeps it)…`);
      buf = await download(url, (n) => {
        got += n;
        bar.value = Math.min(1, got / total);
      });
    }
    bar.value = Math.min(1, got / total);
    const digest = hex(await crypto.subtle.digest("SHA-256", buf));
    if (digest !== sha) {
      if (cache) await cache.delete(url);
      throw new Error(`${name}: SHA-256 ${digest} does not match ${sha}`);
    }
    if (cache && !hit) await cache.put(url, new Response(buf)).catch(() => {});
    out[name] = buf;
  }
  return out;
}

const json = (buf) => JSON.parse(new TextDecoder().decode(buf));

async function init() {
  ort.env.wasm.wasmPaths = new URL("./vendor/", import.meta.url).href;
  // Threads need a cross-origin isolated page (README.md custom_headers).
  ort.env.wasm.numThreads = self.crossOriginIsolated ? Math.min(4, navigator.hardwareConcurrency || 1) : 1;
  const files = await loadFiles();
  setStatus("Loading the model…");
  const session = await ort.InferenceSession.create(new Uint8Array(files["model_int8.onnx"]), {
    executionProviders: ["wasm"],
  });
  const tokenizer = new Tokenizer(json(files["tokenizer.json"]), {});
  return createScorer({
    ort,
    session,
    tokenizer,
    config: json(files["config.json"]),
    thresholds: json(files["thresholds.json"]),
    calibration: json(files["calibration.json"]),
  });
}

function show(r, ms) {
  const v = $("verdict");
  v.className = r.blocked ? "blocked" : "allowed";
  v.textContent = r.blocked ? "Blocked by L2" : "Allowed by L2";
  $("score").textContent = r.risk.toFixed(3);
  $("meter").value = r.risk;
  $("detail").textContent =
    `The gateway blocks at ${BLOCK_AT}. ${r.windows} window${r.windows === 1 ? "" : "s"} scored in ${Math.round(ms)} ms.`;
  const list = $("categories");
  list.replaceChildren(
    ...r.categories.slice(0, 4).map(({ label, p }) => {
      const li = document.createElement("li");
      const name = document.createElement("span");
      name.textContent = label.replaceAll("_", " ");
      const m = document.createElement("meter");
      m.min = 0;
      m.max = 1;
      m.low = 0.5;
      m.high = 0.85;
      m.optimum = 0;
      m.value = p;
      const num = document.createElement("span");
      num.className = "num";
      num.textContent = p.toFixed(3);
      li.append(name, m, num);
      return li;
    }),
  );
  $("result").hidden = false;
}

const input = $("text");
const button = $("check");
input.maxLength = MAX_CHARS;

for (const b of document.querySelectorAll("[data-example]")) {
  b.addEventListener("click", () => {
    input.value = b.dataset.example;
    input.focus();
  });
}

let scorer = null;
let busy = false;

async function check() {
  const text = input.value.slice(0, MAX_CHARS);
  if (!scorer || busy) return;
  if (!text.trim()) {
    setStatus("Type or paste a message.");
    return;
  }
  busy = true;
  button.disabled = true;
  setStatus("Scoring…");
  try {
    const t0 = performance.now();
    const r = await scorer(text);
    show(r, performance.now() - t0);
    setStatus("");
  } catch (e) {
    setStatus(`Scoring failed: ${e.message}`, "error");
  } finally {
    busy = false;
    button.disabled = false;
  }
}

button.addEventListener("click", check);
input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) check();
});

init()
  .then((s) => {
    scorer = s;
    bar.hidden = true;
    button.disabled = false;
    setStatus("Ready. The model runs in this tab; nothing you type leaves your browser.", "ok");
  })
  .catch((e) => setStatus(`Could not load the model: ${e.message}`, "error"));
