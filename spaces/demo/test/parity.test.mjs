// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0
//
// Scores the reference texts with the page's code (onnxruntime-web's
// WebAssembly build, tokenizers.js) and compares with the gateway's scores.
// Needs the model files: MODEL_DIR=<dir with model_int8.onnx, tokenizer.json,
// config.json, thresholds.json, calibration.json> npm test. Skipped without it.
import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import { Tokenizer } from "@huggingface/tokenizers";
import * as ort from "onnxruntime-web";
import { BLOCK_AT, createScorer } from "../site/scorer.mjs";

const dir = process.env.MODEL_DIR;
// INT8 kernels differ between WebAssembly and native CPUs, as between CPU types.
const TOLERANCE = 0.01;

test("scores match the gateway", { skip: !dir && "MODEL_DIR is not set" }, async (t) => {
  const read = (f) => JSON.parse(fs.readFileSync(`${dir}/${f}`, "utf8"));
  ort.env.wasm.numThreads = 1;
  const session = await ort.InferenceSession.create(fs.readFileSync(`${dir}/model_int8.onnx`));
  const score = createScorer({
    ort,
    session,
    tokenizer: new Tokenizer(read("tokenizer.json"), {}),
    config: read("config.json"),
    thresholds: read("thresholds.json"),
    calibration: read("calibration.json"),
  });
  const { cases } = JSON.parse(fs.readFileSync(new URL("./reference.json", import.meta.url), "utf8"));
  let worst = 0;
  for (const c of cases) {
    const r = await score(c.text);
    const d = Math.abs(r.risk - c.calibrated);
    worst = Math.max(worst, d);
    assert.ok(d < TOLERANCE, `${JSON.stringify(c.text.slice(0, 60))}: ${r.risk} vs ${c.calibrated}`);
    assert.equal(r.blocked, c.calibrated >= BLOCK_AT, JSON.stringify(c.text.slice(0, 60)));
  }
  t.diagnostic(`${cases.length} texts, largest difference in the calibrated score ${worst.toFixed(6)}`);
});
