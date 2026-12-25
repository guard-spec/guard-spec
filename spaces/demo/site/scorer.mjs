// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0
//
// guardspec-classifier scoring, as the Guard Spec gateway computes L2
// (internal/onnx, internal/inference/ml, internal/inference/fusion):
//
// - the text is tokenized without special tokens and split into windows of
//   max_len tokens from thresholds.json (256 for v8g), special tokens included,
//   that overlap by 64 tokens; every window is scored;
// - windows run in order of length, 8 per ONNX run, each run padded to its
//   longest window (padding changes INT8 results slightly, so the same batching
//   gives the same scores);
// - raw risk = 1 - p(benign), with p(benign) the lowest over the windows (each
//   label takes its worst case);
// - the calibrated score is Platt scaling on the logit of the raw risk, with the
//   A, B of the model's calibration.json; the gateway blocks at 0.85.
//
// No DOM here: the page (app.mjs) and the Node tests (../test) both use it.

export const BLOCK_AT = 0.85;
export const STRIDE = 64;
export const BATCH = 8;
export const EPS = 1e-4;

// The post-processor's special tokens, found as the gateway does: encode a
// probe with and without them.
export function specialTokens(tokenizer) {
  const withSp = tokenizer.encode("hello world", { add_special_tokens: true }).ids;
  const without = tokenizer.encode("hello world", { add_special_tokens: false }).ids;
  for (let i = 0; i + without.length <= withSp.length; i++) {
    if (without.every((id, j) => withSp[i + j] === id)) {
      return { prefix: withSp.slice(0, i), suffix: withSp.slice(i + without.length) };
    }
  }
  throw new Error("cannot find the tokenizer's special tokens");
}

// Overlapping windows, as the gateway's chunk().
export function windows(ids, maxLen, prefix, suffix, stride = STRIDE) {
  const size = maxLen - prefix.length - suffix.length;
  const step = size - stride;
  const out = [];
  for (let start = 0; ; start += step) {
    const end = Math.min(start + size, ids.length);
    out.push([...prefix, ...ids.slice(start, end), ...suffix]);
    if (end === ids.length) return out;
  }
}

export function calibrated(raw, platt) {
  const s = Math.min(Math.max(raw, EPS), 1 - EPS);
  return 1 / (1 + Math.exp(-(platt.A * Math.log(s / (1 - s)) + platt.B)));
}

const sigmoid = (x) => 1 / (1 + Math.exp(-x));

// createScorer returns async score(text) -> {raw, risk, blocked, windows, categories}.
// ort is the onnxruntime-web (or -node) module, session an InferenceSession of
// model_int8.onnx; config, thresholds and calibration are the model's JSON files.
export function createScorer({ ort, session, tokenizer, config, thresholds, calibration }) {
  const labels = Object.keys(config.id2label)
    .sort((a, b) => a - b)
    .map((k) => config.id2label[k]);
  const benign = labels.indexOf("benign");
  if (benign < 0) throw new Error("the model has no benign label");
  const maxLen = thresholds.max_len || Math.min(512, config.max_position_embeddings || 512);
  const padId = config.pad_token_id || 0;
  const { prefix, suffix } = specialTokens(tokenizer);
  const wantsTypeIds = session.inputNames.includes("token_type_ids");
  const platt = calibration.platt;

  async function run(batch) {
    const seq = Math.max(...batch.map((w) => w.length));
    const n = batch.length * seq;
    const ids = new BigInt64Array(n).fill(BigInt(padId));
    const mask = new BigInt64Array(n);
    batch.forEach((w, r) => {
      w.forEach((id, c) => {
        ids[r * seq + c] = BigInt(id);
        mask[r * seq + c] = 1n;
      });
    });
    const dims = [batch.length, seq];
    const feeds = {
      input_ids: new ort.Tensor("int64", ids, dims),
      attention_mask: new ort.Tensor("int64", mask, dims),
    };
    if (wantsTypeIds) feeds.token_type_ids = new ort.Tensor("int64", new BigInt64Array(n), dims);
    const out = await session.run(feeds);
    return out.logits.data; // Float32Array, batch x labels
  }

  return async function score(text) {
    const ws = windows(tokenizer.encode(text, { add_special_tokens: false }).ids, maxLen, prefix, suffix);
    ws.sort((a, b) => a.length - b.length); // stable, as Go's sort.SliceStable
    const worst = new Float64Array(labels.length).fill(-Infinity);
    worst[benign] = Infinity;
    for (let start = 0; start < ws.length; start += BATCH) {
      const batch = ws.slice(start, start + BATCH);
      const logits = await run(batch);
      for (let r = 0; r < batch.length; r++) {
        for (let l = 0; l < labels.length; l++) {
          // float32, as the gateway and numpy compute it
          const p = Math.fround(sigmoid(Math.fround(logits[r * labels.length + l])));
          worst[l] = l === benign ? Math.min(worst[l], p) : Math.max(worst[l], p);
        }
      }
    }
    const raw = 1 - worst[benign];
    const risk = calibrated(raw, platt);
    const categories = labels
      .map((label, l) => ({ label, p: worst[l] }))
      .filter((_, l) => l !== benign)
      .sort((a, b) => b.p - a.p);
    return { raw, risk, blocked: risk >= BLOCK_AT, windows: ws.length, categories };
  };
}
