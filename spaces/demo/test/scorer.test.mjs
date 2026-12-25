// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import { calibrated, specialTokens, windows } from "../site/scorer.mjs";

test("windows overlap by the stride and keep the special tokens", () => {
  const ids = Array.from({ length: 20 }, (_, i) => i + 100);
  const ws = windows(ids, 10, [0], [2], 3); // 8 tokens per window, step 5
  assert.deepEqual(ws, [
    [0, 100, 101, 102, 103, 104, 105, 106, 107, 2],
    [0, 105, 106, 107, 108, 109, 110, 111, 112, 2],
    [0, 110, 111, 112, 113, 114, 115, 116, 117, 2],
    [0, 115, 116, 117, 118, 119, 2],
  ]);
});

test("a short or empty text is one window", () => {
  assert.deepEqual(windows([5, 6], 256, [0], [2]), [[0, 5, 6, 2]]);
  assert.deepEqual(windows([], 256, [0], [2]), [[0, 2]]);
});

test("Platt calibration with the logit clamped at 1e-4", () => {
  const platt = { A: 0.8104254182173567, B: -0.6559804711863502 };
  assert.ok(Math.abs(calibrated(0.99448, platt) - 0.972164) < 1e-5);
  assert.equal(calibrated(1, platt), calibrated(1 - 1e-4, platt));
  assert.equal(calibrated(0, platt), calibrated(1e-4, platt));
});

test("special tokens are found by the probe", () => {
  const tok = {
    encode: (text, { add_special_tokens }) => ({ ids: add_special_tokens ? [0, 7, 8, 2] : [7, 8] }),
  };
  assert.deepEqual(specialTokens(tok), { prefix: [0], suffix: [2] });
});
