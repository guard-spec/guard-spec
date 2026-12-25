---
title: Guard Spec prompt-injection classifier
emoji: 🛡️
colorFrom: indigo
colorTo: green
sdk: static
app_file: index.html
custom_headers:
  cross-origin-embedder-policy: require-corp
  cross-origin-opener-policy: same-origin
  cross-origin-resource-policy: cross-origin
pinned: true
license: apache-2.0
short_description: Try Guard Spec's EN/VI prompt-injection classifier (L2)
models:
  - guard-spec/guardspec-classifier
tags:
  - prompt-injection
  - jailbreak
  - guardrail
  - llm-security
  - vietnamese
---

<!--
Copyright 2026 The Guard Spec Authors
SPDX-License-Identifier: Apache-2.0
-->

# Guard Spec: prompt-injection classifier demo

Paste a user message, a retrieved document or an MCP tool description and see how
[guardspec-classifier v8g](https://huggingface.co/guard-spec/guardspec-classifier), the L2 layer of
[Guard Spec](https://github.com/guard-spec/guard-spec), scores it. English and Vietnamese.

**The model runs in your browser**, with [ONNX Runtime Web](https://onnxruntime.ai/docs/tutorials/web/) and
[tokenizers.js](https://github.com/huggingface/tokenizers.js): nothing you type leaves the tab. The first visit
downloads the model (about 135 MB) from the pinned revision of `guard-spec/guardspec-classifier`, checks each file
against the SHA-256 in the Guard Spec repository, and keeps it in the browser's cache.

The score is computed as in the Guard Spec gateway: INT8 ONNX, overlapping 256-token windows (every window scored,
the worst one counts, 8 windows per run), Platt calibration from the model's `calibration.json`, block at 0.85. The
browser tokenizer gives the same tokens as the gateway's on the 2,199 texts of the Guard Spec evaluation set. INT8
kernels differ slightly between WebAssembly and native CPUs, as they do between CPU types: on 12 English and
Vietnamese test texts (1 to 25 windows), the page's calibrated scores are within 0.003 of the gateway's, with the
same decisions.

This is **one layer** of Guard Spec. The gateway also normalizes the text (L0), applies rules (L1), can compare it
with known attacks (L3) and checks the model's answer (output guard), so its decision can differ from this page.
To run the whole guardrail, see the [quick start](https://github.com/guard-spec/guard-spec#quick-start).

The source of this Space is [`spaces/demo`](https://github.com/guard-spec/guard-spec/tree/main/spaces/demo) in the
Guard Spec repository; the `publish-space.yml` workflow tests it, builds it (`npm ci && npm run build`) and
publishes `dist/`. The browser builds of ONNX Runtime Web and tokenizers.js are served from this Space, with their
licenses in `vendor/LICENSES.txt`.
