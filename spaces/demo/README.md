---
title: Guard Spec prompt-injection classifier
emoji: 🛡️
colorFrom: indigo
colorTo: green
sdk: gradio
sdk_version: 6.33.0
python_version: "3.12"
app_file: app.py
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

The score is computed as in the Guard Spec gateway: INT8 ONNX on the CPU, overlapping 256-token windows (every
window scored, the worst one counts), Platt calibration from the model's `calibration.json`, block at 0.85. On a test
set of 12 English and Vietnamese texts (1 to 25 windows), the demo's scores match the gateway's Go code to within
1e-6.

This is **one layer** of Guard Spec. The gateway also normalizes the text (L0), applies rules (L1), can compare it
with known attacks (L3) and checks the model's answer (output guard), so its decision can differ from this page.
To run the whole guardrail, see the [quick start](https://github.com/guard-spec/guard-spec#quick-start).

The source of this Space is [`spaces/demo`](https://github.com/guard-spec/guard-spec/tree/main/spaces/demo) in the
Guard Spec repository; it is published from there by the `publish-space.yml` workflow. The model is pinned to a
revision of `guard-spec/guardspec-classifier`.
