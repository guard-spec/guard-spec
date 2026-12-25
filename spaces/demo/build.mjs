// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0
//
// Builds dist/, the files of the static Space: the page (site/), the README
// with the Space settings, and the browser builds of the two npm packages
// (onnxruntime-web, @huggingface/tokenizers) with their licenses, so the page
// loads no script from another site. No bundler: the page maps the package
// names to vendor/ with an import map.

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const here = path.dirname(new URL(import.meta.url).pathname);
const dist = path.join(here, "dist");
const nm = path.join(here, "node_modules");

fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(path.join(dist, "vendor"), { recursive: true });
for (const f of fs.readdirSync(path.join(here, "site"))) {
  fs.copyFileSync(path.join(here, "site", f), path.join(dist, f));
}
fs.copyFileSync(path.join(here, "README.md"), path.join(dist, "README.md"));

// The import map is an inline script: allow it in the page's CSP by its hash.
const page = path.join(dist, "index.html");
let html = fs.readFileSync(page, "utf8");
const map = html.match(/<script type="importmap">([\s\S]*?)<\/script>/);
if (!map) throw new Error("index.html: no import map");
const hash = createHash("sha256").update(map[1]).digest("base64");
html = html.replace("script-src 'self'", `script-src 'self' 'sha256-${hash}'`);
fs.writeFileSync(page, html);

const vendor = {
  "onnxruntime-web": ["dist/ort.wasm.min.mjs", "dist/ort-wasm-simd-threaded.mjs", "dist/ort-wasm-simd-threaded.wasm"],
  "@huggingface/tokenizers": ["dist/tokenizers.min.mjs"],
};
// onnxruntime-web's npm package ships no LICENSE file; its license is MIT.
const ORT_LICENSE = `MIT License

Copyright (c) Microsoft Corporation

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

Third-party notices: https://github.com/microsoft/onnxruntime/blob/main/ThirdPartyNotices.txt`;
const notices = [];
for (const [pkg, files] of Object.entries(vendor)) {
  const dir = path.join(nm, pkg);
  const { version, license } = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
  for (const f of files) fs.copyFileSync(path.join(dir, f), path.join(dist, "vendor", path.basename(f)));
  const lic = fs.existsSync(path.join(dir, "LICENSE"))
    ? fs.readFileSync(path.join(dir, "LICENSE"), "utf8").trim()
    : pkg === "onnxruntime-web" ? ORT_LICENSE : null;
  if (!lic) throw new Error(`${pkg}: no license text`);
  notices.push(`${pkg} ${version} (${license})\n\n${lic}\n`);
}
fs.writeFileSync(path.join(dist, "vendor", "LICENSES.txt"), notices.join("\n---\n\n"));
console.log(`dist/: ${fs.readdirSync(dist).join(", ")}; vendor/: ${fs.readdirSync(path.join(dist, "vendor")).join(", ")}`);
