// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/guard-spec/guard-spec/internal/onnx"
	"github.com/guard-spec/guard-spec/models"
)

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

var (
	modelBody = []byte("model-bytes")
	tokBody   = []byte("tok")
	gpuBody   = []byte("gpu-model")
)

// listManifest has a recommended classifier with two versions, a gated
// optional embedder and a model with a GPU-only file.
func listManifest() *onnx.Manifest {
	files := []onnx.ManifestFile{
		{Src: "model.onnx", Dest: "model.onnx", Size: int64(len(modelBody)), SHA256: sha(modelBody)},
		{Src: "tokenizer.json", Dest: "tokenizer.json", Size: int64(len(tokBody)), SHA256: sha(tokBody)},
	}
	return &onnx.Manifest{Models: []onnx.ManifestModel{
		{Name: "clf", Version: "v2", Recommended: true, Kind: "classifier", Repo: "org/clf",
			Revision: "0123456789abcdef0123456789abcdef01234567", License: "apache-2.0", Files: files},
		{Name: "clf", Version: "v1", Kind: "classifier", Repo: "org/clf",
			Revision: onnx.UnpinnedRevision, License: "apache-2.0", Files: files},
		{Name: "emb", Version: "v1", Optional: true, Gated: true, Kind: "embedder", Repo: "org/emb",
			Revision: "fedcba9876543210fedcba9876543210fedcba98", License: "mit", Files: files[:1]},
		{Name: "gpu", Version: "v1", Kind: "classifier", Repo: "org/gpu",
			Revision: onnx.UnpinnedRevision, License: "mit", Files: []onnx.ManifestFile{
				files[0],
				{Src: "model_fp16.onnx", Dest: "model_fp16.onnx", Size: int64(len(gpuBody)), SHA256: sha(gpuBody), Provider: onnx.ProviderCUDA},
			}},
	}}
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseArgs(t *testing.T) {
	t.Setenv("MODELS_MIRROR", "https://mirror.example")
	t.Setenv(onnx.EnvProvider, "")
	o, err := parseArgs("pull", []string{"a@v1", "-dir", "/d", "b", "-models", "c, d@v2,,", "-available"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a@v1", "b", "c", "d@v2"}; !reflect.DeepEqual(o.refs, want) {
		t.Errorf("refs = %v, want %v", o.refs, want)
	}
	if o.dir != "/d" || !o.available || o.mirror != "https://mirror.example" || o.manifestSet || o.manifest != defaultManifest {
		t.Errorf("options = %+v", o)
	}
	if o.provider != onnx.ProviderCPU {
		t.Errorf("provider = %q, want cpu", o.provider)
	}

	o, err = parseArgs("pull", []string{"-manifest", "x.yaml", "-provider", "cuda"})
	if err != nil || !o.manifestSet || o.manifest != "x.yaml" || o.provider != onnx.ProviderCUDA {
		t.Errorf("-manifest/-provider: %+v, %v", o, err)
	}

	if _, err := parseArgs("pull", []string{"-provider", "tpu"}); err == nil || !strings.Contains(err.Error(), "-provider") {
		t.Errorf("bad provider: err = %v", err)
	}
	if _, err := parseArgs("pull", []string{"-nosuchflag"}); err == nil {
		t.Error("unknown flag accepted")
	}
}

func TestLoadManifest(t *testing.T) {
	builtin, err := onnx.ParseManifest(models.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	// Not set and missing: the built-in copy.
	m, err := loadManifest(options{manifest: filepath.Join(dir, "missing.yaml")})
	if err != nil || len(m.Models) != len(builtin.Models) {
		t.Fatalf("fallback: %d models, err %v", len(m.Models), err)
	}

	yaml := `models:
  - name: only
    version: v1
    kind: classifier
    repo: org/only
    license: mit
    revision: 0123456789abcdef0123456789abcdef01234567
    files:
      - src: model.onnx
        dest: model.onnx
        size: 3
        sha256: ` + sha([]byte("abc")) + "\n"
	path := filepath.Join(dir, "manifest.yaml")
	writeFile(t, path, []byte(yaml))

	// Not set but present, and set explicitly: the file.
	for _, o := range []options{{manifest: path}, {manifest: path, manifestSet: true}} {
		m, err := loadManifest(o)
		if err != nil || len(m.Models) != 1 || m.Models[0].Name != "only" {
			t.Fatalf("%+v: %v, %v", o, m, err)
		}
	}

	// Set explicitly but missing or invalid: an error, no fallback.
	if _, err := loadManifest(options{manifest: filepath.Join(dir, "missing.yaml"), manifestSet: true}); !os.IsNotExist(err) {
		t.Errorf("explicit missing manifest: err = %v", err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	writeFile(t, bad, []byte("models:\n  - name: ../x\n"))
	if _, err := loadManifest(options{manifest: bad, manifestSet: true}); err == nil || !strings.Contains(err.Error(), "bad.yaml") {
		t.Errorf("invalid manifest: err = %v", err)
	}
}

func TestFlagsAndSize(t *testing.T) {
	m := listManifest()
	cases := []struct {
		mod  *onnx.ManifestModel
		want string
	}{
		{&m.Models[0], " (recommended)"},
		{&m.Models[1], ""},
		{&m.Models[2], " (optional, gated: needs HF_TOKEN)"},
		{&onnx.ManifestModel{Recommended: true, Optional: true, Gated: true}, " (recommended, optional, gated: needs HF_TOKEN)"},
	}
	for _, c := range cases {
		if got := flags(c.mod); got != c.want {
			t.Errorf("flags(%s) = %q, want %q", c.mod.Ref(), got, c.want)
		}
	}
	if got, want := modelSize(&m.Models[0]), int64(len(modelBody)+len(tokBody)); got != want {
		t.Errorf("modelSize = %d, want %d", got, want)
	}
	// The GPU-only file does not count.
	if got := modelSize(&m.Models[3]); got != int64(len(modelBody)) {
		t.Errorf("modelSize(gpu) = %d", got)
	}
}

func TestListAvailable(t *testing.T) {
	var out bytes.Buffer
	code, err := run(context.Background(), "list", options{available: true}, listManifest(), &out)
	if err != nil || code != 0 {
		t.Fatalf("list --available: %d, %v", code, err)
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("got %d lines:\n%s", len(lines), out.String())
	}
	for _, want := range []string{"NAME", "VERSION", "KIND", "SIZE", "LICENSE", "SOURCE"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("header lacks %s: %q", want, lines[0])
		}
	}
	checks := []struct {
		line int
		subs []string
	}{
		{1, []string{"clf", "v2", "classifier", "0.0 MB", "apache-2.0", "org/clf@0123456789ab", "(recommended)"}},
		{2, []string{"clf", "v1", "mirror only (not on Hugging Face yet)"}},
		{3, []string{"emb", "embedder", "org/emb@fedcba987654", "(optional, gated: needs HF_TOKEN)"}},
	}
	for _, c := range checks {
		for _, s := range c.subs {
			if !strings.Contains(lines[c.line], s) {
				t.Errorf("line %d lacks %q: %q", c.line, s, lines[c.line])
			}
		}
	}
}

func TestListRejectsNames(t *testing.T) {
	code, err := run(context.Background(), "list", options{refs: []string{"clf"}}, listManifest(), &bytes.Buffer{})
	if code != 2 || err == nil {
		t.Fatalf("list clf: %d, %v", code, err)
	}
}

func TestListInstalled(t *testing.T) {
	m := listManifest()
	ctx := context.Background()

	dir := t.TempDir()
	var out bytes.Buffer
	if code, err := run(ctx, "list", options{dir: dir}, m, &out); code != 0 || err != nil {
		t.Fatalf("%d, %v", code, err)
	}
	if want := "no models in " + dir; !strings.Contains(out.String(), want) {
		t.Fatalf("empty dir: %q", out.String())
	}

	// clf@v2 complete, clf@v1 incomplete (one file, one with a wrong size),
	// gpu@v1 complete without its GPU file, emb in the old layout, an
	// unknown version and a hidden directory.
	writeFile(t, filepath.Join(dir, "clf", "v2", "model.onnx"), modelBody)
	writeFile(t, filepath.Join(dir, "clf", "v2", "tokenizer.json"), tokBody)
	writeFile(t, filepath.Join(dir, "clf", "v1", "model.onnx"), modelBody)
	writeFile(t, filepath.Join(dir, "clf", "v1", "tokenizer.json"), []byte("wrong size"))
	writeFile(t, filepath.Join(dir, "gpu", "v1", "model.onnx"), modelBody)
	writeFile(t, filepath.Join(dir, "emb", "model.onnx"), modelBody)
	writeFile(t, filepath.Join(dir, "clf", "v0", "model.onnx"), modelBody)
	writeFile(t, filepath.Join(dir, "clf", ".tmp-v3", "model.onnx"), modelBody)
	writeFile(t, filepath.Join(dir, "clf", "stray-file"), nil)

	out.Reset()
	if code, err := run(ctx, "list", options{dir: dir}, m, &out); code != 0 || err != nil {
		t.Fatalf("%d, %v", code, err)
	}
	got := out.String()
	for _, re := range []string{
		"clf +v2 +installed \\(recommended\\)\n",
		"clf +v1 +incomplete \\(run pull\\)\n",
		"gpu +v1 +installed\n",
		"emb +- +installed in the old layout \\(" + regexpQuote(filepath.Join(dir, "emb")) + "\\); `models pull emb@v1` reuses it for " + regexpQuote(filepath.Join(dir, "emb", "v1")),
		"clf@v0 +not in this manifest\n",
	} {
		if !matches(re, got) {
			t.Errorf("output lacks /%s/:\n%s", re, got)
		}
	}
	for _, not := range []string{".tmp-v3", "stray-file", "no models in"} {
		if strings.Contains(got, not) {
			t.Errorf("output mentions %q:\n%s", not, got)
		}
	}
}

func TestInstallState(t *testing.T) {
	m := listManifest()
	mod := &m.Models[0]
	d := t.TempDir()
	if s := installState(mod, d); s != "" {
		t.Errorf("empty: %q", s)
	}
	// A directory where a file should be does not count.
	if err := os.MkdirAll(filepath.Join(d, "model.onnx"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(d, "tokenizer.json"), tokBody)
	if s := installState(mod, d); s != "incomplete (run pull)" {
		t.Errorf("partial: %q", s)
	}
	// Size 0 in the manifest accepts any size.
	free := &onnx.ManifestModel{Files: []onnx.ManifestFile{{Dest: "tokenizer.json"}}}
	if s := installState(free, d); s != "installed" {
		t.Errorf("size 0: %q", s)
	}
}

func TestVerify(t *testing.T) {
	m := listManifest()
	ctx := context.Background()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "clf", "v2", "model.onnx"), modelBody)
	writeFile(t, filepath.Join(dir, "clf", "v2", "tokenizer.json"), tokBody)
	writeFile(t, filepath.Join(dir, "gpu", "v1", "model.onnx"), modelBody)

	// Defaults: clf@v2 and gpu@v1 verify; emb is optional and skipped;
	// the absent GPU file is skipped for the CPU.
	var out bytes.Buffer
	code, err := run(ctx, "verify", options{dir: dir, provider: onnx.ProviderCPU}, m, &out)
	if err != nil || code != 0 {
		t.Fatalf("verify: %d, %v\n%s", code, err, out.String())
	}
	got := out.String()
	if strings.Count(got, ": ok\n") != 3 || strings.Contains(got, "emb") || strings.Contains(got, "fp16") {
		t.Errorf("verify output:\n%s", got)
	}

	// auto also lists the GPU file, but skips it while it is absent.
	out.Reset()
	if code, _ := run(ctx, "verify", options{dir: dir, provider: onnx.ProviderAuto, refs: []string{"gpu"}}, m, &out); code != 0 || strings.Contains(out.String(), "fp16") {
		t.Errorf("auto, absent GPU file: %d\n%s", code, out.String())
	}

	// cuda requires the GPU file.
	out.Reset()
	if code, _ := run(ctx, "verify", options{dir: dir, provider: onnx.ProviderCUDA, refs: []string{"gpu@v1"}}, m, &out); code != 1 ||
		!strings.Contains(out.String(), filepath.Join(dir, "gpu", "v1", "model_fp16.onnx")+": ") {
		t.Errorf("cuda, absent GPU file: %d\n%s", code, out.String())
	}

	// A named optional model is verified, and a tampered file fails.
	writeFile(t, filepath.Join(dir, "emb", "v1", "model.onnx"), []byte("model-BYTES"))
	out.Reset()
	code, err = run(ctx, "verify", options{dir: dir, refs: []string{"emb"}}, m, &out)
	if err != nil || code != 1 || !strings.Contains(out.String(), "sha256") {
		t.Errorf("tampered: %d, %v\n%s", code, err, out.String())
	}

	// An unknown reference is an error.
	if code, err := run(ctx, "verify", options{dir: dir, refs: []string{"nope"}}, m, &out); code != 1 || err == nil {
		t.Errorf("unknown ref: %d, %v", code, err)
	}
}

func TestPullSkipsAndErrors(t *testing.T) {
	t.Setenv("HF_TOKEN", "")
	m := listManifest()
	// Only the optional, gated embedder: skipped by default.
	m.Models = m.Models[2:3]
	m.Models[0].Optional = true
	var out bytes.Buffer
	code, err := run(context.Background(), "pull", options{dir: t.TempDir()}, m, &out)
	if err != nil || code != 0 || !strings.Contains(out.String(), "emb@v1: skipped, optional (pull it with: models pull emb@v1)") {
		t.Errorf("optional: %d, %v\n%s", code, err, out.String())
	}

	m.Models[0].Optional = false
	out.Reset()
	code, err = run(context.Background(), "pull", options{dir: t.TempDir()}, m, &out)
	if err != nil || code != 0 || !strings.Contains(out.String(), "emb@v1: skipped, org/emb is gated") {
		t.Errorf("gated: %d, %v\n%s", code, err, out.String())
	}

	if code, err := run(context.Background(), "pull", options{refs: []string{"bad@"}}, m, &out); code != 1 || err == nil {
		t.Errorf("bad ref: %d, %v", code, err)
	}
	// init with explicit references passes them on.
	if code, err := run(context.Background(), "init", options{refs: []string{"nope"}}, m, &out); code != 0 || err != nil {
		t.Errorf("init with an unknown ref, not required: %d, %v", code, err)
	}
	if code, err := run(context.Background(), "init", options{refs: []string{"nope"}, required: true}, m, &out); code != 1 || err != nil {
		t.Errorf("init with an unknown ref, required: %d, %v", code, err)
	}
}

func TestUnknownCommandAndUsage(t *testing.T) {
	if code, err := run(context.Background(), "frobnicate", options{}, listManifest(), &bytes.Buffer{}); code != 2 || err != nil {
		t.Errorf("unknown command: %d, %v", code, err)
	}
	var b bytes.Buffer
	usage(&b)
	for _, want := range []string{"usage: models <pull|init|verify|list>", "-provider P", "-required", "models list --available"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("usage lacks %q", want)
		}
	}
}

func regexpQuote(s string) string { return regexp.QuoteMeta(s) }

func matches(re, s string) bool { return regexp.MustCompile(re).MatchString(s) }
