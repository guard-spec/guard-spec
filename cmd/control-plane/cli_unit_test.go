// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// offlineDBURL names a database nobody listens on: connecting fails at once.
const offlineDBURL = "postgres://nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=2"

// badDBURL cannot even be parsed into a pool configuration.
const badDBURL = "postgres://nobody@127.0.0.1:1/none?pool_max_conns=not-a-number"

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func runAuditCLI(env map[string]string, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := runAudit(context.Background(), args, envMap(env), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRunAuditArguments(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	signing := b64(seed)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)

	tests := []struct {
		name    string
		env     map[string]string
		args    []string
		code    int
		errWant string
		outWant string
	}{
		{"no command", nil, nil, 2, "usage: control-plane audit", ""},
		{"unknown flag", nil, []string{"verify", "-nope"}, 2, "flag provided but not defined", ""},
		{"bad signing key", map[string]string{"AUDIT_SIGNING_KEY": "short"}, []string{"verify"}, 2, "AUDIT_SIGNING_KEY must be 32", ""},
		{"public-key without a key", nil, []string{"public-key"}, 2, "AUDIT_SIGNING_KEY is not set", ""},
		{"public-key", map[string]string{"AUDIT_SIGNING_KEY": signing}, []string{"public-key"}, 0, "",
			b64(pub) + "  (key id " + keyIDOf(pub) + ")"},
		{"bad org", nil, []string{"verify", "-org", "not-a-uuid"}, 2, "-org:", ""},
		{"bad -key", nil, []string{"verify", "-key", b64([]byte("too short"))}, 2, "public key must be 32 bytes", ""},
		{"bad AUDIT_VERIFY_KEY", map[string]string{"AUDIT_VERIFY_KEY": "!!"}, []string{"verify"}, 2, "AUDIT_VERIFY_KEY:", ""},
		{"bad database url", map[string]string{"DATABASE_URL": badDBURL}, []string{"verify", "-key", b64(pub)}, 2, "error:", ""},
		{"unreachable database", map[string]string{"DATABASE_URL": offlineDBURL, "AUDIT_VERIFY_KEY": b64(pub)},
			[]string{"verify"}, 2, "error:", ""},
		{"unreachable database, signing key", map[string]string{"DATABASE_URL": offlineDBURL, "AUDIT_SIGNING_KEY": signing},
			[]string{"anchor"}, 2, "error:", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errOut := runAuditCLI(tt.env, tt.args...)
			if code != tt.code {
				t.Fatalf("code %d, want %d (out %q, err %q)", code, tt.code, out, errOut)
			}
			if !strings.Contains(errOut, tt.errWant) {
				t.Errorf("stderr %q lacks %q", errOut, tt.errWant)
			}
			if !strings.Contains(out, tt.outWant) {
				t.Errorf("stdout %q lacks %q", out, tt.outWant)
			}
		})
	}
}

func TestParsePublicKey(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	got, err := parsePublicKey("  " + b64(pub) + "\n")
	if err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("parsePublicKey: %v %v", got, err)
	}
	for _, bad := range []string{"", "not base64!", b64([]byte("31 bytes long........ not 32."))} {
		if _, err := parsePublicKey(bad); err == nil {
			t.Errorf("parsePublicKey(%q) accepted", bad)
		}
	}
}

// runAnchoring logs a failed round and stops when its context ends.
func TestRunAnchoringStopsWithContext(t *testing.T) {
	db, err := pgxpool.New(context.Background(), offlineDBURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runAnchoring(ctx, db, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)), time.Hour)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("runAnchoring did not return after its context ended")
	}
}

func runKeysCLI(env map[string]string, args ...string) (int, string) {
	var out, errOut bytes.Buffer
	code := runKeys(context.Background(), args, envMap(env), &out, &errOut)
	return code, out.String() + errOut.String()
}

func TestRunKeysArguments(t *testing.T) {
	kek := "k1:" + b64(bytes.Repeat([]byte{3}, 32))
	tests := []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"no command", nil, nil, "usage: control-plane keys"},
		{"unknown flag", nil, []string{"status", "-nope"}, "flag provided but not defined"},
		{"batch too small", nil, []string{"encrypt-existing", "-batch", "0"}, "-batch must be between 1 and 10000"},
		{"batch too large", nil, []string{"encrypt-existing", "-batch", "10001"}, "-batch must be between 1 and 10000"},
		{"unknown command", nil, []string{"explode"}, "usage: control-plane keys"},
		{"bad keyring", map[string]string{"CONTENT_KEK_VAULT_KEY": "k"}, []string{"status"}, "needs VAULT_ADDR"},
		{"encrypt without a KEK", nil, []string{"encrypt-existing"}, "no key-encryption key"},
		{"decrypt without a KEK", nil, []string{"decrypt-existing"}, "no key-encryption key"},
		{"new data keys without a KEK", nil, []string{"rotate", "-new-data-keys"}, "no key-encryption key"},
		{"bad MFA key", map[string]string{"MFA_ENC_KEY": "not-a-key"}, []string{"status"}, "error:"},
		{"bad database url", map[string]string{"DATABASE_URL": badDBURL}, []string{"status"}, "error: connect:"},
		{"unreachable database", map[string]string{"DATABASE_URL": offlineDBURL, "CONTENT_KEK": kek}, []string{"prune"}, "error:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out := runKeysCLI(tt.env, tt.args...)
			if code != 2 {
				t.Fatalf("code %d, want 2: %s", code, out)
			}
			if !strings.Contains(out, tt.want) {
				t.Errorf("output %q lacks %q", out, tt.want)
			}
		})
	}
}

func TestRunPolicyCheckConnectErrors(t *testing.T) {
	var out bytes.Buffer
	if code := runPolicyCheck(context.Background(), badDBURL, &out); code != 2 || !strings.Contains(out.String(), "connect:") {
		t.Errorf("bad url: %d %q", code, out.String())
	}
	out.Reset()
	if code := runPolicyCheck(context.Background(), offlineDBURL, &out); code != 2 ||
		!strings.Contains(out.String(), "read policies:") || !strings.Contains(out.String(), "bypasses row-level security") {
		t.Errorf("unreachable: %d %q", code, out.String())
	}
}

// writeTLSFiles writes a self-signed CA certificate and its key as PEM files.
func writeTLSFiles(t *testing.T) (cert, key string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "control-plane test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestGatewayTLSClient(t *testing.T) {
	cert, key := writeTLSFiles(t)
	missing := filepath.Join(t.TempDir(), "missing.pem")

	if c, err := gatewayTLSClient(envMap(nil)); c != nil || err != nil {
		t.Fatalf("unset: %v %v", c, err)
	}
	refused := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"cert alone", map[string]string{"GATEWAY_TLS_CERT_FILE": cert}, "go together"},
		{"no CA", map[string]string{"GATEWAY_TLS_CERT_FILE": cert, "GATEWAY_TLS_KEY_FILE": key}, "go together"},
		{"http gateway", map[string]string{"GATEWAY_TLS_CERT_FILE": cert, "GATEWAY_TLS_KEY_FILE": key,
			"GATEWAY_TLS_CA_FILE": cert, "GATEWAY_URL": "http://gateway:9090"}, "GATEWAY_URL=https://"},
		{"missing file", map[string]string{"GATEWAY_TLS_CERT_FILE": missing, "GATEWAY_TLS_KEY_FILE": key,
			"GATEWAY_TLS_CA_FILE": cert, "GATEWAY_URL": "https://gateway:9090"}, ""},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			c, err := gatewayTLSClient(envMap(tt.env))
			if err == nil || c != nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, %v; want an error with %q", c, err, tt.want)
			}
		})
	}
	c, err := gatewayTLSClient(envMap(map[string]string{"GATEWAY_TLS_CERT_FILE": " " + cert + " ",
		"GATEWAY_TLS_KEY_FILE": key, "GATEWAY_TLS_CA_FILE": cert, "GATEWAY_URL": "https://gateway:9090"}))
	if err != nil || c == nil {
		t.Fatalf("mutual TLS client: %v %v", c, err)
	}
	if c.Timeout != 5*time.Second {
		t.Errorf("timeout %s", c.Timeout)
	}
}

func TestLoadConfigFromEnvironment(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("DATABASE_URL", "postgres://app@db:5432/guardspec")
	t.Setenv("JWT_SECRET", "jwt-secret-value")
	t.Setenv("ADMIN_EMAIL", "admin@example.com")
	t.Setenv("ALLOWED_ORIGINS", "https://ui.example.com")
	t.Setenv("GATEWAY_URL", "  http://gateway:8080  ")
	t.Setenv("UPSTREAM_LLM_URL", "https://user:secret@llm.example.com/v1?key=abc#frag")
	t.Setenv("PUBLIC_BASE_URL", "https://guard.example.com")
	t.Setenv("UPSTREAM_ALLOW_PRIVATE", "TRUE")
	t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8")
	cfg := loadConfig()
	if cfg.ListenAddr != ":8081" || cfg.DatabaseURL != "postgres://app@db:5432/guardspec" || cfg.JWTSecret != "jwt-secret-value" ||
		cfg.AdminEmail != "admin@example.com" || cfg.AllowedOrigins != "https://ui.example.com" ||
		cfg.GatewayURL != "http://gateway:8080" || cfg.PublicBaseURL != "https://guard.example.com" || !cfg.UpstreamAllowPrivate {
		t.Fatalf("config %+v", cfg)
	}
	if cfg.UpstreamURL != "https://llm.example.com/v1" {
		t.Errorf("upstream url not redacted: %q", cfg.UpstreamURL)
	}
	if len(cfg.TrustedProxies) != 1 || cfg.trustedProxiesErr != nil {
		t.Errorf("trusted proxies %v %v", cfg.TrustedProxies, cfg.trustedProxiesErr)
	}
	t.Setenv("LISTEN_ADDR", ":9999")
	if got := loadConfig().ListenAddr; got != ":9999" {
		t.Errorf("LISTEN_ADDR: %q", got)
	}
}

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"":                                     "",
		"://bad":                               "",
		"http://llm:8000":                      "http://llm:8000",
		"https://u:p@api.example.com/v1?k=1#x": "https://api.example.com/v1",
	} {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGetenvFallback(t *testing.T) {
	t.Setenv("CP_TEST_GETENV", "")
	if got := getenv("CP_TEST_GETENV", "fallback"); got != "fallback" {
		t.Errorf("unset: %q", got)
	}
	t.Setenv("CP_TEST_GETENV", "set")
	if got := getenv("CP_TEST_GETENV", "fallback"); got != "set" {
		t.Errorf("set: %q", got)
	}
}
