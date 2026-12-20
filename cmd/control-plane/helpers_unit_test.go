// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/guard-spec/guard-spec/internal/alerts"
	"github.com/guard-spec/guard-spec/internal/alerts/channels"
	"github.com/guard-spec/guard-spec/internal/auth"
	"github.com/guard-spec/guard-spec/internal/policy"
)

func TestProviderValidate(t *testing.T) {
	good := func() providerRow {
		return providerRow{Type: "oidc", DisplayName: " Okta ", Issuer: "https://idp.example.com", ClientID: "cid",
			ClientSecretEnv: "OIDC_SECRET_OKTA", AllowedDomains: []string{" Example.COM "}}
	}
	p := good()
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	if p.DisplayName != "Okta" || p.AllowedDomains[0] != "example.com" || len(p.Scopes) != 3 {
		t.Errorf("normalized %+v", p)
	}
	g := providerRow{Type: "google", ClientID: "cid", ClientSecretEnv: "OIDC_SECRET_G", SAMLMetadata: "<x/>"}
	if err := g.validate(); err != nil || g.Issuer != googleIssuer || g.DisplayName != "Google" || g.SAMLMetadata != "" {
		t.Errorf("google defaults: %+v %v", g, err)
	}
	if g.method() != auth.MethodGoogle {
		t.Errorf("google method %q", g.method())
	}
	if p.ID = uuid.New(); p.method() != "oidc:"+p.ID.String() {
		t.Errorf("oidc method %q", p.method())
	}
	if s := (providerRow{Type: "saml", ID: p.ID}); s.method() != "saml:"+p.ID.String() {
		t.Errorf("saml method %q", s.method())
	}

	tooMany := make([]string, 101)
	for i := range tooMany {
		tooMany[i] = "example.com"
	}
	manyScopes := make([]string, 21)
	for i := range manyScopes {
		manyScopes[i] = "openid"
	}
	for _, tt := range []struct {
		name   string
		mutate func(*providerRow)
		want   string
	}{
		{"type", func(p *providerRow) { p.Type = "ldap" }, "type must be google, oidc or saml"},
		{"display name", func(p *providerRow) { p.DisplayName = strings.Repeat("d", 101) }, "display_name must be 1 to 100"},
		{"too many domains", func(p *providerRow) { p.AllowedDomains = tooMany }, "at most 100 allowed_domains"},
		{"bad domain", func(p *providerRow) { p.AllowedDomains = []string{"not a domain"} }, "is not a domain"},
		{"long issuer", func(p *providerRow) { p.Issuer = "https://x.example.com/" + strings.Repeat("a", 2048) }, "issuer is too long"},
		{"issuer with a query", func(p *providerRow) { p.Issuer = "https://idp.example.com/?a=1" }, "absolute https url"},
		{"http issuer", func(p *providerRow) { p.Issuer = "http://idp.example.com" }, "issuer must be an https url"},
		{"no client id", func(p *providerRow) { p.ClientID = "" }, "client_id is required"},
		{"secret env", func(p *providerRow) { p.ClientSecretEnv = "JWT_SECRET" }, "client_secret_env must match"},
		{"scopes without email", func(p *providerRow) { p.Scopes = []string{"openid"} }, "scopes must include openid and email"},
		{"too many scopes", func(p *providerRow) { p.Scopes = manyScopes }, "scopes must include openid and email"},
		{"bad scope", func(p *providerRow) { p.Scopes = []string{"openid", "email", "bad scope"} }, `scope "bad scope" is not valid`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := good()
			tt.mutate(&p)
			if err := p.validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}
	// A loopback issuer may use http (development and tests).
	p = good()
	p.Issuer = "http://127.0.0.1:5556/dex"
	if err := p.validate(); err != nil {
		t.Errorf("loopback http issuer: %v", err)
	}
}

func TestOIDCClaimHelpers(t *testing.T) {
	for v, want := range map[any]bool{true: true, false: false, "true": true, "yes": false, 1.0: false} {
		if got := (idClaims{EmailVerified: v}).verified(); got != want {
			t.Errorf("verified(%v) = %v", v, got)
		}
	}
	if (idClaims{}).verified() {
		t.Error("a missing email_verified counts as verified")
	}
	for email, want := range map[string]string{"ann@Example.com": "example.com", "@example.com": "", "ann@": "", "ann": ""} {
		if got := emailDomain(email); got != want {
			t.Errorf("emailDomain(%q) = %q", email, got)
		}
	}
	if got := (&errSSO{"account_exists"}).Error(); got != "sso: account_exists" {
		t.Errorf("errSSO %q", got)
	}
	if got := refuse("invalid_response", "%d assertions", 2).Error(); got != "saml: invalid_response: 2 assertions" {
		t.Errorf("errSAML %q", got)
	}
}

func TestUpstreamValidate(t *testing.T) {
	good := func() upstream {
		return upstream{Name: "main", BaseURL: "https://api.example.com/v1", Model: "gpt-x", Models: []string{" gpt-x ", "gpt-x", "gpt-y"},
			Provider: "azure_openai", APIVersion: "2024-06-01", Tags: []string{"prod"}}
	}
	u := good()
	if err := u.validate(); err != nil {
		t.Fatal(err)
	}
	if len(u.Models) != 2 || u.TimeoutMs != defaultTimeoutMs || u.Headers == nil {
		t.Errorf("normalized %+v", u)
	}
	plain := upstream{Name: "plain", BaseURL: "https://api.example.com/v1"}
	if err := plain.validate(); err != nil || plain.Provider != "openai_compatible" || plain.Tags == nil {
		t.Errorf("defaults: %+v %v", plain, err)
	}
	cap0, capOK := 0, 1000
	many := make([]string, maxUpstreamModels+1)
	for i := range many {
		many[i] = "m"
	}
	manyTags := make([]string, maxUpstreamTags+1)
	for i := range manyTags {
		manyTags[i] = "t"
	}
	for _, tt := range []struct {
		name   string
		mutate func(*upstream)
		want   string
	}{
		{"name", func(u *upstream) { u.Name = "Not Valid" }, "name must be 1-63"},
		{"base url", func(u *upstream) { u.BaseURL = "ftp://x" }, "base_url:"},
		{"long model", func(u *upstream) { u.Model = strings.Repeat("m", maxModelLen+1) }, "model must be at most"},
		{"key env", func(u *upstream) { u.APIKeyEnv = "DATABASE_URL" }, "api_key_env must match"},
		{"timeout", func(u *upstream) { u.TimeoutMs = 1 }, "timeout_ms must be between"},
		{"provider", func(u *upstream) { u.Provider = "skynet" }, "provider must be"},
		{"display name", func(u *upstream) { u.DisplayName = "bad\x00name" }, "display_name must be at most"},
		{"too many models", func(u *upstream) { u.Models = many }, "at most 100 models"},
		{"blank model", func(u *upstream) { u.Models = []string{" "} }, "models: each must be"},
		{"default not listed", func(u *upstream) { u.Model = "gpt-z" }, "default_model must be one of models"},
		{"bad header", func(u *upstream) { u.Headers = map[string]string{"Host": "x"} }, "headers:"},
		{"api version elsewhere", func(u *upstream) { u.Provider = "openai" }, "api_version is only used with provider azure_openai"},
		{"bad api version", func(u *upstream) { u.APIVersion = "2024 06" }, "api_version must be 1 to 32"},
		{"max tokens cap", func(u *upstream) { u.MaxTokensCap = &cap0 }, "max_tokens_cap must be between"},
		{"retries", func(u *upstream) { u.Retries = 4 }, "retries must be between 0 and 3"},
		{"too many tags", func(u *upstream) { u.Tags = manyTags }, "at most 20 tags"},
		{"bad tag", func(u *upstream) { u.Tags = []string{"Prod"} }, "tags must be 1 to 32"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u := good()
			u.MaxTokensCap = &capOK
			tt.mutate(&u)
			if err := u.validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}
}

func TestUpstreamPatchAndOptInt(t *testing.T) {
	var p upstreamPatch
	if err := json.Unmarshal([]byte(`{"name":"n","default_model":"m2","models":["m2"],"headers":{"X-A":"1"},
		"max_tokens_cap":512,"retries":2,"tags":["a"],"timeout_ms":5000,"enabled":false,"provider":"openai",
		"display_name":"D","api_version":"v","api_key_env":"UPSTREAM_KEY_A","base_url":"https://b"}`), &p); err != nil {
		t.Fatal(err)
	}
	u := upstream{Model: "m1", Enabled: true}
	p.apply(&u)
	if u.Name != "n" || u.Model != "m2" || len(u.Models) != 1 || u.Headers["X-A"] != "1" || u.MaxTokensCap == nil ||
		*u.MaxTokensCap != 512 || u.Retries != 2 || len(u.Tags) != 1 || u.TimeoutMs != 5000 || u.Enabled ||
		u.Provider != "openai" || u.DisplayName != "D" || u.APIVersion != "v" || u.APIKeyEnv != "UPSTREAM_KEY_A" || u.BaseURL != "https://b" {
		t.Errorf("applied %+v", u)
	}
	var cleared upstreamPatch
	if err := json.Unmarshal([]byte(`{"max_tokens_cap":null}`), &cleared); err != nil || !cleared.MaxTokensCap.Set || cleared.MaxTokensCap.Value != nil {
		t.Errorf("null cap: %+v %v", cleared.MaxTokensCap, err)
	}
	if err := json.Unmarshal([]byte(`{"max_tokens_cap":"many"}`), &cleared); err == nil || !strings.Contains(err.Error(), "whole number or null") {
		t.Errorf("a string cap: %v", err)
	}
	if got := (&upstreamInUse{}).Error(); got != "upstream is in use" {
		t.Errorf("upstreamInUse %q", got)
	}
}

func TestOrgSecurityValidateRanges(t *testing.T) {
	db := offlinePool(t)
	zero, tooLong := 0, maxKeyLifetimeDays+1
	for _, tt := range []struct {
		s    orgSecurity
		want string
	}{
		{orgSecurity{SessionLifetimeHours: 13}, "session_lifetime_hours must be between 1 and 12"},
		{orgSecurity{ContentReadRole: "king"}, "content_read_role must be"},
		{orgSecurity{ApprovalExpiryHours: maxApprovalExpiryHours + 1}, "approval_expiry_hours must be between"},
		{orgSecurity{APIKeyMaxLifetimeDays: &zero}, "api_key_max_lifetime_days must be between"},
		{orgSecurity{APIKeyMaxLifetimeDays: &tooLong}, "api_key_max_lifetime_days must be between"},
	} {
		s := tt.s
		if err := s.validate(context.Background(), db); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%+v: got %v, want %q", tt.s, err, tt.want)
		}
	}
}

func TestSIEMSinkValidate(t *testing.T) {
	org, privateOrg := uuid.New(), uuid.New()
	secretOrgs, err := alerts.ParseSecretOrgs("SIEM_SPLUNK=siem:*;SIEM_EMPTY=siem:*")
	if err != nil {
		t.Fatal(err)
	}
	r := newSIEMResolver(&alertsConfig{secretOrgs: secretOrgs, privateOrgs: alerts.PrivateOrgs{privateOrg.String(): true},
		getenv: envMap(map[string]string{"SIEM_SPLUNK": "hec-token"})})
	if v, err := r.Secret(org, "SIEM_SPLUNK"); err != nil || v != "hec-token" {
		t.Errorf("Secret: %q %v", v, err)
	}
	if _, err := r.Secret(org, "SIEM_EMPTY"); err == nil || !strings.Contains(err.Error(), "is not set") {
		t.Errorf("unset secret: %v", err)
	}
	if _, err := r.Secret(org, "JWT_SECRET"); err == nil {
		t.Error("a variable outside SIEM_* accepted")
	}
	if !r.AllowPrivate(privateOrg, true) || r.AllowPrivate(org, true) || r.AllowPrivate(privateOrg, false) {
		t.Error("AllowPrivate")
	}
	if d := newSIEMResolver(nil); d.getenv == nil {
		t.Error("the default resolver has no environment")
	}

	empty := ""
	for _, tt := range []struct {
		name string
		b    siemSinkBody
		want string
	}{
		{"no name", siemSinkBody{Name: " "}, "name must be 1 to 100"},
		{"config not a string", siemSinkBody{Name: "s", Config: map[string]any{"url": 1}}, "config.url must be a string"},
		{"severity", siemSinkBody{Name: "s", MinSeverity: "loud"}, "min_severity must be"},
		{"event type", siemSinkBody{Name: "s", EventTypes: []string{"a b"}}, "event_types holds types"},
		{"secret", siemSinkBody{Name: "s", SecretEnv: strPtr("WEBHOOK_SECRET_X")}, "secret_env"},
		{"private", siemSinkBody{Name: "s", AllowPrivate: true}, "allow_private needs this organization"},
	} {
		b := tt.b
		if err := b.validate(org, r); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.want)
		}
	}
	b := siemSinkBody{Name: " s ", Kind: "nope", SecretEnv: &empty}
	err = b.validate(org, r)
	if err == nil || b.Name != "s" || b.SecretEnv != nil || b.MinSeverity != "info" || b.Config == nil {
		t.Errorf("defaults before the sink check: %+v %v", b, err)
	}
	if nullList(nil) != nil || nullList([]string{}) != nil || len(nullList([]string{"a"})) != 1 {
		t.Error("nullList")
	}
}

func TestFetchReadyzErrors(t *testing.T) {
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/teapot/readyz":
			w.WriteHeader(http.StatusTeapot)
		case "/garbage/readyz":
			_, _ = io.WriteString(w, "<html>")
		case "/degraded/readyz":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"version":"0.9.0","detector":{"layers":["l1"]}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer gw.Close()
	ctx := context.Background()
	for base, want := range map[string]string{
		"ftp://gateway":         "not a valid http(s) URL",
		"http://":               "not a valid http(s) URL",
		gw.URL + "/teapot":      "answered 418",
		gw.URL + "/garbage":     "unreadable answer",
		"http://127.0.0.1:1/gw": "gateway unreachable",
	} {
		if _, err := fetchReadyz(ctx, gw.Client(), base); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("fetchReadyz(%q) = %v, want %q", base, err, want)
		}
	}
	st, err := fetchReadyz(ctx, gw.Client(), gw.URL+"/degraded/")
	if err != nil || st.Version != "0.9.0" {
		t.Errorf("a 503 still carries the status: %+v %v", st, err)
	}

	models := func(s *appSettings) map[string]any {
		app := fiber.New()
		app.Get("/m", getGatewayModels(s))
		_, out, _ := call(t, app, "GET", "/m", "")
		return out
	}
	if out := models(&appSettings{}); out["configured"] != false || out["installed"] == nil {
		t.Errorf("no GATEWAY_URL: %v", out)
	}
	if out := models(&appSettings{gatewayURL: gw.URL + "/teapot", gatewayClient: gw.Client()}); out["reachable"] != false ||
		!strings.Contains(out["error"].(string), "418") {
		t.Errorf("gateway error: %v", out)
	}
	if out := models(&appSettings{gatewayURL: gw.URL + "/degraded", gatewayClient: gw.Client()}); out["reachable"] != true ||
		!strings.Contains(out["error"].(string), "does not report its models") {
		t.Errorf("older gateway: %v", out)
	}
	if c := gatewayStatusClient(&appSettings{}); c.Timeout != gatewayStatusTimeout || c.CheckRedirect == nil {
		t.Errorf("default status client %+v", c)
	}
}

func TestSmallHelpers(t *testing.T) {
	if got := canonicalJSON(json.RawMessage(`{"b":1, "a":[1, 2]}`)); got != `{"a":[1,2],"b":1}` {
		t.Errorf("canonicalJSON %q", got)
	}
	if got := canonicalJSON(json.RawMessage(`{not json`)); got != `{not json` {
		t.Errorf("canonicalJSON of invalid JSON %q", got)
	}
	target := "policy p"
	if (approvalRequest{}).target() != "" || (approvalRequest{Target: &target}).target() != target {
		t.Error("approvalRequest.target")
	}
	if got := (&approvalVoid{"gone"}).Error(); got != "gone" {
		t.Errorf("approvalVoid %q", got)
	}
	if got := (&configInvalid{}).Error(); got != "invalid config" {
		t.Errorf("configInvalid %q", got)
	}
	for in, want := range map[string]string{"ABCD-EFGH": "abcd-efgh", "abcd efgh": "abcd-efgh", "abcd": "", "abcd-efg0": ""} {
		if got := normalizeRecoveryCode(in); got != want {
			t.Errorf("normalizeRecoveryCode(%q) = %q, want %q", in, got, want)
		}
	}
	if got := truncateRunes("Việt Nam", 4); got != "Việt" {
		t.Errorf("truncateRunes %q", got)
	}
	if got := truncateRunes("ok", 4); got != "ok" {
		t.Errorf("truncateRunes short %q", got)
	}
	five := 5
	if ptrOr(&five, 1) != 5 || ptrOr[int](nil, 1) != 1 {
		t.Error("ptrOr")
	}
	pid, other := uuid.New(), uuid.New()
	s := storedConfig{projects: []storedProject{{ID: pid, Slug: "web"}}}
	if got := s.projectSlug(&pid); got == nil || *got != "web" {
		t.Errorf("projectSlug %v", got)
	}
	if s.projectSlug(&other) != nil || s.projectSlug(nil) != nil {
		t.Error("projectSlug of an unknown project")
	}
}

func TestActivityAnswer(t *testing.T) {
	app := fiber.New()
	app.Get("/:case", func(c *fiber.Ctx) error {
		switch c.Params("case") {
		case "page":
			return activityAnswer(c, nil, errBadLimit)
		case "fail":
			return activityAnswer(c, nil, errors.New("boom"))
		}
		return activityAnswer(c, fiber.Map{"items": []string{}}, nil)
	})
	for path, want := range map[string]int{"/page": 400, "/fail": 500, "/ok": 200} {
		if status, _, _ := call(t, app, "GET", path, ""); status != want {
			t.Errorf("%s: %d, want %d", path, status, want)
		}
	}
}

func TestKeysetText(t *testing.T) {
	ks := keyset{sort: "g.name", id: "g.id", textSort: true}
	if cond, args, err := ks.where(pageReq{}, []any{1}); err != nil || cond != "" || len(args) != 1 {
		t.Errorf("no cursor: %q %v %v", cond, args, err)
	}
	id := uuid.NewString()
	cur := stringCursor("Security", id)
	cond, args, err := ks.where(pageReq{After: &cur}, []any{"org"})
	if err != nil || cond != " AND (g.name, g.id) > ($2, $3::uuid)" || len(args) != 3 || args[1] != "Security" || args[2] != id {
		t.Errorf("text cursor: %q %v %v", cond, args, err)
	}
	now := time.Now()
	tc := timeCursor(now, id)
	if _, _, err := ks.where(pageReq{After: &tc}, nil); !errors.Is(err, errBadCursor) {
		t.Errorf("a time cursor on a text sort: %v", err)
	}
	bad := stringCursor("x", "not-a-uuid")
	if _, _, err := ks.where(pageReq{After: &bad}, nil); !errors.Is(err, errBadCursor) {
		t.Errorf("a cursor with a bad id: %v", err)
	}
	textIDs := keyset{sort: "name", id: "slug", textSort: true, idType: "text", desc: true}
	if cond, _, err := textIDs.where(pageReq{After: &bad}, nil); err != nil || !strings.Contains(cond, "< ($1, $2::text)") {
		t.Errorf("text ids: %q %v", cond, err)
	}
}

// The webhook checks the secret header and the size, and ignores updates it
// cannot read or that carry no code.
func TestTelegramWebhookWithoutDatabase(t *testing.T) {
	rt := unitAlertsRuntime(t, alertsConfig{telegramToken: "1:tok", telegramSecret: "hook-secret"})
	app := fiber.New()
	app.Post("/hook", rt.telegramWebhook)
	send := func(secret, body string) int {
		req := httptest.NewRequest("POST", "/hook", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if secret != "" {
			req.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
		}
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if c := send("wrong", `{}`); c != 401 {
		t.Errorf("wrong secret: %d", c)
	}
	if c := send("hook-secret", `{"x":"`+strings.Repeat("a", 65<<10)+`"}`); c != 413 {
		t.Errorf("too large: %d", c)
	}
	if c := send("hook-secret", `not json`); c != 200 {
		t.Errorf("unreadable update: %d", c)
	}
	if c := send("hook-secret", `{"update_id":1,"message":{"text":"hello","chat":{"id":1,"type":"private"}}}`); c != 200 {
		t.Errorf("update without a code: %d", c)
	}
}

// With SMTP configured, the personal email link checks the address first.
func TestEmailLinkValidation(t *testing.T) {
	rt := unitAlertsRuntime(t, alertsConfig{smtp: channels.SMTPConfig{URL: "smtp://127.0.0.1:1", From: "a@example.com"}})
	app := directApp(uuid.New(), uuid.New(), func(app *fiber.App) {
		app.Put("/email", rt.emailLink)
		app.Post("/channels/:id/email-confirmations", rt.resendConfirmations)
	})
	runCases(t, app, []reqCase{
		{"unknown field", "PUT", "/email", `{"email":"a@example.com"}`, 400, "invalid body"},
		{"display name", "PUT", "/email", `{"address":"Ann <a@example.com>"}`, 400, "address must be an email address"},
		{"not an address", "PUT", "/email", `{"address":"nope"}`, 400, "address must be an email address"},
		{"resend, bad channel id", "POST", "/channels/nope/email-confirmations", "", 404, "not found"},
	})
}

func TestBootstrapAndMFAKeyChecks(t *testing.T) {
	db := offlinePool(t)
	ctx := context.Background()
	if err := bootstrapAdmin(ctx, db, "  ", "secret-password-123"); err != nil {
		t.Errorf("no email: %v", err)
	}
	if err := bootstrapAdmin(ctx, db, "admin@example.com", ""); err != nil {
		t.Errorf("no password: %v", err)
	}
	if err := bootstrapAdmin(ctx, db, "admin@example.com", "secret-password-123"); err == nil {
		t.Error("bootstrap without a database succeeded")
	}
	box, err := auth.NewSecretBox("aW50ZWdyYXRpb24tdGVzdC1tZmEta2V5LTMyYnl0ZXM=")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkMFAKey(ctx, db, box); err != nil {
		t.Errorf("with a key nothing is read: %v", err)
	}
	if err := checkMFAKey(ctx, db, nil); err == nil {
		t.Error("checkMFAKey without a database succeeded")
	}
}

func TestConfigCheckProxiesAndAllowPrivate(t *testing.T) {
	base := appConfig{DatabaseURL: "postgres://app:pw@db/guardspec", JWTSecret: strings.Repeat("k", 40)}
	bad := base
	bad.trustedProxiesErr = errors.New("TRUSTED_PROXIES: bad")
	if err := bad.check(); err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXIES") {
		t.Errorf("trusted proxies: %v", err)
	}
	t.Setenv("UPSTREAM_ALLOW_PRIVATE", "sometimes")
	if err := base.check(); err == nil || !strings.Contains(err.Error(), "UPSTREAM_ALLOW_PRIVATE must be true or false") {
		t.Errorf("allow private: %v", err)
	}
}

// The app answers /health and, with ALLOWED_ORIGINS, CORS preflights.
func TestAppHealthAndCORS(t *testing.T) {
	db := offlinePool(t)
	eng, err := policy.New()
	if err != nil {
		t.Fatal(err)
	}
	app := newApp(db, unitSecret, eng, "https://ui.example.com", func(s *appSettings) { s.noAlertEvents = true })
	if status, _, body := get(t, app, "GET", "/health", "", ""); status != 200 || !strings.Contains(body, `"ok"`) {
		t.Errorf("health: %d %s", status, body)
	}
	req := httptest.NewRequest("OPTIONS", "/health", nil)
	req.Header.Set("Origin", "https://ui.example.com")
	req.Header.Set("Access-Control-Request-Method", "GET")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("Access-Control-Allow-Origin") != "https://ui.example.com" {
		t.Errorf("CORS: %d %v", resp.StatusCode, resp.Header)
	}
}

// control-plane --version prints the version and returns.
func TestMainVersionFlag(t *testing.T) {
	oldArgs, oldLogger, oldStdout := os.Args, slog.Default(), os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { os.Args, os.Stdout = oldArgs, oldStdout; slog.SetDefault(oldLogger) }()
	os.Args, os.Stdout = []string{"control-plane", "--version"}, w
	main()
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if !strings.HasPrefix(string(out), "control-plane ") {
		t.Errorf("version output %q", out)
	}
}

// document writes the stored state as the config file.
func TestStoredConfigDocument(t *testing.T) {
	main, alt, pid := uuid.New(), uuid.New(), uuid.New()
	cond, err := policy.ParseCondition(`scores.l2 > 0.8`)
	if err != nil {
		t.Fatal(err)
	}
	s := storedConfig{
		orgDefault: &main,
		upstreams: []upstream{
			{ID: main, Name: "main", BaseURL: "https://api.example.com/v1", TimeoutMs: defaultTimeoutMs, Enabled: true},
			{ID: alt, Name: "alt", BaseURL: "https://alt.example.com/v1", TimeoutMs: 9000, Enabled: false},
		},
		projects: []storedProject{{ID: pid, Slug: "web", DefaultUpstream: &alt}, {ID: uuid.New(), Slug: "plain"}},
		policies: []configPolicyRow{{Name: "guard", ProjectID: &pid, Enabled: true, LogOnly: true,
			Rules: []policy.Rule{{Name: "l2", Condition: cond, Action: policy.ActionBlock}}}},
	}
	doc, err := s.document()
	if err != nil {
		t.Fatal(err)
	}
	if doc.DefaultUpstream == nil || *doc.DefaultUpstream != "main" || len(doc.Upstreams) != 2 || doc.ProjectDefaults["web"] != "alt" ||
		len(doc.ProjectDefaults) != 1 {
		t.Fatalf("document %+v", doc)
	}
	if doc.Upstreams[0].TimeoutMs != 0 || doc.Upstreams[0].Enabled != nil || doc.Upstreams[1].TimeoutMs != 9000 ||
		doc.Upstreams[1].Enabled == nil || *doc.Upstreams[1].Enabled {
		t.Errorf("upstreams %+v", doc.Upstreams)
	}
	p := doc.Policies[0]
	if p.Project == nil || *p.Project != "web" || p.LogOnly == nil || !*p.LogOnly || len(p.Rules) != 1 ||
		p.Rules[0].When != "scores.l2 > 0.8" || p.Rules[0].Action != "block" {
		t.Errorf("policy %+v", p)
	}
	s.policies[0].Rules[0].Condition = json.RawMessage(`{"not":"a tree"}`)
	if _, err := s.document(); err == nil || !strings.Contains(err.Error(), "cannot be written as text") {
		t.Errorf("an unreadable condition: %v", err)
	}
}

// PUT /config refuses an oversized or invalid file before the database.
func TestPutConfigRefusals(t *testing.T) {
	db := offlinePool(t)
	eng, err := policy.New()
	if err != nil {
		t.Fatal(err)
	}
	app := directApp(uuid.New(), uuid.New(), func(app *fiber.App) {
		app.Put("/config", putConfig(db, eng, &appSettings{}))
	})
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"too large", strings.Repeat("#", maxConfigBytes+1), 413},
		{"not YAML", "version: [", 422},
		{"invalid", "version: 1\nupstreams:\n  - name: Bad Name\n    base_url: ftp://x\npolicies: []\n", 422},
	} {
		req := httptest.NewRequest("PUT", "/config", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "text/yaml")
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("%s: %d %s, want %d", tc.name, resp.StatusCode, data, tc.status)
		}
		if tc.status == 422 && !strings.Contains(string(data), `"errors"`) {
			t.Errorf("%s: no errors list: %s", tc.name, data)
		}
	}
}

func TestSAMLMetadataRefusals(t *testing.T) {
	const md = `urn:oasis:names:tc:SAML:2.0:metadata`
	redirect := `<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>`
	for _, tt := range []struct {
		name, xml, want string
	}{
		{"too large", strings.Repeat(" ", 10) + "<x>" + strings.Repeat("a", 262145) + "</x>", "too large"},
		{"set without an IdP", `<EntitiesDescriptor xmlns="` + md + `"><EntityDescriptor entityID="x"></EntityDescriptor></EntitiesDescriptor>`,
			"has no IDPSSODescriptor"},
		{"no entity id", `<EntityDescriptor xmlns="` + md + `"><IDPSSODescriptor>` + redirect + `</IDPSSODescriptor></EntityDescriptor>`,
			"entityID is missing"},
		{"certificate not base64", `<EntityDescriptor xmlns="` + md + `" entityID="https://idp.example.com"><IDPSSODescriptor>` +
			`<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>!!!</X509Certificate></X509Data></KeyInfo></KeyDescriptor>` +
			redirect + `</IDPSSODescriptor></EntityDescriptor>`, "not base64"},
	} {
		p := providerRow{Type: "saml", DisplayName: "IdP", SAMLMetadata: tt.xml}
		if err := p.validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestInstanceInputLimitsFallbacks(t *testing.T) {
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old/readyz":
			_, _ = io.WriteString(w, `{"version":"0.6.0"}`)
		case "/new/readyz":
			_, _ = io.WriteString(w, `{"input":{"max_scan_tokens":4096,"pdf_extract":true,"unscanned_parts":"block","readable_file_types":["pdf"]}}`)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer gw.Close()
	ctx := context.Background()
	for _, tt := range []struct {
		name string
		s    *appSettings
		want string
	}{
		{"no settings", nil, "GATEWAY_URL is not set"},
		{"unreachable", &appSettings{gatewayURL: gw.URL + "/down"}, "answered 502"},
		{"older gateway", &appSettings{gatewayURL: gw.URL + "/old"}, "does not report its input limits"},
	} {
		got := instanceInputLimits(ctx, tt.s, gw.Client())
		if got.Source != "default" || got.Error == nil || !strings.Contains(*got.Error, tt.want) || len(got.ReadableFileTypes) == 0 {
			t.Errorf("%s: %+v", tt.name, got)
		}
	}
	got := instanceInputLimits(ctx, &appSettings{gatewayURL: gw.URL + "/new"}, gw.Client())
	if got.Source != "gateway" || got.Error != nil || got.MaxScanTokens == nil || *got.MaxScanTokens != 4096 ||
		got.PDFExtract == nil || !*got.PDFExtract || len(got.ReadableFileTypes) != 1 {
		t.Errorf("gateway limits %+v", got)
	}
}

func TestMoreRefusals(t *testing.T) {
	// A report range with a bad end.
	if _, _, _, err := reportRange("", "2026-01-01T00:00:00Z", "yesterday", time.Now()); err == nil ||
		!strings.Contains(err.Error(), "to must be an RFC 3339 time") {
		t.Errorf("reportRange: %v", err)
	}
	// A text cursor where a time is expected.
	cur := stringCursor("x", uuid.NewString())
	if _, _, _, err := (pageReq{After: &cur}).afterTime(); !errors.Is(err, errBadCursor) {
		t.Errorf("afterTime of a text cursor: %v", err)
	}
	// A UI file of an unknown type is sniffed.
	app := offlineApp(t, withUI(fstest.MapFS{
		"index.html": {Data: []byte("<html>")},
		"blob.zzz":   {Data: []byte("\x89PNG\r\n\x1a\n0000")},
	}))
	if status, h, _ := get(t, app, "GET", "/ui/blob.zzz", "", ""); status != 200 || h.Get("Content-Type") != "image/png" {
		t.Errorf("sniffed type: %d %q", status, h.Get("Content-Type"))
	}

	// Alerts: too many group members, an unreadable quiet_hours on create.
	rt := unitAlertsRuntime(t, alertsConfig{})
	direct := directApp(uuid.New(), uuid.New(), func(app *fiber.App) {
		app.Put("/user-groups/:id/members", rt.putGroupMembers)
		app.Post("/alert-rules", rt.createRule)
	})
	ids := make([]string, 1001)
	for i := range ids {
		ids[i] = `"` + uuid.NewString() + `"`
	}
	runCases(t, direct, []reqCase{
		{"too many members", "PUT", "/user-groups/" + uuid.NewString() + "/members", `{"user_ids":[` + strings.Join(ids, ",") + `]}`, 400, "at most 1000 members"},
		{"bad quiet hours", "POST", "/alert-rules", `{"name":"r","event_types":["upstream.error"],"quiet_hours":{"tz":"UTC","x":1}}`, 400, "quiet_hours"},
	})

	// A runtime without a configuration reads the environment, and logs a bad one.
	db := offlinePool(t)
	bad := newAlertsRuntime(db, &appSettings{noAlertEvents: true, getenv: envMap(map[string]string{"ALERTS_EMAIL_DAILY_CAP": "x", "ALERTS_LANG": "vi"})}, nil)
	if bad.cfg.lang != "vi" || bad.cfg.emailDailyCap != alerts.DefaultEmailDailyCap {
		t.Errorf("config from the environment %+v", bad.cfg)
	}
}
