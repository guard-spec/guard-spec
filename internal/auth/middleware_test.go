// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type fakeLookup struct {
	sess Session
	err  error
	got  uuid.UUID
}

func (f *fakeLookup) Lookup(_ context.Context, sid uuid.UUID) (Session, error) {
	f.got = sid
	return f.sess, f.err
}

func doJSON(t *testing.T, app *fiber.App, req *http.Request) (int, map[string]any) {
	t.Helper()
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if len(body) > 0 {
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatalf("body %q: %v", body, err)
		}
	}
	return resp.StatusCode, m
}

func TestRequired(t *testing.T) {
	secret := []byte("secret")
	user, sid := uuid.New(), uuid.New()
	token, err := IssueSessionToken(secret, user, sid, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	created := time.Now().Add(-time.Minute).Truncate(time.Second)

	cases := []struct {
		name   string
		header string
		lookup *fakeLookup
		status int
		error  string
		code   string
	}{
		{"no header", "", &fakeLookup{}, 401, "authentication required", ""},
		{"basic auth", "Basic abc", &fakeLookup{}, 401, "authentication required", ""},
		{"bare prefix", "Bearer ", &fakeLookup{}, 401, "authentication required", ""},
		{"bad token", "Bearer nope", &fakeLookup{}, 401, "invalid token", ""},
		{"revoked", "Bearer " + token, &fakeLookup{err: ErrNoSession}, 401, "session expired or revoked", "session_revoked"},
		{"other user's session", "Bearer " + token, &fakeLookup{sess: Session{ID: sid, UserID: uuid.New()}}, 401, "session expired or revoked", "session_revoked"},
		{"store down", "Bearer " + token, &fakeLookup{err: errors.New("db down")}, 500, "internal error", ""},
		{"ok", "Bearer " + token, &fakeLookup{sess: Session{ID: sid, UserID: user, Method: MethodPassword, CreatedAt: created}}, 200, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			app := fiber.New()
			app.Get("/", Required(secret, c.lookup), func(ctx *fiber.Ctx) error {
				s, ok := CurrentSession(ctx)
				return ctx.JSON(fiber.Map{"user": UserID(ctx).String(), "sid": s.ID.String(), "ok": ok, "method": s.Method})
			})
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if c.header != "" {
				req.Header.Set("Authorization", c.header)
			}
			status, body := doJSON(t, app, req)
			if status != c.status {
				t.Fatalf("status %d, want %d (%v)", status, c.status, body)
			}
			if c.status == 200 {
				if body["user"] != user.String() || body["sid"] != sid.String() || body["ok"] != true || body["method"] != MethodPassword {
					t.Errorf("handler saw %v", body)
				}
				if c.lookup.got != sid {
					t.Errorf("looked up %v, want %v", c.lookup.got, sid)
				}
				return
			}
			if body["error"] != c.error {
				t.Errorf("error = %v, want %q", body["error"], c.error)
			}
			if c.code != "" && body["code"] != c.code {
				t.Errorf("code = %v, want %q", body["code"], c.code)
			}
		})
	}
}

func TestContextHelpersWithoutLocals(t *testing.T) {
	app := fiber.New()
	app.Get("/", func(c *fiber.Ctx) error {
		_, ok := CurrentSession(c)
		return c.JSON(fiber.Map{
			"user": UserID(c).String(), "session": ok, "role": string(CallerRole(c)), "bearer": BearerToken(c),
		})
	})
	app.Get("/role", func(c *fiber.Ctx) error {
		c.Locals("org_role", RoleAdmin)
		return c.SendString(string(CallerRole(c)))
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer tok.en")
	_, body := doJSON(t, app, req)
	if body["user"] != uuid.Nil.String() || body["session"] != false || body["role"] != "" || body["bearer"] != "tok.en" {
		t.Errorf("helpers = %v", body)
	}
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/role", nil))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "admin" {
		t.Errorf("CallerRole = %q", b)
	}
}

func TestDeny(t *testing.T) {
	app := fiber.New()
	app.Get("/", func(c *fiber.Ctx) error { return Deny(c, 403, "mfa_required", "need 2FA") })
	status, body := doJSON(t, app, httptest.NewRequest(http.MethodGet, "/", nil))
	if status != 403 || body["code"] != "mfa_required" || body["error"] != "need 2FA" {
		t.Errorf("Deny: %d %v", status, body)
	}
}

func TestParseRole(t *testing.T) {
	for _, r := range Roles {
		if got, ok := ParseRole(string(r)); !ok || got != r {
			t.Errorf("ParseRole(%q) = %q, %v", r, got, ok)
		}
	}
	for _, s := range []string{"", "root", "Owner"} {
		if _, ok := ParseRole(s); ok {
			t.Errorf("ParseRole(%q) accepted", s)
		}
	}
}

func TestIsSSOMethod(t *testing.T) {
	for m, want := range map[string]bool{MethodGoogle: true, "oidc:abc": true, "saml:x": true, MethodPassword: false, "": false} {
		if IsSSOMethod(m) != want {
			t.Errorf("IsSSOMethod(%q) != %v", m, want)
		}
	}
}

func TestParseMFATokenRejects(t *testing.T) {
	secret := []byte("secret")
	mk := func(sub, id, purpose string) string {
		raw, err := sign(secret, claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject: sub, ID: id, Audience: jwt.ClaimStrings{audMFA},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			},
			Purpose: purpose,
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	u, j := uuid.NewString(), uuid.NewString()
	cases := map[string]struct{ raw, msg string }{
		"bad subject": {mk("x", j, PurposeVerify), ""},
		"no id":       {mk(u, "", PurposeVerify), "mfa token has no id"},
		"no purpose":  {mk(u, j, ""), "mfa token has no purpose"},
		"bad purpose": {mk(u, j, "login"), "mfa token has no purpose"},
	}
	for name, c := range cases {
		_, _, _, err := ParseMFAToken(secret, c.raw)
		if err == nil || (c.msg != "" && err.Error() != c.msg) {
			t.Errorf("%s: err = %v, want %q", name, err, c.msg)
		}
	}
	if gotU, gotJ, p, err := ParseMFAToken(secret, mk(u, j, PurposeVerify)); err != nil || gotU.String() != u || gotJ.String() != j || p != PurposeVerify {
		t.Errorf("valid: %v %v %q %v", gotU, gotJ, p, err)
	}
}

func TestTOTPBadSecret(t *testing.T) {
	if _, err := TOTPCode("not base32!", 1); err == nil || !strings.Contains(err.Error(), "totp secret") {
		t.Errorf("TOTPCode: %v", err)
	}
	if _, ok := MatchTOTP("not base32!", "123456", time.Now()); ok {
		t.Error("MatchTOTP matched with a bad secret")
	}
	s, err := NewTOTPSecret()
	if err != nil || len(s) != 32 {
		t.Fatalf("NewTOTPSecret = %q, %v", s, err)
	}
	// Lower case and padding are accepted.
	a, _ := TOTPCode(s, 42)
	b, err := TOTPCode(strings.ToLower(s)+"==", 42)
	if err != nil || a != b {
		t.Errorf("case/padding: %q vs %q, %v", a, b, err)
	}
}

func TestSecretBoxShortCiphertext(t *testing.T) {
	box, err := NewSecretBox("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE") // raw base64 of 32 bytes
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := box.OpenKey([]byte("short"), nil); err == nil || err.Error() != "ciphertext too short" {
		t.Errorf("short: %v", err)
	}
}

// deadPool is a pool whose connections fail at once: nothing listens on
// port 1, so every query returns a connection error without a database.
func deadPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://u:p@127.0.0.1:1/db?connect_timeout=2&sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestRequireRoleWithoutDatabase(t *testing.T) {
	app := fiber.New()
	app.Get("/orgs/:orgId", RequireRole(deadPool(t), RoleViewer), func(c *fiber.Ctx) error { return c.SendString("reached") })

	status, body := doJSON(t, app, httptest.NewRequest(http.MethodGet, "/orgs/not-a-uuid", nil))
	if status != 400 || body["error"] != "invalid org id" {
		t.Errorf("bad org id: %d %v", status, body)
	}
	status, body = doJSON(t, app, httptest.NewRequest(http.MethodGet, "/orgs/"+uuid.NewString(), nil))
	if status != 500 || body["error"] != "internal error" {
		t.Errorf("database down: %d %v", status, body)
	}
}

func TestAllowedOrgsWithoutDatabase(t *testing.T) {
	if orgs, err := AllowedOrgs(context.Background(), deadPool(t), Session{UserID: uuid.New()}, time.Now()); err == nil || orgs != nil {
		t.Errorf("AllowedOrgs = %v, %v", orgs, err)
	}
}

func TestSessionsCache(t *testing.T) {
	ctx := context.Background()
	s := NewSessions(deadPool(t))
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }

	userA, userB := uuid.New(), uuid.New()
	a1, a2, b1 := uuid.New(), uuid.New(), uuid.New()
	put := func(id, user uuid.UUID, fetched time.Time, expires time.Time) {
		s.cache[id] = cachedSession{s: Session{ID: id, UserID: user, ExpiresAt: expires}, fetched: fetched}
	}
	later := now.Add(time.Hour)
	put(a1, userA, now, later)
	put(a2, userA, now, later)
	put(b1, userB, now, later)

	// A fresh cache entry is served without the database.
	got, err := s.Lookup(ctx, a1)
	if err != nil || got.ID != a1 || got.UserID != userA {
		t.Fatalf("cached lookup: %+v, %v", got, err)
	}

	// A stale entry, or a cached session past its expiry, goes to the
	// database, which is down here.
	put(a1, userA, now.Add(-sessionCacheTTL), later)
	if _, err := s.Lookup(ctx, a1); err == nil || errors.Is(err, ErrNoSession) {
		t.Errorf("stale entry: err = %v, want a database error", err)
	}
	put(a1, userA, now, now)
	if _, err := s.Lookup(ctx, a1); err == nil {
		t.Error("expired session served from the cache")
	}

	// Revoke drops the session from the cache even when the update fails.
	if ok, err := s.Revoke(ctx, userA, a1); ok || err == nil {
		t.Errorf("Revoke = %v, %v", ok, err)
	}
	if _, ok := s.cache[a1]; ok {
		t.Error("revoked session still cached")
	}

	// RevokeAll keeps the named session and other users' sessions.
	a3 := uuid.New()
	put(a3, userA, now, later)
	if n, err := s.RevokeAll(ctx, userA, a2); n != 0 || err == nil {
		t.Errorf("RevokeAll = %d, %v", n, err)
	}
	if _, ok := s.cache[a3]; ok {
		t.Error("RevokeAll left a3 cached")
	}
	if _, ok := s.cache[a2]; !ok {
		t.Error("RevokeAll dropped the kept session")
	}
	if _, ok := s.cache[b1]; !ok {
		t.Error("RevokeAll dropped another user's session")
	}

	// Forget drops every session of a user.
	s.Forget(userA)
	if _, ok := s.cache[a2]; ok {
		t.Error("Forget left a2 cached")
	}
	if _, ok := s.cache[b1]; !ok {
		t.Error("Forget dropped another user's session")
	}

	// Create needs the database.
	if _, err := s.Create(ctx, NewSession{UserID: userA, Method: MethodPassword, UserAgent: strings.Repeat("a", 600)}); err == nil {
		t.Error("Create without a database succeeded")
	}
}

func TestTruncate(t *testing.T) {
	if truncate("abcdef", 3) != "abc" || truncate("ab", 3) != "ab" || truncate("", 0) != "" {
		t.Error("truncate")
	}
}
