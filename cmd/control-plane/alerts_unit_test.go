// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/guard-spec/guard-spec/internal/alerts"
	"github.com/guard-spec/guard-spec/internal/alerts/channels"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// unitAlertsRuntime builds an alerts runtime on a pool that never connects.
func unitAlertsRuntime(t *testing.T, cfg alertsConfig) *alertsRuntime {
	t.Helper()
	db, err := pgxpool.New(context.Background(), offlineDBURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if cfg.getenv == nil {
		cfg.getenv = func(string) string { return "" }
	}
	return newAlertsRuntime(db, &appSettings{alertsCfg: &cfg, noAlertEvents: true, publicURL: "https://guard.example.com"}, nil)
}

func strPtr(s string) *string { return &s }

func TestValidateChannel(t *testing.T) {
	org, privateOrg := uuid.New(), uuid.New()
	secretOrgs, err := alerts.ParseSecretOrgs("TELEGRAM_BOT_TOKEN_OPS=telegram:*;SLACK_OPS=slack:*;TEAMS_OPS=teams:*;" +
		"PAGERDUTY_OPS=pagerduty:*;OPSGENIE_OPS=opsgenie:*;WEBHOOK_SECRET_OPS=webhook:*;A2A_OPS=a2a:*")
	if err != nil {
		t.Fatal(err)
	}
	cfg := alertsConfig{secretOrgs: secretOrgs, privateOrgs: alerts.PrivateOrgs{privateOrg.String(): true}}
	withBot := unitAlertsRuntime(t, func() alertsConfig { c := cfg; c.telegramToken = "1:abc"; return c }())
	noBot := unitAlertsRuntime(t, cfg)

	long := strings.Repeat("x", 4100)
	tests := []struct {
		name   string
		rt     *alertsRuntime
		org    uuid.UUID
		ch     alerts.ChannelRow
		prev   *alerts.ChannelRow
		want   string // "" accepts
		config map[string]any
	}{
		{name: "empty name", ch: alerts.ChannelRow{Name: "  ", Kind: "webhook"}, want: "name is required"},
		{name: "long name", ch: alerts.ChannelRow{Name: strings.Repeat("n", 101), Kind: "webhook"}, want: "name is required"},
		{name: "unknown kind", ch: alerts.ChannelRow{Name: "x", Kind: "fax"}, want: "kind must be one of"},
		{name: "unknown key", ch: alerts.ChannelRow{Name: "x", Kind: "teams", Config: map[string]any{"url": "x"}},
			want: "config.url is not a setting of teams channels"},
		{name: "too large", ch: alerts.ChannelRow{Name: "x", Kind: "webhook", Config: map[string]any{"url": long}},
			want: "config is too large"},
		{name: "allow_private not a bool", ch: alerts.ChannelRow{Name: "x", Kind: "webhook", Config: map[string]any{"allow_private": "yes"}},
			want: "allow_private must be true or false"},
		{name: "secret of another kind", ch: alerts.ChannelRow{Name: "x", Kind: "teams", SecretEnv: strPtr("SLACK_OPS")},
			want: "secret_env of a teams channel"},
		{name: "private not allowed", ch: alerts.ChannelRow{Name: "x", Kind: "webhook",
			Config: map[string]any{"url": "http://10.0.0.1/h", "allow_private": true}, SecretEnv: strPtr("WEBHOOK_SECRET_OPS")},
			want: "allow_private is not allowed for this organization"},
		{name: "private allowed", org: privateOrg, ch: alerts.ChannelRow{Name: "x", Kind: "webhook",
			Config: map[string]any{"url": "http://10.0.0.1/h", "allow_private": true}, SecretEnv: strPtr("WEBHOOK_SECRET_OPS")}},

		// Telegram.
		{name: "telegram chat_id not a string", ch: alerts.ChannelRow{Name: "x", Kind: "telegram", Config: map[string]any{"chat_id": 5}},
			want: "config.chat_id must be a string"},
		{name: "telegram own bot, bad chat", ch: alerts.ChannelRow{Name: "x", Kind: "telegram",
			Config: map[string]any{"chat_id": "not a chat"}, SecretEnv: strPtr("TELEGRAM_BOT_TOKEN_OPS")}, want: "Telegram chat id"},
		{name: "telegram own bot", ch: alerts.ChannelRow{Name: "x", Kind: "telegram",
			Config: map[string]any{"chat_id": "-1001234567890"}, SecretEnv: strPtr("TELEGRAM_BOT_TOKEN_OPS")}},
		{name: "telegram instance bot not configured", rt: noBot, ch: alerts.ChannelRow{Name: "x", Kind: "telegram"},
			want: "unless the instance sets TELEGRAM_BOT_TOKEN"},
		{name: "telegram instance bot", ch: alerts.ChannelRow{Name: "x", Kind: "telegram"}},
		{name: "telegram instance bot keeps its verified chat", ch: alerts.ChannelRow{Name: "x", Kind: "telegram",
			Config: map[string]any{"chat_id": "-100555"}},
			prev: &alerts.ChannelRow{Kind: "telegram", Config: map[string]any{"chat_id": "-100555"}}},
		{name: "telegram instance bot cannot choose its chat", ch: alerts.ChannelRow{Name: "x", Kind: "telegram",
			Config: map[string]any{"chat_id": "-100777"}},
			prev: &alerts.ChannelRow{Kind: "telegram", Config: map[string]any{"chat_id": "-100555"}},
			want: "set by sending the /link code"},

		// Slack.
		{name: "slack mode not a string", ch: alerts.ChannelRow{Name: "x", Kind: "slack", Config: map[string]any{"mode": 1}},
			want: "config.mode must be a string"},
		{name: "slack bot, channel not a string", ch: alerts.ChannelRow{Name: "x", Kind: "slack", Config: map[string]any{"channel": true}},
			want: "config.channel must be a string"},
		{name: "slack bot, bad channel", ch: alerts.ChannelRow{Name: "x", Kind: "slack", Config: map[string]any{"channel": "no spaces allowed"}},
			want: "Slack channel id or name"},
		{name: "slack bot without secret", ch: alerts.ChannelRow{Name: "x", Kind: "slack", Config: map[string]any{"channel": "#sec"}},
			want: "the variable that holds the bot token"},
		{name: "slack bot", ch: alerts.ChannelRow{Name: "x", Kind: "slack", Config: map[string]any{"channel": "#sec"},
			SecretEnv: strPtr("SLACK_OPS")}, config: map[string]any{"channel": "#sec", "mode": "bot"}},
		{name: "slack webhook with channel", ch: alerts.ChannelRow{Name: "x", Kind: "slack",
			Config: map[string]any{"mode": "webhook", "channel": "#sec"}}, want: "set by the incoming webhook"},
		{name: "slack webhook", ch: alerts.ChannelRow{Name: "x", Kind: "slack", Config: map[string]any{"mode": "webhook"},
			SecretEnv: strPtr("SLACK_OPS")}},
		{name: "slack bad mode", ch: alerts.ChannelRow{Name: "x", Kind: "slack", Config: map[string]any{"mode": "rtm"}},
			want: "config.mode must be bot or webhook"},

		// Teams and incident tools.
		{name: "teams without secret", ch: alerts.ChannelRow{Name: "x", Kind: "teams", SecretEnv: strPtr("")},
			want: "Workflows webhook URL"},
		{name: "teams", ch: alerts.ChannelRow{Name: "x", Kind: "teams", SecretEnv: strPtr("TEAMS_OPS")}},
		{name: "pagerduty bad region", ch: alerts.ChannelRow{Name: "x", Kind: "pagerduty", Config: map[string]any{"region": "ap"}},
			want: "config.region must be us or eu"},
		{name: "pagerduty without secret", ch: alerts.ChannelRow{Name: "x", Kind: "pagerduty", Config: map[string]any{"region": "eu"}},
			want: "Events API v2 routing key"},
		{name: "opsgenie without secret", ch: alerts.ChannelRow{Name: "x", Kind: "opsgenie"}, want: "API integration key"},
		{name: "opsgenie", ch: alerts.ChannelRow{Name: "x", Kind: "opsgenie", SecretEnv: strPtr("OPSGENIE_OPS")}},

		// Webhook and A2A.
		{name: "webhook url not a string", ch: alerts.ChannelRow{Name: "x", Kind: "webhook", Config: map[string]any{"url": 1}},
			want: "config.url must be a string"},
		{name: "webhook http url", ch: alerts.ChannelRow{Name: "x", Kind: "webhook", Config: map[string]any{"url": "http://example.com/h"}},
			want: "config.url:"},
		{name: "webhook token in query", ch: alerts.ChannelRow{Name: "x", Kind: "webhook",
			Config: map[string]any{"url": "https://example.com/h?api_key=1"}}, want: "must not carry a token"},
		{name: "webhook without secret", ch: alerts.ChannelRow{Name: "x", Kind: "webhook",
			Config: map[string]any{"url": "https://example.com/h?page=1"}}, want: "HMAC signing secret"},
		{name: "a2a url not a string", ch: alerts.ChannelRow{Name: "x", Kind: "a2a", Config: map[string]any{"agent_card_url": false}},
			want: "config.agent_card_url must be a string"},
		{name: "a2a bad url", ch: alerts.ChannelRow{Name: "x", Kind: "a2a", Config: map[string]any{"agent_card_url": "ftp://agent"}},
			want: "config.agent_card_url:"},
		{name: "a2a token in query", ch: alerts.ChannelRow{Name: "x", Kind: "a2a",
			Config: map[string]any{"agent_card_url": "https://agent.example.com/card?secret=1"}}, want: "put it in secret_env"},
		{name: "a2a", ch: alerts.ChannelRow{Name: "x", Kind: "a2a", Config: map[string]any{"agent_card_url": "https://agent.example.com/card"}}},

		// Email.
		{name: "email with secret", ch: alerts.ChannelRow{Name: "x", Kind: "email", SecretEnv: strPtr("SMTP_X"),
			Config: map[string]any{"to": []any{"a@example.com"}}}, want: "secret_env is not used"},
		{name: "email without addresses", ch: alerts.ChannelRow{Name: "x", Kind: "email", Config: map[string]any{"to": []any{}}},
			want: "1 to 20 email addresses"},
		{name: "email address not a string", ch: alerts.ChannelRow{Name: "x", Kind: "email", Config: map[string]any{"to": []any{5}}},
			want: "config.to must list email addresses"},
		{name: "email with a display name", ch: alerts.ChannelRow{Name: "x", Kind: "email",
			Config: map[string]any{"to": []any{"Ann <ann@example.com>"}}}, want: "is not an email address"},
		{name: "email lang not a string", ch: alerts.ChannelRow{Name: "x", Kind: "email",
			Config: map[string]any{"to": []any{"ann@example.com"}, "lang": 1}}, want: "config.lang must be a string"},
		{name: "email bad lang", ch: alerts.ChannelRow{Name: "x", Kind: "email",
			Config: map[string]any{"to": []any{"ann@example.com"}, "lang": "fr"}}, want: "config.lang must be en or vi"},
		{name: "email", ch: alerts.ChannelRow{Name: " soc ", Kind: "email",
			Config: map[string]any{"to": []any{"ann@example.com"}, "lang": "vi"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := tt.rt
			if rt == nil {
				rt = withBot
			}
			o := tt.org
			if o == uuid.Nil {
				o = org
			}
			ch := tt.ch
			err := rt.validateChannel(o, &ch, tt.prev)
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("got %v, want an error with %q", err, tt.want)
			}
			if tt.want == "" && ch.Name != strings.TrimSpace(tt.ch.Name) {
				t.Errorf("name not trimmed: %q", ch.Name)
			}
			if tt.config != nil {
				got, _ := json.Marshal(ch.Config)
				want, _ := json.Marshal(tt.config)
				if string(got) != string(want) {
					t.Errorf("config %s, want %s", got, want)
				}
			}
		})
	}
	// An empty secret_env is no secret_env.
	ch := alerts.ChannelRow{Name: "x", Kind: "a2a", SecretEnv: strPtr(""),
		Config: map[string]any{"agent_card_url": "https://agent.example.com/card"}}
	if err := withBot.validateChannel(org, &ch, nil); err != nil || ch.SecretEnv != nil {
		t.Errorf("empty secret_env: %v %v", err, ch.SecretEnv)
	}
}

func TestSecretInQuery(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://example.com/h":            false,
		"https://example.com/h?page=2":     false,
		"https://example.com/h?Auth=x":     true,
		"https://example.com/h?signature=": true,
		"https://example.com/%zz":          false, // not a URL
	} {
		if got := secretInQuery(raw); got != want {
			t.Errorf("secretInQuery(%q) = %v", raw, got)
		}
	}
}

func TestLoadAlertsConfig(t *testing.T) {
	org := uuid.New()
	cfg, err := loadAlertsConfig(envMap(map[string]string{
		"ALERTS_PRIVATE_ORGS": org.String(), "ALERTS_EMAIL_DAILY_CAP": "7", "ALERTS_LANG": "vi",
		"TELEGRAM_BOT_USERNAME": "@guard_bot", "TELEGRAM_POLLING": "1", "ALERTS_TEST_TELEGRAM_API": "http://tg.test/",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.privateOrgs[org.String()] || cfg.emailDailyCap != 7 || cfg.lang != "vi" || cfg.telegramBot != "guard_bot" ||
		!cfg.telegramPolling || cfg.telegramAPI != "http://tg.test" || cfg.slackAPI != channels.SlackAPI {
		t.Errorf("config %+v", cfg)
	}
	if cfg, err := loadAlertsConfig(envMap(map[string]string{"ALERTS_LANG": "fr"})); err != nil || cfg.lang != "en" ||
		cfg.emailDailyCap != alerts.DefaultEmailDailyCap {
		t.Errorf("defaults: %+v %v", cfg, err)
	}
	for name, env := range map[string]map[string]string{
		"bad secret orgs":       {"ALERTS_SECRET_ORGS": "nonsense"},
		"bad private orgs":      {"ALERTS_PRIVATE_ORGS": "not-an-org"},
		"replaced variable":     {"ALERTS_ALLOW_PRIVATE_URLS": "1"},
		"cap not a number":      {"ALERTS_EMAIL_DAILY_CAP": "many"},
		"cap below one":         {"ALERTS_EMAIL_DAILY_CAP": "0"},
		"two errors, the first": {"ALERTS_PRIVATE_ORGS": "x", "ALERTS_EMAIL_DAILY_CAP": "0"},
	} {
		if _, err := loadAlertsConfig(envMap(env)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := loadAlertsConfig(envMap(map[string]string{"ALERTS_PRIVATE_ORGS": "x", "ALERTS_EMAIL_DAILY_CAP": "0"})); err == nil ||
		!strings.Contains(err.Error(), "ALERTS_PRIVATE_ORGS") {
		t.Errorf("the first error wins: %v", err)
	}
}

func TestChannelView(t *testing.T) {
	org := uuid.New()
	secretOrgs, err := alerts.ParseSecretOrgs("WEBHOOK_SECRET_SET=webhook:*;WEBHOOK_SECRET_EMPTY=webhook:*")
	if err != nil {
		t.Fatal(err)
	}
	rt := unitAlertsRuntime(t, alertsConfig{secretOrgs: secretOrgs,
		getenv: envMap(map[string]string{"WEBHOOK_SECRET_SET": "s3cret", "WEBHOOK_SECRET_OTHER": "x"})})

	if v := rt.view(org, alerts.ChannelRow{Kind: "webhook", SecretEnv: strPtr("WEBHOOK_SECRET_SET")}, nil); !v.SecretSet || !v.Verified {
		t.Errorf("set secret: %+v", v)
	}
	if v := rt.view(org, alerts.ChannelRow{Kind: "webhook", SecretEnv: strPtr("WEBHOOK_SECRET_EMPTY")}, nil); v.SecretSet {
		t.Errorf("empty variable shows as set: %+v", v)
	}
	// A variable the org may not use never shows as set, even when it has a value.
	if v := rt.view(org, alerts.ChannelRow{Kind: "webhook", SecretEnv: strPtr("WEBHOOK_SECRET_OTHER")}, nil); v.SecretSet {
		t.Errorf("disallowed variable shows as set: %+v", v)
	}
	now := time.Now()
	if v := rt.view(org, alerts.ChannelRow{Kind: "telegram"}, nil); v.Verified {
		t.Errorf("unlinked instance-bot telegram channel verified: %+v", v)
	}
	if v := rt.view(org, alerts.ChannelRow{Kind: "telegram", VerifiedAt: &now}, nil); !v.Verified {
		t.Errorf("linked telegram channel not verified: %+v", v)
	}
	v := rt.view(org, alerts.ChannelRow{Kind: "email"}, nil)
	if v.Verified || v.Addresses == nil || len(v.Addresses) != 0 {
		t.Errorf("email without addresses: %+v", v)
	}
	v = rt.view(org, alerts.ChannelRow{Kind: "email"}, []emailAddress{{Address: "a@example.com"}, {Address: "b@example.com", Confirmed: true}})
	if !v.Verified || len(v.Addresses) != 2 {
		t.Errorf("email with a confirmed address: %+v", v)
	}
	if got := configChat(&alerts.ChannelRow{Config: map[string]any{"chat_id": "-1"}}); got != "-1" {
		t.Errorf("configChat %q", got)
	}
	if got := configChat(&alerts.ChannelRow{Config: map[string]any{"chat_id": 1}}); got != "" {
		t.Errorf("configChat of a number %q", got)
	}
}

func TestChannelInputApply(t *testing.T) {
	ch := alerts.ChannelRow{Name: "old", Enabled: true, SecretEnv: strPtr("OLD")}
	name, enabled, cfg := "new", false, map[string]any{"url": "https://x"}
	in := channelInput{Name: &name, Enabled: &enabled, Config: &cfg, SecretEnv: json.RawMessage(`"WEBHOOK_SECRET_X"`)}
	if err := in.apply(&ch); err != nil {
		t.Fatal(err)
	}
	if ch.Name != "new" || ch.Enabled || ch.Config["url"] != "https://x" || ch.SecretEnv == nil || *ch.SecretEnv != "WEBHOOK_SECRET_X" {
		t.Errorf("applied %+v", ch)
	}
	if err := (&channelInput{SecretEnv: json.RawMessage(`null`)}).apply(&ch); err != nil || ch.SecretEnv != nil {
		t.Errorf("null secret_env: %v %v", err, ch.SecretEnv)
	}
	if err := (&channelInput{SecretEnv: json.RawMessage(`5`)}).apply(&ch); err == nil {
		t.Error("a number as secret_env accepted")
	}
}

func TestEmailConfigHelpers(t *testing.T) {
	ch := alerts.ChannelRow{Kind: "email", Config: map[string]any{"to": []any{"Ann@Example.COM", 5, "b@example.com"}}}
	normalizeEmailConfig(&ch)
	if got := ch.Config["to"].([]any); got[0] != "ann@example.com" || got[1] != 5 {
		t.Errorf("normalized %v", got)
	}
	if got := configTo(&ch); len(got) != 2 || got[0] != "ann@example.com" || got[1] != "b@example.com" {
		t.Errorf("configTo %v", got)
	}
	other := alerts.ChannelRow{Kind: "webhook", Config: map[string]any{"to": []any{"Ann@Example.COM"}}}
	normalizeEmailConfig(&other)
	if other.Config["to"].([]any)[0] != "Ann@Example.COM" {
		t.Error("a webhook config was changed")
	}
	if got := configTo(&alerts.ChannelRow{Config: map[string]any{}}); got != nil {
		t.Errorf("configTo without to: %v", got)
	}
	a, b := "X", "X"
	c := "Y"
	for _, tt := range []struct {
		a, b *string
		want bool
	}{{nil, nil, true}, {&a, nil, false}, {nil, &a, false}, {&a, &b, true}, {&a, &c, false}} {
		if got := sameSecretEnv(tt.a, tt.b); got != tt.want {
			t.Errorf("sameSecretEnv(%v, %v) = %v", tt.a, tt.b, got)
		}
	}
	for _, lang := range []string{"en", "vi"} {
		subject, body := confirmMail(lang, "Acme", "https://guard.example.com/confirm?token=t")
		if !strings.HasPrefix(subject, "[Guard Spec]") || !strings.Contains(body, `"Acme"`) ||
			!strings.Contains(body, "https://guard.example.com/confirm?token=t") {
			t.Errorf("%s mail: %q %q", lang, subject, body)
		}
	}
	if s, _ := confirmMail("vi", "o", "l"); !strings.Contains(s, "Xác nhận") {
		t.Errorf("vi subject %q", s)
	}
}

func TestGroupInputApply(t *testing.T) {
	g := groupRow{Name: "old", Description: "d"}
	name, desc := "  Security  ", "on call"
	if err := (&groupInput{Name: &name, Description: &desc}).apply(&g); err != nil || g.Name != "Security" || g.Description != "on call" {
		t.Errorf("applied %+v %v", g, err)
	}
	empty := " "
	if err := (&groupInput{Name: &empty}).apply(&g); err == nil {
		t.Error("empty name accepted")
	}
	long := strings.Repeat("d", 501)
	g.Name = "ok"
	if err := (&groupInput{Description: &long}).apply(&g); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("long description: %v", err)
	}
}

func TestRuleInputApply(t *testing.T) {
	var r alerts.Rule
	name, enabled, cond, sev := "burst", false, `attrs.score > 0.9`, "critical"
	threshold, window, throttle, auto := 5, 300, 900, true
	types, groupBy := []string{"detection.blocked"}, []string{"attrs.category"}
	rcpt := alerts.Recipients{UserIDs: []uuid.UUID{uuid.New()}}
	chans := []uuid.UUID{uuid.New()}
	in := ruleInput{Name: &name, Enabled: &enabled, EventTypes: &types, Condition: &cond, Threshold: &threshold,
		WindowSeconds: &window, Severity: &sev, ThrottleSeconds: &throttle, GroupBy: &groupBy, AutoResolve: &auto,
		Recipients: &rcpt, ChannelIDs: &chans,
		QuietHours: json.RawMessage(`{"tz":"Asia/Ho_Chi_Minh","start":"22:00","end":"07:00","mode":"delay"}`)}
	if err := in.apply(&r); err != nil {
		t.Fatal(err)
	}
	if r.Name != name || r.Enabled || r.Condition != cond || r.Threshold != 5 || r.WindowSeconds != 300 || r.Severity != sev ||
		r.ThrottleSeconds != 900 || !r.AutoResolve || len(r.EventTypes) != 1 || len(r.GroupBy) != 1 ||
		len(r.Recipients.UserIDs) != 1 || len(r.ChannelIDs) != 1 || r.QuietHours == nil || r.QuietHours.Mode != "delay" {
		t.Errorf("applied %+v", r)
	}
	if err := (&ruleInput{QuietHours: json.RawMessage(`null`)}).apply(&r); err != nil || r.QuietHours != nil {
		t.Errorf("null quiet_hours: %v %v", err, r.QuietHours)
	}
	err := (&ruleInput{QuietHours: json.RawMessage(`{"tz":"UTC","extra":1}`)}).apply(&r)
	var ve *alerts.ValidationError
	if !errors.As(err, &ve) || !strings.Contains(ve.Message, "quiet_hours") {
		t.Errorf("unknown quiet_hours field: %v", err)
	}
}

func TestUniqueIDs(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	if got := uniqueIDs([]uuid.UUID{a, b, a, b}); len(got) != 2 || got[0] != a || got[1] != b {
		t.Errorf("uniqueIDs %v", got)
	}
	if got := uniqueIDs(nil); got == nil || len(got) != 0 {
		t.Errorf("uniqueIDs(nil) %v", got)
	}
}

// errorApp answers every request with handler(c, err) for the err named by
// the path.
func errorApp(handler func(*fiber.Ctx, error) error, errs map[string]error) *fiber.App {
	app := fiber.New()
	app.Get("/:name", func(c *fiber.Ctx) error { return handler(c, errs[c.Params("name")]) })
	return app
}

func errorStatus(t *testing.T, app *fiber.App, name string) (int, map[string]any) {
	t.Helper()
	resp, err := app.Test(httptest.NewRequest("GET", "/"+name, nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

func TestChannelAndRuleErrors(t *testing.T) {
	pos := 7
	errs := map[string]error{
		"norows":     pgx.ErrNoRows,
		"unique":     fmt.Errorf("insert: %w", &pgconn.PgError{Code: "23505"}),
		"page":       errBadCursor,
		"limit":      errBadLimit,
		"other":      errors.New("boom"),
		"validation": &alerts.ValidationError{Message: "condition: bad", Position: &pos},
		"plain":      &alerts.ValidationError{Message: "name is required"},
		"ref":        &refError{"channel_ids must be channels of this organization"},
		"duplicate":  errDuplicateName,
		"norule":     alerts.ErrNoRule,
	}
	ch := errorApp(channelError, errs)
	for name, want := range map[string]int{"norows": 404, "unique": 409, "page": 400, "limit": 400, "other": 500} {
		if got, body := errorStatus(t, ch, name); got != want {
			t.Errorf("channelError(%s) = %d %v, want %d", name, got, body, want)
		}
	}
	if _, body := errorStatus(t, ch, "other"); body["error"] != "internal error" {
		t.Errorf("a server error shows details: %v", body)
	}
	rule := errorApp(ruleError, errs)
	for name, want := range map[string]int{"validation": 400, "plain": 400, "ref": 400, "duplicate": 409, "unique": 409,
		"norows": 404, "norule": 404, "page": 400, "other": 500} {
		if got, body := errorStatus(t, rule, name); got != want {
			t.Errorf("ruleError(%s) = %d %v, want %d", name, got, body, want)
		}
	}
	if _, body := errorStatus(t, rule, "validation"); body["position"] != float64(7) || body["error"] != "condition: bad" {
		t.Errorf("validation body %v", body)
	}
	if _, body := errorStatus(t, rule, "plain"); body["position"] != nil {
		t.Errorf("position without one: %v", body)
	}
	if got := (&refError{"x"}).Error(); got != "x" {
		t.Errorf("refError %q", got)
	}
}

// fakeTelegram answers getMe and getUpdates for the token "1:tok".
type fakeTelegram struct {
	*httptest.Server
	mu      sync.Mutex
	offsets []float64
	cancel  context.CancelFunc
}

func newFakeTelegram(t *testing.T) *fakeTelegram {
	f := &fakeTelegram{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var args map[string]any
		_ = json.NewDecoder(r.Body).Decode(&args)
		switch r.URL.Path {
		case "/bot1:tok/getMe":
			_, _ = io.WriteString(w, `{"ok":true,"result":{"username":"fake_guard_bot"}}`)
		case "/bot1:tok/getUpdates":
			f.mu.Lock()
			f.offsets = append(f.offsets, args["offset"].(float64))
			n := len(f.offsets)
			f.mu.Unlock()
			if n == 1 {
				// A message without a code: handled without the database.
				_, _ = io.WriteString(w, `{"ok":true,"result":[{"update_id":41,"message":{"text":"hello","chat":{"id":5,"type":"private"}}},
					{"update_id":40,"message":{"text":"hi","chat":{"id":5,"type":"channel"}}}]}`)
				return
			}
			time.Sleep(20 * time.Millisecond)
			_, _ = io.WriteString(w, `{"ok":true,"result":[]}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeTelegram) seen() []float64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]float64(nil), f.offsets...)
}

// run starts the Telegram polling fallback and learns the bot name with
// getMe; it returns once its context ends.
func TestAlertsRuntimeRunPollsTelegram(t *testing.T) {
	fake := newFakeTelegram(t)
	rt := unitAlertsRuntime(t, alertsConfig{telegramToken: "1:tok", telegramPolling: true, telegramAPI: fake.URL})
	if rt.bot() != "" {
		t.Fatalf("bot before getMe: %q", rt.bot())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); rt.run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for (rt.bot() == "" || len(fake.seen()) < 2) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("run did not return after its context ended")
	}
	if rt.bot() != "fake_guard_bot" {
		t.Errorf("bot name %q", rt.bot())
	}
	offsets := fake.seen()
	if len(offsets) < 2 || offsets[0] != 0 || offsets[1] != 42 {
		t.Errorf("getUpdates offsets %v, want 0 then 42", offsets)
	}
}

func TestAlertsBotName(t *testing.T) {
	rt := &alertsRuntime{}
	if rt.bot() != "" {
		t.Errorf("no bot: %q", rt.bot())
	}
	rt.setBotName("from_get_me")
	if rt.bot() != "from_get_me" {
		t.Errorf("getMe name: %q", rt.bot())
	}
	rt.cfg.telegramBot = "configured"
	if rt.bot() != "configured" {
		t.Errorf("TELEGRAM_BOT_USERNAME wins: %q", rt.bot())
	}
	if got := originOr("", "https://default"); got != "https://default" {
		t.Errorf("originOr unset: %q", got)
	}
	if got := originOr("/", "https://default"); got != "https://default" {
		t.Errorf("originOr of a bare slash: %q", got)
	}
}

// A failing Telegram API: getMe leaves the bot name unset, and the polling
// fallback waits for its context after an error.
func TestTelegramFailuresStopWithContext(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path]++
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"ok":false,"description":"down"}`)
	}))
	defer srv.Close()
	count := func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return seen[path]
	}
	waitSeen := func(path string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for count(path) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("no request to %s", path)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	rt := unitAlertsRuntime(t, alertsConfig{telegramToken: "1:tok", telegramAPI: srv.URL})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); rt.run(ctx) }()
	waitSeen("/bot1:tok/getMe")
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if rt.bot() != "" {
		t.Errorf("bot name after a failed getMe: %q", rt.bot())
	}

	ctx, cancel = context.WithCancel(context.Background())
	polled := make(chan struct{})
	go func() { defer close(polled); rt.pollTelegram(ctx) }()
	waitSeen("/bot1:tok/getUpdates")
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-polled:
	case <-time.After(10 * time.Second):
		t.Fatal("pollTelegram did not stop")
	}
	if n := count("/bot1:tok/getUpdates"); n != 1 {
		t.Errorf("getUpdates retried at once: %d calls", n)
	}
}
