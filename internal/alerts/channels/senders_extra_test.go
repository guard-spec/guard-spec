// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package channels

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// roundTrip answers requests without a network and records them, for the
// senders whose production endpoints are fixed (Telegram, Slack, PagerDuty,
// Opsgenie).
type roundTrip struct {
	mu     sync.Mutex
	reqs   []*http.Request
	bodies []string
	status int
	body   string
	err    error
}

func (rt *roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	rt.mu.Lock()
	rt.reqs, rt.bodies = append(rt.reqs, r), append(rt.bodies, string(body))
	rt.mu.Unlock()
	if rt.err != nil {
		return nil, rt.err
	}
	status := rt.status
	if status == 0 {
		status = 200
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(rt.body)),
		Request: r}, nil
}

func (rt *roundTrip) client() *http.Client { return &http.Client{Transport: rt} }

func (rt *roundTrip) last(t *testing.T) (*http.Request, string) {
	t.Helper()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.reqs) == 0 {
		t.Fatal("no request")
	}
	return rt.reqs[len(rt.reqs)-1], rt.bodies[len(rt.bodies)-1]
}

func asError(t *testing.T, err error) *Error {
	t.Helper()
	var ce *Error
	if !errors.As(err, &ce) {
		t.Fatalf("not an *Error: %v", err)
	}
	return ce
}

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://hooks.example.com/services/T/B/secret?x=1": "https://hooks.example.com",
		"https://user:pass@agent.example.com:8443/card":     "https://agent.example.com:8443",
		"not a url":       "",
		"/relative/path":  "",
		"http://[::1":     "",
		"":                "",
		"mailto:a@b.test": "",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactEdgeCases(t *testing.T) {
	// Short secrets are not replaced (they would mangle the text).
	if got := Redact("abc failed", "abc"); got != "abc failed" {
		t.Fatalf("short secret: %q", got)
	}
	if got := Redact("dial x://%zz failed"); got != "dial [url] failed" {
		t.Fatalf("unparsable url: %q", got)
	}
	if got := Redact("see https://example.com/ now"); got != "see https://example.com now" {
		t.Fatalf("root path: %q", got)
	}
	if got := Redact(strings.Repeat("é", 600)); len([]rune(got)) != 500 {
		t.Fatalf("not capped: %d runes", len([]rune(got)))
	}
	ce := AsError(errors.New(`Post "https://h.example.com/T/secret": EOF`), "secret")
	if ce.Permanent || strings.Contains(ce.Msg, "secret") || !strings.Contains(ce.Msg, "https://h.example.com/[redacted]") {
		t.Fatalf("AsError %+v", ce)
	}
	orig := &Error{Status: 404, Permanent: true, Msg: "gone"}
	if AsError(orig) != orig {
		t.Fatal("an *Error is wrapped again")
	}
}

func TestParseRetryAfterForms(t *testing.T) {
	if d := parseRetryAfter(time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)); d < 80*time.Second || d > 91*time.Second {
		t.Fatalf("http date: %v", d)
	}
	if d := parseRetryAfter(time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)); d != 0 {
		t.Fatalf("past date: %v", d)
	}
	for in, want := range map[string]time.Duration{"7200": time.Hour, "-5": 0, "soon": 0, " 3 ": 3 * time.Second, "": 0} {
		if got := parseRetryAfter(in); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}

func TestJSONRequestErrors(t *testing.T) {
	if _, err := jsonRequest(context.Background(), http.MethodPost, "https://x.example.com", func() {}); err == nil {
		t.Fatal("unmarshalable body accepted")
	}
	_, err := jsonRequest(context.Background(), http.MethodPost, "http://[::1", map[string]any{})
	if ce := asError(t, err); !ce.Permanent || ce.Msg != "invalid url" {
		t.Fatalf("%+v", ce)
	}
}

func TestGuardChecks(t *testing.T) {
	g := Guard{PrivateOrgs: map[string]bool{"o1": true}}
	if !g.AllowsPrivate("o1") || g.AllowsPrivate("o2") {
		t.Fatal("AllowsPrivate")
	}
	if err := g.CheckURL("http://127.0.0.1:8080/hook", true, "o1"); err != nil {
		t.Fatalf("listed org asking for private: %v", err)
	}
	if err := g.CheckURL("http://127.0.0.1:8080/hook", true, "o2"); err == nil {
		t.Fatal("unlisted org reached a private http url")
	}
	if err := g.CheckURL("http://127.0.0.1:8080/hook", false, "o1"); err == nil {
		t.Fatal("private url without allow_private")
	}
	if err := g.CheckURL("https://hooks.example.com/x", false, "o2"); err != nil {
		t.Fatalf("public https url: %v", err)
	}
}

func TestTelegramLinkCode(t *testing.T) {
	cases := []struct {
		json, chat, code string
	}{
		{`{"message":{"text":"/link abc","chat":{"id":-100,"type":"supergroup"}}}`, "-100", "abc"},
		{`{"message":{"text":"/link@guard_bot xyz","chat":{"id":-5,"type":"group"}}}`, "-5", "xyz"},
		{`{"message":{"text":"/link p1","chat":{"id":9,"type":"private"}}}`, "9", "p1"},
		{`{"message":{"text":"/link abc","chat":{"id":1,"type":"channel"}}}`, "", ""},
		{`{"message":{"text":"/link","chat":{"id":1,"type":"group"}}}`, "", ""},
		{`{"message":{"text":"/start abc","chat":{"id":1,"type":"group"}}}`, "", ""},
		{`{"message":{"text":"/link ` + strings.Repeat("a", 65) + `","chat":{"id":1,"type":"group"}}}`, "", ""},
		{`{"update_id":3}`, "", ""},
	}
	for _, tc := range cases {
		var u TelegramUpdate
		if err := json.Unmarshal([]byte(tc.json), &u); err != nil {
			t.Fatal(err)
		}
		if chat, code := u.LinkCode(); chat != tc.chat || code != tc.code {
			t.Errorf("%s: %q %q, want %q %q", tc.json, chat, code, tc.chat, tc.code)
		}
	}
	var u TelegramUpdate
	_ = json.Unmarshal([]byte(`{"message":{"text":"/start `+strings.Repeat("a", 65)+`","chat":{"id":1,"type":"private"}}}`), &u)
	if _, code := u.StartCode(); code != "" {
		t.Fatal("over-long start code accepted")
	}
	_ = json.Unmarshal([]byte(`{"message":{"text":"hello","chat":{"id":1,"type":"private"}}}`), &u)
	if _, code := u.StartCode(); code != "" {
		t.Fatal("plain text read as a start code")
	}
}

func TestTelegramPollingAndGetMe(t *testing.T) {
	const token = "123456:ABCdefGhIJKlmnoPQRstuVWXyz0123456789"
	c, srv := newCapture(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			_, _ = io.WriteString(w, `{"ok":true,"result":[{"update_id":7,"message":{"text":"/start c1","chat":{"id":5,"type":"private"}}}]}`)
		case strings.HasSuffix(r.URL.Path, "/getMe"):
			_, _ = io.WriteString(w, `{"ok":true,"result":{"username":"guard_bot"}}`)
		}
	})
	tg := &Telegram{Base: srv.URL, Client: srv.Client()}
	ups, err := tg.GetUpdates(context.Background(), token, 6, 25*time.Second)
	if err != nil || len(ups) != 1 || ups[0].UpdateID != 7 {
		t.Fatalf("%+v %v", ups, err)
	}
	if chat, code := ups[0].StartCode(); chat != "5" || code != "c1" {
		t.Fatal(chat, code)
	}
	_, body := c.last(t)
	var args map[string]any
	_ = json.Unmarshal(body, &args)
	if args["offset"] != float64(6) || args["timeout"] != float64(25) {
		t.Fatalf("args %v", args)
	}
	name, err := tg.GetMe(context.Background(), token)
	if err != nil || name != "guard_bot" {
		t.Fatal(name, err)
	}
}

func TestTelegramCallErrors(t *testing.T) {
	if _, err := (&Telegram{}).Call(context.Background(), "", "getMe", nil, nil); !asError(t, err).Permanent {
		t.Fatal("empty token not permanent")
	}
	if _, err := (&Telegram{Base: "http://[::1"}).Call(context.Background(), "t", "getMe", nil, nil); err == nil {
		t.Fatal("bad base accepted")
	}
	// Defaults to the Bot API origin.
	rt := &roundTrip{body: `{"ok":false,"description":"Bad Request: chat not found"}`}
	_, err := (&Telegram{Client: rt.client()}).Call(context.Background(), "tok-1234", "sendMessage", map[string]any{}, nil)
	if ce := asError(t, err); !ce.Permanent || !strings.Contains(ce.Msg, "chat not found") {
		t.Fatalf("ok=false: %+v", ce)
	}
	if r, _ := rt.last(t); r.URL.Host != "api.telegram.org" || r.URL.Path != "/bottok-1234/sendMessage" {
		t.Fatalf("url %s", r.URL)
	}
	rt.body = `{"ok":true,"result":"not an object"}`
	var out struct{ Username string }
	_, err = (&Telegram{Client: rt.client()}).Call(context.Background(), "tok-1234", "getMe", map[string]any{}, &out)
	if ce := asError(t, err); ce.Permanent || ce.Msg != "telegram: unexpected answer" {
		t.Fatalf("bad result: %+v", ce)
	}
	// A failure without a description keeps the status text.
	rt.status, rt.body = 502, `<html>`
	_, err = (&Telegram{Client: rt.client()}).Call(context.Background(), "tok-1234", "getMe", map[string]any{}, nil)
	if ce := asError(t, err); ce.Permanent || ce.Status != 502 {
		t.Fatalf("502: %+v", ce)
	}
}

func TestTelegramSendChat(t *testing.T) {
	if _, err := (&Telegram{}).Send(context.Background(), &Message{Secret: "t", Payload: testPayload()}); !asError(t, err).Permanent {
		t.Fatal("no chat accepted")
	}
	rt := &roundTrip{body: `{"ok":true,"result":{"message_id":3}}`}
	res, err := (&Telegram{Client: rt.client()}).Send(context.Background(), &Message{Secret: "t",
		Config: map[string]any{"chat_id": "-100"}, Payload: testPayload()})
	if err != nil || res.RemoteID != "3" {
		t.Fatalf("%+v %v", res, err)
	}
	if _, body := rt.last(t); !strings.Contains(body, `"chat_id":"-100"`) {
		t.Fatalf("chat from config: %s", body)
	}
	rt.err = errors.New("network down")
	if _, err := (&Telegram{Client: rt.client()}).Send(context.Background(), &Message{Secret: "t", Target: "1",
		Payload: testPayload()}); err == nil {
		t.Fatal("transport error swallowed")
	}
}

func TestIncidentRegions(t *testing.T) {
	for _, tc := range []struct {
		region, pd, og string
	}{
		{"eu", "events.eu.pagerduty.com", "api.eu.opsgenie.com"},
		{"us", "events.pagerduty.com", "api.opsgenie.com"},
		{"", "events.pagerduty.com", "api.opsgenie.com"},
	} {
		rt := &roundTrip{status: 202, body: `{}`}
		g := Guard{Strict: rt.client()}
		p := testPayload()
		p.Severity = "info"
		m := &Message{Secret: "KEY", Payload: p, Config: map[string]any{"region": tc.region}}
		if _, err := (&PagerDuty{Guard: g}).Send(context.Background(), m); err != nil {
			t.Fatal(err)
		}
		r, body := rt.last(t)
		if r.URL.Host != tc.pd || r.URL.Path != "/v2/enqueue" || !strings.Contains(body, `"severity":"info"`) {
			t.Fatalf("pagerduty %q: %s %s", tc.region, r.URL, body)
		}
		if _, err := (&Opsgenie{Guard: g}).Send(context.Background(), m); err != nil {
			t.Fatal(err)
		}
		r, body = rt.last(t)
		if r.URL.Host != tc.og || r.Header.Get("Authorization") != "GenieKey KEY" || !strings.Contains(body, `"priority":"P5"`) {
			t.Fatalf("opsgenie %q: %s %s", tc.region, r.URL, body)
		}
	}
}

func TestIncidentErrors(t *testing.T) {
	m := &Message{Secret: "KEY", Payload: testPayload()}
	if _, err := (&PagerDuty{BaseURL: "http://[::1"}).Send(context.Background(), m); err == nil {
		t.Fatal("pagerduty: bad base url accepted")
	}
	if _, err := (&Opsgenie{BaseURL: "http://[::1"}).Send(context.Background(), m); err == nil {
		t.Fatal("opsgenie: bad base url accepted")
	}
	rt := &roundTrip{err: errors.New("connection refused for OPSGENIEKEY")}
	_, err := (&Opsgenie{Guard: Guard{Strict: rt.client()}}).Send(context.Background(),
		&Message{Secret: "OPSGENIEKEY", Payload: testPayload()})
	if ce := asError(t, err); ce.Permanent || strings.Contains(ce.Msg, "OPSGENIEKEY") {
		t.Fatalf("opsgenie transport error: %+v", ce)
	}
	// Titles are cut to Opsgenie's 130 characters.
	rt = &roundTrip{status: 202}
	p := testPayload()
	p.Rule.Name = strings.Repeat("r", 300)
	if _, err := (&Opsgenie{Guard: Guard{Strict: rt.client()}}).Send(context.Background(), &Message{Secret: "KEY", Payload: p}); err != nil {
		t.Fatal(err)
	}
	_, body := rt.last(t)
	var sent struct {
		Message string `json:"message"`
		Entity  string `json:"entity"`
	}
	_ = json.Unmarshal([]byte(body), &sent)
	if n := len([]rune(sent.Message)); n != 130 || !strings.HasSuffix(sent.Message, "…") || len(sent.Entity) != 300 {
		t.Fatalf("message %d runes, entity %d", n, len(sent.Entity))
	}
	if got := truncateRunes("short", 10); got != "short" {
		t.Fatal(got)
	}
}

func TestSlackErrors(t *testing.T) {
	ctx := context.Background()
	s := &Slack{Guard: privateGuard()}
	if _, err := s.Send(ctx, &Message{Config: map[string]any{"mode": "webhook"}, Payload: testPayload()}); !asError(t, err).Permanent {
		t.Fatal("webhook without url")
	}
	_, srv := newCapture(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(500) })
	_, err := s.Send(ctx, &Message{Secret: srv.URL + "/hook", Config: map[string]any{"mode": "webhook"}, Payload: testPayload()})
	if ce := asError(t, err); ce.Permanent || ce.Status != 500 {
		t.Fatalf("webhook 500: %+v", ce)
	}
	if _, err := s.Send(ctx, &Message{Target: "C1", Payload: testPayload()}); !asError(t, err).Permanent {
		t.Fatal("bot without token")
	}
	if _, err := s.Send(ctx, &Message{Secret: "xoxb-1", Payload: testPayload()}); !asError(t, err).Permanent {
		t.Fatal("bot without channel")
	}
	if _, err := (&Slack{Base: "http://[::1"}).Send(ctx, &Message{Secret: "xoxb-1", Target: "C1", Payload: testPayload()}); err == nil {
		t.Fatal("bad base accepted")
	}
	// The default API origin, and the channel from config.
	rt := &roundTrip{body: `{"ok":false,"error":"channel_not_found"}`}
	_, err = (&Slack{Client: rt.client()}).Send(ctx, &Message{Secret: "xoxb-1", Config: map[string]any{"channel": "#sec"},
		Payload: testPayload()})
	if ce := asError(t, err); !ce.Permanent || !strings.Contains(ce.Msg, "channel_not_found") {
		t.Fatalf("%+v", ce)
	}
	r, body := rt.last(t)
	if r.URL.Host != "slack.com" || r.URL.Path != "/api/chat.postMessage" || !strings.Contains(body, `"channel":"#sec"`) {
		t.Fatalf("%s %s", r.URL, body)
	}
	if _, err := (&Slack{}).LookupByEmail(ctx, "", "a@example.com"); !asError(t, err).Permanent {
		t.Fatal("lookup without token")
	}
	if _, err := (&Slack{Base: "http://[::1"}).LookupByEmail(ctx, "xoxb-1", "a@example.com"); err == nil {
		t.Fatal("lookup with a bad base")
	}
	rt.body = `{"ok":true,"user":{}}`
	if _, err := (&Slack{Client: rt.client()}).LookupByEmail(ctx, "xoxb-1", "a@example.com"); !asError(t, err).Permanent {
		t.Fatal("answer without a user id")
	}
	if got := truncate(strings.Repeat("t", 200), 150); len([]rune(got)) != 150 || !strings.HasSuffix(got, "…") {
		t.Fatalf("truncate %q", got)
	}
}

func TestTeamsErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := (&Teams{}).Send(ctx, &Message{Payload: testPayload()}); !asError(t, err).Permanent {
		t.Fatal("no workflow url")
	}
	_, srv := newCapture(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(503) })
	_, err := (&Teams{}).Send(ctx, &Message{Secret: srv.URL + "/wf?sig=SIGVALUE", Payload: testPayload()})
	if ce := asError(t, err); !ce.Permanent || strings.Contains(ce.Msg, "SIGVALUE") {
		t.Fatalf("strict guard let a loopback url through: %+v", ce)
	}
	_, err = (&Teams{Guard: privateGuard()}).Send(ctx, &Message{Secret: srv.URL + "/wf", Payload: testPayload()})
	if ce := asError(t, err); ce.Permanent || ce.Status != 503 {
		t.Fatalf("503: %+v", ce)
	}
	card := adaptiveCard(Summary{Title: "t"}, "warning")
	content := card["attachments"].([]map[string]any)[0]["content"].(map[string]any)
	if content["body"].([]map[string]any)[0]["color"] != "Warning" || content["actions"] != nil {
		t.Fatalf("card %v", content)
	}
}

func TestWebhookErrors(t *testing.T) {
	ctx := context.Background()
	w := &Webhook{Guard: privateGuard()}
	if _, err := w.Send(ctx, &Message{Secret: "s", Payload: testPayload()}); !asError(t, err).Permanent {
		t.Fatal("no url")
	}
	if _, err := w.Send(ctx, &Message{Config: map[string]any{"url": "https://h.example.com"}, Payload: testPayload()}); !asError(t, err).Permanent {
		t.Fatal("no secret")
	}
	_, srv := newCapture(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(500) })
	_, err := w.Send(ctx, &Message{Secret: "s", Config: map[string]any{"url": srv.URL, "allow_private": true}, Payload: testPayload()})
	if ce := asError(t, err); ce.Permanent || ce.Status != 500 {
		t.Fatalf("500: %+v", ce)
	}
	if err := Verify([]byte("s"), "yesterday", "e", "v1=x", nil, time.Now()); err == nil || err.Error() != "bad timestamp" {
		t.Fatalf("bad timestamp: %v", err)
	}
}

func TestRenderStatesAndWindows(t *testing.T) {
	p := testPayload()
	p.State = "acknowledged"
	if s := Render(&p, "fr"); !strings.Contains(s.Title, "acknowledged") {
		t.Fatalf("unknown state: %q", s.Title)
	}
	for sec, want := range map[int]string{7200: "2h", 3600: "1h", 5400: "90m", 90: "90s", 45: "45s"} {
		if got := window(sec); got != want {
			t.Errorf("window(%d) = %q, want %q", sec, got, want)
		}
	}
}
