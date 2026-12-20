// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package siem

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/guard-spec/guard-spec/internal/events"
)

func TestDeliverEmptyAndInvalid(t *testing.T) {
	// Nothing to send: not even validated.
	if err := Deliver(context.Background(), Sink{Kind: "kafka"}, nil); err != nil {
		t.Errorf("empty batch: %v", err)
	}
	if err := Deliver(context.Background(), Sink{Kind: "kafka"}, sampleEvents()[:1]); err == nil || !strings.Contains(err.Error(), "unknown sink kind") {
		t.Errorf("unknown kind: %v", err)
	}
}

func TestValidateAccepts(t *testing.T) {
	for _, s := range []Sink{
		{Kind: KindSplunk, Config: map[string]any{"url": "https://hec.example:8088"}},
		{Kind: KindSentinel, Config: map[string]any{"tenant_id": "t", "client_id": "c", "dcr_id": "d", "stream": "s", "endpoint": "https://x.ingest.monitor.azure.com"}},
		{Kind: KindSyslog, Config: map[string]any{"address": "siem.example:6514"}},
		{Kind: KindSyslog, Config: map[string]any{"address": "siem.example:6514", "format": "json"}},
		{Kind: KindHTTP, Config: map[string]any{"url": "http://127.0.0.1:9/x"}, AllowPrivate: true},
	} {
		if err := s.Validate(); err != nil {
			t.Errorf("%s %v: %v", s.Kind, s.Config, err)
		}
	}
	// A non-string config value counts as missing.
	if err := (Sink{Kind: KindSplunk, Config: map[string]any{"url": 42}}).Validate(); err == nil || err.Error() != "splunk_hec needs config.url" {
		t.Errorf("number url: %v", err)
	}
	if err := (Sink{Kind: KindSyslog, Config: map[string]any{}}).Validate(); err == nil || err.Error() != "syslog needs config.address" {
		t.Errorf("syslog without address: %v", err)
	}
}

func TestSplunkDefaultsAndElasticOptions(t *testing.T) {
	var c capture
	answer := `{"errors":false}`
	srv := c.server(t, func(string) (int, string) { return 200, answer })

	// Splunk without index and sourcetype config.
	s := Sink{Kind: KindSplunk, Config: map[string]any{"url": srv.URL + "/"}, AllowPrivate: true}
	if err := Deliver(context.Background(), s, sampleEvents()[:1]); err != nil {
		t.Fatal(err)
	}
	var ev map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(c.bodies[0])), &ev); err != nil {
		t.Fatal(err)
	}
	if _, ok := ev["index"]; ok || ev["sourcetype"] != "ocsf:guard-spec" || ev["source"] != "guard-spec" || ev["time"] != float64(1794130200) {
		t.Errorf("splunk event %v", ev)
	}
	if c.paths[0] != "/services/collector/event" {
		t.Errorf("path %s", c.paths[0])
	}

	// Elastic with a custom index and no API key.
	s = Sink{Kind: KindElastic, Config: map[string]any{"url": srv.URL, "index": "siem-a"}, AllowPrivate: true}
	evs := sampleEvents()[:1]
	if err := Deliver(context.Background(), s, evs); err != nil {
		t.Fatal(err)
	}
	if c.headers[1].Get("Authorization") != "" || c.headers[1].Get("Content-Type") != "application/x-ndjson" ||
		!strings.HasPrefix(c.headers[1].Get("User-Agent"), "guard-spec/") {
		t.Errorf("headers %v", c.headers[1])
	}
	lines := strings.Split(strings.TrimSpace(c.bodies[1]), "\n")
	var doc map[string]any
	_ = json.Unmarshal([]byte(lines[1]), &doc)
	if !strings.Contains(lines[0], `"_index":"siem-a"`) || doc["@timestamp"] != "2026-11-08T09:30:00.000Z" || doc["class_uid"] != float64(2004) {
		t.Errorf("bulk %q", c.bodies[1])
	}

	// An answer that is not JSON.
	answer = "<html>"
	if err := Deliver(context.Background(), s, evs); err == nil || !strings.HasPrefix(err.Error(), "elasticsearch: ") {
		t.Errorf("bad answer: %v", err)
	}
}

func TestHTTPSinkErrors(t *testing.T) {
	var c capture
	long := strings.Repeat("e", 500)
	srv := c.server(t, func(string) (int, string) { return 500, long })
	s := Sink{Kind: KindHTTP, Config: map[string]any{"url": srv.URL + "/in?token=secret-q"}, AllowPrivate: true}
	err := Deliver(context.Background(), s, sampleEvents()[:2])
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") || strings.Contains(err.Error(), "secret-q") ||
		!strings.HasSuffix(err.Error(), "…") || len(err.Error()) > 400 {
		t.Errorf("500: %v", err)
	}
	if c.headers[0].Get("Authorization") != "" {
		t.Errorf("Authorization sent without a secret: %v", c.headers[0])
	}
	var recs []map[string]any
	if json.Unmarshal([]byte(c.bodies[0]), &recs) != nil || len(recs) != 2 {
		t.Errorf("body %s", c.bodies[0])
	}

	// Nothing listening: a transport error without the URL's credentials.
	dead := httptest.NewServer(nil)
	dead.Close()
	s.Config["url"] = strings.Replace(dead.URL, "http://", "http://user:pw@", 1) + "/x?k=v"
	err = Deliver(context.Background(), s, sampleEvents()[:1])
	if err == nil || strings.Contains(err.Error(), "pw") || strings.Contains(err.Error(), "k=v") || strings.Contains(err.Error(), "Post ") {
		t.Errorf("unreachable: %v", err)
	}
}

func TestPostHelpers(t *testing.T) {
	if got := redactURL("https://u:p@h.example/p?q=1"); got != "https://h.example/p" {
		t.Errorf("redactURL = %q", got)
	}
	if got := redactURL("http://[::1"); got != "the sink" {
		t.Errorf("redactURL(bad) = %q", got)
	}
	if truncate("abc", 3) != "abc" || truncate("abcd", 3) != "abc…" {
		t.Error("truncate")
	}
	if _, err := post(context.Background(), nil, "http://bad host/", "text/plain", nil, nil); err == nil {
		t.Error("post accepted an invalid URL")
	}
	err := &net.OpError{Op: "dial"}
	if unwrap(err) != error(err) {
		t.Error("unwrap changed a non-url error")
	}
}

func TestSentinelTokenErrors(t *testing.T) {
	var c capture
	tokenAnswer := `{"expires_in":3600}`
	tokenCode := 200
	srv := c.server(t, func(path string) (int, string) {
		if strings.HasSuffix(path, "/oauth2/v2.0/token") {
			return tokenCode, tokenAnswer
		}
		return 204, ""
	})
	mk := func(tenant string) Sink {
		return Sink{Kind: KindSentinel, Secret: "cs", AllowPrivate: true, Config: map[string]any{
			"authority": srv.URL, "tenant_id": tenant, "client_id": "c-" + tenant, "endpoint": srv.URL,
			"dcr_id": "dcr", "stream": "Custom-X"}}
	}
	evs := sampleEvents()[:1]

	// No access_token in the answer.
	if err := Deliver(context.Background(), mk(uuid.NewString()), evs); err == nil || !strings.Contains(err.Error(), "no access_token") {
		t.Errorf("no token: %v", err)
	}
	// Entra ID refuses.
	tokenCode, tokenAnswer = 401, `{"error":"invalid_client"}`
	if err := Deliver(context.Background(), mk(uuid.NewString()), evs); err == nil || !strings.HasPrefix(err.Error(), "entra id token: ") ||
		!strings.Contains(err.Error(), "401") {
		t.Errorf("refused: %v", err)
	}
	// A token that expires within the minute is not reused.
	tokenCode, tokenAnswer = 200, `{"access_token":"short-lived","expires_in":30}`
	s := mk(uuid.NewString())
	before := len(c.paths)
	for range 2 {
		if err := Deliver(context.Background(), s, evs); err != nil {
			t.Fatal(err)
		}
	}
	tokens := 0
	for _, p := range c.paths[before:] {
		if strings.HasSuffix(p, "/oauth2/v2.0/token") {
			tokens++
		}
	}
	if tokens != 2 {
		t.Errorf("token requests = %d, want 2 (the token expires within a minute)", tokens)
	}

	// The token endpoint must pass the same address checks as the sink.
	priv := mk(uuid.NewString())
	priv.AllowPrivate = false
	priv.Config["endpoint"] = "https://x.ingest.monitor.azure.com"
	priv.Config["authority"] = "http://127.0.0.1:1"
	if _, err := sentinelToken(context.Background(), nil, priv); err == nil {
		t.Error("token from a private http authority without allow_private")
	}
}

func TestSyslogErrors(t *testing.T) {
	s := Sink{Kind: KindSyslog, AllowPrivate: true, Config: map[string]any{"address": "127.0.0.1:1", "ca_pem": "not a certificate"}}
	if err := Deliver(context.Background(), s, sampleEvents()[:1]); err == nil || !strings.Contains(err.Error(), "ca_pem holds no certificate") {
		t.Errorf("bad CA: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	s.Config = map[string]any{"address": addr}
	if err := Deliver(context.Background(), s, sampleEvents()[:1]); err == nil || !strings.HasPrefix(err.Error(), "syslog "+addr+": ") {
		t.Errorf("nothing listening: %v", err)
	}
	// Without a ctx deadline the dial still ends (connection refused).
	if err := syslogTLS(context.Background(), s, sampleEvents()[:1], []Record{Map(sampleEvents()[0])}); err == nil {
		t.Error("syslogTLS reached a closed port")
	}
}

func TestSyslogFormatting(t *testing.T) {
	if syslogSeverity(events.Critical) != 2 || syslogSeverity(events.Warning) != 4 || syslogSeverity(events.Info) != 6 || syslogSeverity("") != 6 {
		t.Error("syslogSeverity")
	}
	long := "activity.request.something_very_long_indeed"
	if got := sdName(long); got != long[:32] {
		t.Errorf("sdName = %q", got)
	}
	ev := events.Event{ID: uuid.New(), OrgID: uuid.New(), Type: events.SecurityMFALocked, Severity: events.Critical,
		OccurredAt: time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC), Attrs: map[string]any{"ip": "198.51.100.1", "user_id": "u=1\nx"}}
	msg := FormatSyslog(ev, Map(ev), "")
	if !strings.HasPrefix(msg, "<130>1 2026-01-02T03:04:05.006Z guard-spec guard-spec - security.mfa_locked - CEF:0|") {
		t.Errorf("syslog = %q", msg)
	}
	// The event type is the CEF name when the record has no finding title;
	// values are escaped.
	if !strings.Contains(msg, "|security.mfa_locked|security.mfa_locked|10|") || !strings.Contains(msg, `duid=u\=1\nx`) || !strings.Contains(msg, "src=198.51.100.1") {
		t.Errorf("CEF = %q", msg)
	}
	info := events.Event{ID: uuid.New(), OrgID: uuid.New(), Type: "x|y", Severity: events.Info, OccurredAt: time.Unix(0, 0)}
	if cef := CEF(info, Map(info)); !strings.Contains(cef, `|x\|y|x\|y|3|`) {
		t.Errorf("CEF info = %q", cef)
	}
}

func TestStrValues(t *testing.T) {
	m := map[string]any{"s": "v", "n": 502, "nil": nil}
	if str(m, "s") != "v" || str(m, "n") != "502" || str(m, "nil") != "" || str(m, "missing") != "" || str(nil, "s") != "" {
		t.Error("str")
	}
}
