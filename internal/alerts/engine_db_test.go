// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/guard-spec/guard-spec/internal/alerts/channels"
	"github.com/guard-spec/guard-spec/internal/events"
)

var (
	errBoom = errors.New("boom")
	testNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
)

func validRule(t *testing.T, r Rule) Rule {
	t.Helper()
	if r.ID == uuid.Nil {
		r.ID = uuid.New()
	}
	if r.Name == "" {
		r.Name = "burst"
	}
	if r.EventTypes == nil {
		r.EventTypes = []string{events.DetectionBlocked}
	}
	if err := Validate(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

// fireScenario is a batch of events over one rule with a recipient on
// Telegram and email, a second recipient who turned email off, and a shared
// webhook channel.
type fireScenario struct {
	org, u1, u2, ch, alert, project uuid.UUID
	evs                             []events.Event
	rule                            Rule
	tx                              *fakeTx
	e                               *Engine
}

func newFireScenario(t *testing.T) *fireScenario {
	s := &fireScenario{org: uuid.New(), u1: uuid.New(), u2: uuid.New(), ch: uuid.New(), alert: uuid.New(), project: uuid.New()}
	s.rule = validRule(t, Rule{Condition: `attrs.score >= 0.5`, GroupBy: []string{"attrs.category"}, Threshold: 2,
		ThrottleSeconds: 900, Recipients: Recipients{UserIDs: []uuid.UUID{s.u1}, Roles: []string{"admin"}},
		ChannelIDs: []uuid.UUID{s.ch}})
	t1, t2 := testNow.Add(-2*time.Minute), testNow.Add(-time.Minute)
	s.evs = []events.Event{
		{ID: uuid.New(), Type: events.DetectionBlocked, Severity: events.Warning, OccurredAt: t1, ProjectID: &s.project,
			Attrs: map[string]any{"score": 0.9, "category": "jailbreak", "request_id": "req-1"}},
		{ID: uuid.New(), Type: events.DetectionBlocked, Severity: events.Warning, OccurredAt: t2,
			Attrs: map[string]any{"score": 0.8, "category": "jailbreak"}},
		{ID: uuid.New(), Type: events.DetectionBlocked, Severity: events.Warning, OccurredAt: t2,
			Attrs: map[string]any{"score": 0.1, "category": "jailbreak"}},
		{ID: uuid.New(), Type: events.UpstreamError, Severity: events.Warning, OccurredAt: t2},
	}
	s.tx = (&fakeTx{}).
		on("count(*), min(occurred_at)", []any{2, t1, t2}).
		on("SELECT event_id FROM alert_rule_hits", []any{s.evs[1].ID}, []any{s.evs[0].ID}).
		on("SELECT id, first_at, sample_event_ids").
		on("INSERT INTO alerts", []any{s.alert}).
		on("max(last_notified_at)", []any{nil}).
		on("notify_seq + 1", []any{1}).
		on("SELECT DISTINCT m.user_id", []any{s.u1}, []any{s.u2}).
		on("LEFT JOIN user_channel_links",
			[]any{s.u1, "u1@example.com", channels.KindTelegram, "12345"},
			[]any{s.u1, "u1@example.com", channels.KindSlack, "U999"},
			[]any{s.u2, "u2@example.com", nil, nil}).
		on("FROM user_notification_prefs",
			[]any{s.u2, channels.KindEmail, false, events.Info},
			[]any{s.u1, channels.KindEmail, true, events.Warning}).
		on("FROM notification_channels", []any{s.ch, channels.KindWebhook,
			[]byte(`{"url":"https://hooks.example.com/secret/path?token=x"}`)}).
		on("SELECT count(*) FROM notification_outbox", []any{0}).
		on("SELECT id, type, occurred_at, attrs FROM events", []any{s.evs[0].ID, events.DetectionBlocked, t1,
			[]byte(`{"request_id":"req-1","score":0.9,"prompt":"secret text"}`)})
	s.e = &Engine{PublicURL: "https://gs.example.com/", Caps: Caps{Telegram: true, SMTP: true}, Lang: "en"}
	return s
}

func TestEvaluateFiresAndQueuesNotifications(t *testing.T) {
	s := newFireScenario(t)
	if err := s.e.evaluate(context.Background(), s.tx, s.org, []Rule{s.rule}, s.evs, testNow); err != nil {
		t.Fatal(err)
	}
	hits := s.tx.called("INSERT INTO alert_rule_hits")
	if len(hits) != 1 {
		t.Fatalf("hit inserts %d", len(hits))
	}
	if ids := hits[0].args[2].([]uuid.UUID); len(ids) != 2 || ids[0] != s.evs[0].ID || ids[1] != s.evs[1].ID {
		t.Fatalf("hit events %v", ids)
	}
	if keys := hits[0].args[3].([]string); keys[0] != "attrs.category=jailbreak" {
		t.Fatalf("dedupe keys %v", keys)
	}
	processed := s.tx.called("UPDATE events SET processed_at")
	if len(processed) != 1 || len(processed[0].args[0].([]uuid.UUID)) != 4 || processed[0].args[1] != testNow {
		t.Fatalf("processed %+v", processed)
	}
	ins := s.tx.called("INSERT INTO alerts")
	if len(ins) != 1 || ins[0].args[3] != "attrs.category=jailbreak" || ins[0].args[10] != 2 {
		t.Fatalf("alert insert %+v", ins)
	}
	if p := ins[0].args[5].(*uuid.UUID); p == nil || *p != s.project {
		t.Fatalf("project %v", p)
	}
	seq := s.tx.called("notify_seq + 1")
	if len(seq) != 1 || !strings.Contains(seq[0].sql, "last_notified_at") || len(seq[0].args) != 2 {
		t.Fatalf("firing must stamp last_notified_at: %+v", seq)
	}
	notes := s.tx.called("INSERT INTO notifications")
	if len(notes) != 2 || notes[0].args[1] != s.u1 || notes[1].args[1] != s.u2 || notes[0].args[2] != s.alert {
		t.Fatalf("in-app notifications %+v", notes)
	}
	if title := notes[0].args[3].(string); !strings.Contains(title, "burst") {
		t.Fatalf("title %q", title)
	}
	out := s.tx.called("INSERT INTO notification_outbox")
	type row struct{ kind, target string }
	var got []row
	keys := map[string]bool{}
	for _, c := range out {
		got = append(got, row{c.args[3].(string), c.args[6].(string)})
		key := c.args[9].(string)
		if !strings.HasPrefix(key, "gs1_") || keys[key] {
			t.Fatalf("idempotency key %q", key)
		}
		keys[key] = true
		if c.args[8] != testNow {
			t.Fatalf("next attempt %v", c.args[8])
		}
		var p channels.Payload
		if err := json.Unmarshal(c.args[7].([]byte), &p); err != nil {
			t.Fatal(err)
		}
		if p.EventID != key || p.State != "firing" || p.Count != 2 || p.Schema != channels.SchemaV1 {
			t.Fatalf("payload %+v", p)
		}
		if p.Links.Alert != "https://gs.example.com/ui/alerts/history?id="+s.alert.String() ||
			p.Links.Requests != "https://gs.example.com/ui/requests?q=req-1" {
			t.Fatalf("links %+v", p.Links)
		}
		if len(p.Samples) != 1 || p.Samples[0].Attrs["prompt"] != nil || p.Samples[0].Attrs["request_id"] != "req-1" {
			t.Fatalf("samples %+v", p.Samples)
		}
		if p.ProjectID == nil || *p.ProjectID != s.project.String() || p.Group["attrs.category"] != "jailbreak" {
			t.Fatalf("project/group %+v", p)
		}
	}
	want := []row{{channels.KindTelegram, "12345"}, {channels.KindEmail, "u1@example.com"},
		{channels.KindWebhook, "https://hooks.example.com"}}
	if len(got) != len(want) {
		t.Fatalf("deliveries %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("deliveries %v, want %v", got, want)
		}
	}
	var outboxNotify bool
	for _, c := range s.tx.called("pg_notify") {
		if c.args[0] == OutboxChannel && c.args[1] == s.org.String() {
			outboxNotify = true
		}
	}
	if !outboxNotify {
		t.Fatal("no NOTIFY on the outbox channel")
	}
}

func TestEvaluateSkipsBrokenConditionsAndOtherTypes(t *testing.T) {
	s := newFireScenario(t)
	bad := s.rule
	bad.ID = uuid.New()
	bad.ConditionCEL = "attrs.score >=" // does not compile
	other := validRule(t, Rule{EventTypes: []string{events.SecurityLoginFailed}})
	if err := s.e.evaluate(context.Background(), s.tx, s.org, []Rule{bad, other}, s.evs, testNow); err != nil {
		t.Fatal(err)
	}
	if n := len(s.tx.called("INSERT INTO alert_rule_hits")); n != 0 {
		t.Fatalf("hits written for a rule that does not compile: %d", n)
	}
	if n := len(s.tx.called("UPDATE events SET processed_at")); n != 1 {
		t.Fatalf("events still marked processed: %d", n)
	}
	if n := len(s.tx.called("INSERT INTO alerts")); n != 0 {
		t.Fatalf("alert opened: %d", n)
	}
}

func TestEvaluateErrors(t *testing.T) {
	for _, match := range []string{"INSERT INTO alert_rule_hits", "UPDATE events SET processed_at", "INSERT INTO alerts"} {
		t.Run(match, func(t *testing.T) {
			s := newFireScenario(t)
			s.tx.fail(match, errBoom)
			err := s.e.evaluate(context.Background(), s.tx, s.org, []Rule{s.rule}, s.evs, testNow)
			if !errors.Is(err, errBoom) {
				t.Fatalf("err %v", err)
			}
		})
	}
}

func TestFireBelowThresholdDoesNothing(t *testing.T) {
	s := newFireScenario(t)
	s.tx.resp = nil
	s.tx.on("count(*), min(occurred_at)", []any{1, testNow, testNow})
	tc := &touched{rule: &s.rule, key: "k"}
	if err := s.e.fire(context.Background(), s.tx, s.org, tc, testNow); err != nil {
		t.Fatal(err)
	}
	if n := len(s.tx.called("SELECT event_id")); n != 0 {
		t.Fatalf("samples read below threshold: %d", n)
	}
	// No hit at all in the window.
	s.tx.resp = nil
	s.tx.on("count(*), min(occurred_at)", []any{0, nil, nil})
	n, first, _, err := s.e.windowCount(context.Background(), s.tx, &s.rule, "k", testNow)
	if err != nil || n != 0 || !first.IsZero() {
		t.Fatalf("empty window %d %v %v", n, first, err)
	}
	if c := s.tx.called("count(*), min(occurred_at)"); c[0].args[2] != testNow.Add(-300*time.Second) {
		t.Fatalf("window start %v", c[0].args[2])
	}
}

func TestFireUpdatesTheFiringAlertAndThrottles(t *testing.T) {
	s := newFireScenario(t)
	old := uuid.New()
	s.tx.resp = append([]fakeResp{
		{match: "SELECT id, first_at, sample_event_ids", rows: [][]any{{s.alert, testNow.Add(-time.Hour), []uuid.UUID{old, s.evs[0].ID}}}},
		{match: "max(last_notified_at)", rows: [][]any{{testNow.Add(-10 * time.Second)}}},
	}, s.tx.resp...)
	tc := &touched{rule: &s.rule, key: "attrs.category=jailbreak", project: &s.project}
	if err := s.e.fire(context.Background(), s.tx, s.org, tc, testNow); err != nil {
		t.Fatal(err)
	}
	up := s.tx.called("count = GREATEST")
	if len(up) != 1 || up[0].args[0] != s.alert {
		t.Fatalf("update %+v", up)
	}
	if ids := up[0].args[3].([]uuid.UUID); len(ids) != 3 || ids[0] != old || ids[1] != s.evs[0].ID || ids[2] != s.evs[1].ID {
		t.Fatalf("samples %v", ids)
	}
	if n := len(s.tx.called("INSERT INTO alerts")); n != 0 {
		t.Fatalf("second alert opened: %d", n)
	}
	if n := len(s.tx.called("notify_seq")); n != 0 {
		t.Fatalf("notified inside the throttle window: %d", n)
	}
}

func TestFireLosesTheInsertRace(t *testing.T) {
	s := newFireScenario(t)
	s.tx.resp = append([]fakeResp{{match: "INSERT INTO alerts"}}, s.tx.resp...)
	tc := &touched{rule: &s.rule, key: "k"}
	if err := s.e.fire(context.Background(), s.tx, s.org, tc, testNow); err != nil {
		t.Fatal(err)
	}
	if n := len(s.tx.called("notify_seq")); n != 0 {
		t.Fatalf("notified an alert another transaction opened: %d", n)
	}
}

func TestFireErrors(t *testing.T) {
	cases := []struct {
		match    string
		existing bool
	}{
		{"count(*), min(occurred_at)", false},
		{"SELECT event_id FROM alert_rule_hits", false},
		{"SELECT id, first_at, sample_event_ids", false},
		{"INSERT INTO alerts", false},
		{"count = GREATEST", true},
		{"max(last_notified_at)", false},
		{"notify_seq + 1", false},
	}
	for _, tc := range cases {
		t.Run(tc.match, func(t *testing.T) {
			s := newFireScenario(t)
			if tc.existing {
				s.tx.resp = append([]fakeResp{{match: "SELECT id, first_at, sample_event_ids",
					rows: [][]any{{s.alert, testNow, []uuid.UUID{}}}}}, s.tx.resp...)
			}
			s.tx.fail(tc.match, errBoom)
			err := s.e.fire(context.Background(), s.tx, s.org, &touched{rule: &s.rule, key: "k"}, testNow)
			if !errors.Is(err, errBoom) {
				t.Fatalf("err %v", err)
			}
		})
	}
	// A failed sample query is an error too.
	s := newFireScenario(t)
	s.tx.resp = append([]fakeResp{{match: "SELECT event_id FROM alert_rule_hits", rows: [][]any{{errScan}}}}, s.tx.resp...)
	if err := s.e.fire(context.Background(), s.tx, s.org, &touched{rule: &s.rule, key: "k"}, testNow); !errors.Is(err, errScan) {
		t.Fatalf("err %v", err)
	}
}

func TestResolveClosesAlertsBelowThreshold(t *testing.T) {
	org := uuid.New()
	auto := validRule(t, Rule{Threshold: 2, AutoResolve: true})
	still := validRule(t, Rule{Threshold: 1})
	keep, closeAuto, orphan := uuid.New(), uuid.New(), uuid.New()
	sample := uuid.New()
	firing := func(id uuid.UUID, rule *uuid.UUID) []any {
		return []any{id, rule, "r", "k", []byte(`{"attrs.category":"x"}`), nil, events.Warning, testNow, testNow, 3,
			[]uuid.UUID{sample}}
	}
	tx := (&fakeTx{}).
		on("AND state = 'firing' AND NOT test", firing(keep, &still.ID), firing(closeAuto, &auto.ID), firing(orphan, nil)).
		onFunc("count(*), min(occurred_at)", func(args []any) [][]any {
			return [][]any{{1, testNow, testNow}} // one hit: enough for still, not for auto
		}).
		on("notify_seq + 1", []any{4}).
		on("SELECT count(*) FROM notification_outbox", []any{0})
	e := &Engine{}
	if err := e.resolve(context.Background(), tx, org, []Rule{auto, still}, testNow); err != nil {
		t.Fatal(err)
	}
	res := tx.called("SET state = 'resolved'")
	if len(res) != 2 || res[0].args[0] != closeAuto || res[1].args[0] != orphan || res[0].args[1] != testNow {
		t.Fatalf("resolved %+v", res)
	}
	seq := tx.called("notify_seq + 1")
	if len(seq) != 1 || seq[0].args[0] != closeAuto || len(seq[0].args) != 1 || strings.Contains(seq[0].sql, "last_notified_at") {
		t.Fatalf("resolved notification %+v", seq)
	}
	if n := len(tx.called("INSERT INTO notification_outbox")); n != 0 {
		t.Fatalf("deliveries without recipients: %d", n)
	}
	// The payload of the resolved notification reads the alert's samples.
	if q := tx.called("SELECT id, type, occurred_at, attrs FROM events"); len(q) != 1 || q[0].args[1].([]uuid.UUID)[0] != sample {
		t.Fatalf("samples query %+v", q)
	}
}

func TestResolveErrors(t *testing.T) {
	org := uuid.New()
	r := validRule(t, Rule{Threshold: 2, AutoResolve: true})
	for _, match := range []string{"AND state = 'firing'", "count(*), min(occurred_at)", "SET state = 'resolved'", "notify_seq"} {
		t.Run(match, func(t *testing.T) {
			tx := (&fakeTx{}).
				on("AND state = 'firing'", []any{uuid.New(), &r.ID, "r", "k", []byte(`{}`), nil, events.Warning, testNow,
					testNow, 1, []uuid.UUID{}}).
				on("count(*), min(occurred_at)", []any{0, nil, nil}).
				fail(match, errBoom)
			if err := (&Engine{}).resolve(context.Background(), tx, org, []Rule{r}, testNow); !errors.Is(err, errBoom) {
				t.Fatalf("err %v", err)
			}
		})
	}
}

// notifyTx answers every statement of notify for users without channels.
func notifyTx(users ...uuid.UUID) *fakeTx {
	tx := (&fakeTx{}).on("notify_seq + 1", []any{1}).on("SELECT count(*) FROM notification_outbox", []any{0})
	var rows [][]any
	var addrs [][]any
	for _, u := range users {
		rows = append(rows, []any{u})
		addrs = append(addrs, []any{u, u.String() + "@example.com", nil, nil})
	}
	tx.resp = append(tx.resp, fakeResp{match: "SELECT DISTINCT m.user_id", rows: rows},
		fakeResp{match: "LEFT JOIN user_channel_links", rows: addrs})
	return tx
}

func TestNotifyQuietHours(t *testing.T) {
	u := uuid.New()
	r := validRule(t, Rule{QuietHours: &QuietHours{TZ: "UTC", Start: "11:00", End: "13:00", Mode: "suppress"}})
	a := &alertRow{ID: uuid.New(), OrgID: uuid.New(), Severity: events.Warning, FirstAt: testNow, LastAt: testNow}
	e := &Engine{Caps: Caps{SMTP: true}}

	tx := notifyTx(u)
	if err := e.notify(context.Background(), tx, a, &r, "firing", testNow); err != nil {
		t.Fatal(err)
	}
	if s := tx.called("SET suppressed = true"); len(s) != 1 || s[0].args[0] != a.ID {
		t.Fatalf("suppressed %+v", s)
	}
	if len(tx.called("INSERT INTO notifications")) != 0 {
		t.Fatal("suppressed alert still notified")
	}
	tx = notifyTx(u).fail("SET suppressed", errBoom)
	if err := e.notify(context.Background(), tx, a, &r, "firing", testNow); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}

	r.QuietHours.Mode = "delay"
	tx = notifyTx(u)
	if err := e.notify(context.Background(), tx, a, &r, "firing", testNow); err != nil {
		t.Fatal(err)
	}
	out := tx.called("INSERT INTO notification_outbox")
	if len(out) != 1 || out[0].args[8] != time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC) {
		t.Fatalf("delayed delivery %+v", out)
	}
	if n := len(tx.called("INSERT INTO notifications")); n != 1 {
		t.Fatalf("in-app notifications %d", n)
	}
}

func TestNotifyOutboxLimit(t *testing.T) {
	users := []uuid.UUID{uuid.New(), uuid.New()}
	r := validRule(t, Rule{})
	a := &alertRow{ID: uuid.New(), OrgID: uuid.New(), Severity: events.Critical}
	tx := notifyTx(users...)
	tx.resp = append([]fakeResp{{match: "SELECT count(*) FROM notification_outbox", rows: [][]any{{MaxOutboxPerMinute}}}}, tx.resp...)
	if err := (&Engine{Caps: Caps{SMTP: true}}).notify(context.Background(), tx, a, &r, "firing", testNow); err != nil {
		t.Fatal(err)
	}
	if n := len(tx.called("INSERT INTO notification_outbox")); n != 0 {
		t.Fatalf("outbox rows past the limit: %d", n)
	}
	if n := len(tx.called("INSERT INTO notifications")); n != 2 {
		t.Fatalf("in-app notifications %d, want 2", n)
	}
}

func TestNotifyErrors(t *testing.T) {
	u, ch := uuid.New(), uuid.New()
	r := validRule(t, Rule{ChannelIDs: []uuid.UUID{ch}})
	matches := []string{"notify_seq + 1", "SELECT DISTINCT m.user_id", "LEFT JOIN user_channel_links",
		"FROM user_notification_prefs", "FROM notification_channels", "SELECT count(*) FROM notification_outbox",
		"SELECT id, type, occurred_at, attrs FROM events", "INSERT INTO notifications", "pg_notify",
		"INSERT INTO notification_outbox"}
	for _, match := range matches {
		t.Run(match, func(t *testing.T) {
			a := &alertRow{ID: uuid.New(), OrgID: uuid.New(), Severity: events.Warning, Samples: []uuid.UUID{uuid.New()}}
			tx := notifyTx(u).on("FROM notification_channels", []any{ch, channels.KindTeams, []byte(`{}`)}).fail(match, errBoom)
			if err := (&Engine{}).notify(context.Background(), tx, a, &r, "firing", testNow); !errors.Is(err, errBoom) {
				t.Fatalf("err %v", err)
			}
		})
	}
}

func TestPersonalChannels(t *testing.T) {
	org := uuid.New()
	u1, u2, u3, gone := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tx := (&fakeTx{}).
		on("LEFT JOIN user_channel_links",
			[]any{u1, "u1@example.com", channels.KindTelegram, "111"},
			[]any{u1, "u1@example.com", channels.KindSlack, "U1"},
			[]any{u1, "u1@example.com", channels.KindEmail, "alt@example.com"},
			[]any{u2, "u2@example.com", channels.KindSlack, "U2"},
			[]any{u3, "u3@example.com", nil, nil}).
		on("FROM user_notification_prefs",
			[]any{u2, channels.KindSlack, true, events.Critical},
			[]any{u3, channels.KindEmail, true, events.Info})
	e := &Engine{Caps: Caps{Telegram: true, Slack: true, SMTP: true}}
	got, err := e.personalChannels(context.Background(), tx, org, []uuid.UUID{u1, u2, u3, gone}, events.Warning)
	if err != nil {
		t.Fatal(err)
	}
	var list []string
	for _, d := range got {
		list = append(list, d.kind+":"+d.target+":"+d.userID.String()[:4])
	}
	want := []string{
		"telegram:111:" + u1.String()[:4], "slack:U1:" + u1.String()[:4], "email:alt@example.com:" + u1.String()[:4],
		"email:u2@example.com:" + u2.String()[:4], // slack below its minimum severity
		"email:u3@example.com:" + u3.String()[:4],
	}
	if strings.Join(list, ",") != strings.Join(want, ",") {
		t.Fatalf("deliveries\n got %v\nwant %v", list, want)
	}
	if p := tx.called("FROM user_notification_prefs"); p[0].args[0] != org {
		t.Fatalf("prefs not scoped to the org: %v", p[0].args)
	}
	// An instance without SMTP and Slack sends only Telegram.
	e.Caps = Caps{Telegram: true}
	got, _ = e.personalChannels(context.Background(), tx, org, []uuid.UUID{u1, u2}, events.Warning)
	if len(got) != 1 || got[0].kind != channels.KindTelegram {
		t.Fatalf("caps ignored: %+v", got)
	}
	if got, err := e.personalChannels(context.Background(), tx, org, nil, events.Warning); got != nil || err != nil {
		t.Fatalf("no users: %v %v", got, err)
	}
}

func TestPersonalChannelsRowErrors(t *testing.T) {
	u := uuid.New()
	cases := map[string]*fakeTx{
		"link scan":  (&fakeTx{}).on("LEFT JOIN user_channel_links", []any{u, errScan, nil, nil}),
		"link rows":  (&fakeTx{}).onRowsErr("LEFT JOIN user_channel_links", errScan),
		"pref query": (&fakeTx{}).fail("FROM user_notification_prefs", errScan),
		"pref scan":  (&fakeTx{}).on("FROM user_notification_prefs", []any{u, errScan, true, events.Info}),
		"pref rows":  (&fakeTx{}).onRowsErr("FROM user_notification_prefs", errScan),
	}
	for name, tx := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := (&Engine{}).personalChannels(context.Background(), tx, uuid.New(), []uuid.UUID{u}, events.Warning)
			if !errors.Is(err, errScan) {
				t.Fatalf("err %v", err)
			}
		})
	}
}

func TestSharedChannels(t *testing.T) {
	org, a, b := uuid.New(), uuid.New(), uuid.New()
	tx := (&fakeTx{}).on("FROM notification_channels",
		[]any{a, channels.KindPagerDuty, []byte(`{"region":"eu"}`)},
		[]any{b, channels.KindSlack, []byte(`not json`)})
	got, err := sharedChannels(context.Background(), tx, org, []uuid.UUID{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || *got[0].channelID != a || got[0].target != "events api (eu)" || got[1].target != "" || got[1].userID != nil {
		t.Fatalf("shared %+v", got)
	}
	if got, err := sharedChannels(context.Background(), tx, org, nil); got != nil || err != nil {
		t.Fatalf("no ids: %v %v", got, err)
	}
	bad := (&fakeTx{}).on("FROM notification_channels", []any{a, errScan, nil})
	if _, err := sharedChannels(context.Background(), bad, org, []uuid.UUID{a}); !errors.Is(err, errScan) {
		t.Fatalf("err %v", err)
	}
}

func TestChannelTarget(t *testing.T) {
	cases := []struct {
		kind string
		cfg  map[string]any
		want string
	}{
		{channels.KindTelegram, map[string]any{"chat_id": "-100"}, "-100"},
		{channels.KindSlack, map[string]any{"mode": "webhook", "url": "https://hooks.slack.com/x"}, "incoming webhook"},
		{channels.KindSlack, map[string]any{"mode": "bot", "channel": "#sec"}, "#sec"},
		{channels.KindTeams, map[string]any{"url": "https://x/y"}, "workflow"},
		{channels.KindPagerDuty, map[string]any{}, "events api (us)"},
		{channels.KindOpsgenie, map[string]any{"region": "eu"}, "alert api (eu)"},
		{channels.KindOpsgenie, map[string]any{"region": "ap"}, "alert api (us)"},
		{channels.KindWebhook, map[string]any{"url": "https://u:p@hook.example.com/t/abc?k=1"}, "https://hook.example.com"},
		{channels.KindA2A, map[string]any{"agent_card_url": "https://agent.example.com/.well-known/agent.json"}, "https://agent.example.com"},
		{channels.KindEmail, map[string]any{"to": []any{"a@example.com", 5, "b@example.com"}}, "a@example.com, b@example.com"},
		{channels.KindEmail, map[string]any{}, ""},
		{"carrier-pigeon", map[string]any{"chat_id": "x"}, ""},
	}
	for _, tc := range cases {
		if got := ChannelTarget(tc.kind, tc.cfg); got != tc.want {
			t.Errorf("%s %v: %q, want %q", tc.kind, tc.cfg, got, tc.want)
		}
	}
	long := make([]any, 40)
	for i := range long {
		long[i] = "someone.with.a.long.name@example.com"
	}
	if got := ChannelTarget(channels.KindEmail, map[string]any{"to": long}); len([]rune(got)) != 320 {
		t.Fatalf("email target not capped: %d", len(got))
	}
}

func TestPayloadWithoutSamples(t *testing.T) {
	r := validRule(t, Rule{})
	a := &alertRow{ID: uuid.New(), OrgID: uuid.New(), Severity: events.Info, Count: 1,
		FirstAt: testNow.In(time.FixedZone("x", 3600)), LastAt: testNow, Test: true}
	e := &Engine{PublicURL: "https://gs.example.com"}
	tx := &fakeTx{}
	p, err := e.payload(context.Background(), tx, a, &r, "resolved")
	if err != nil {
		t.Fatal(err)
	}
	if p.Group == nil || len(p.Samples) != 0 || p.ProjectID != nil || !p.Test || p.FirstAt.Location() != time.UTC {
		t.Fatalf("payload %+v", p)
	}
	if p.Links.Requests != "https://gs.example.com/ui/requests" || len(tx.calls) != 0 {
		t.Fatalf("links %+v, queries %d", p.Links, len(tx.calls))
	}
	a.Samples = []uuid.UUID{uuid.New()}
	for name, tx := range map[string]*fakeTx{
		"scan": (&fakeTx{}).on("FROM events", []any{uuid.New(), errScan, testNow, []byte(`{}`)}),
		"rows": (&fakeTx{}).onRowsErr("FROM events", errScan),
	} {
		if _, err := e.payload(context.Background(), tx, a, &r, "firing"); !errors.Is(err, errScan) {
			t.Fatalf("%s: err %v", name, err)
		}
	}
}

func ruleRow(id, org uuid.UUID, quiet, rcpt []byte) []any {
	return []any{id, org, "burst", true, []string{events.DetectionBlocked}, "", "", 2, 300, events.Warning, 900,
		nil, quiet, false, rcpt, nil, nil, testNow, testNow}
}

func TestScanRule(t *testing.T) {
	id, org := uuid.New(), uuid.New()
	r, err := ScanRule(fakeRow{vals: ruleRow(id, org, []byte(`{"tz":"UTC","start":"22:00","end":"07:00","mode":"delay"}`),
		[]byte(`{"user_ids":null}`))})
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != id || r.OrgID != org || r.Threshold != 2 || r.QuietHours == nil || r.QuietHours.Mode != "delay" {
		t.Fatalf("rule %+v", r)
	}
	if r.Recipients.UserIDs == nil || r.Recipients.GroupIDs == nil || r.Recipients.Roles == nil || r.GroupBy == nil ||
		r.ChannelIDs == nil {
		t.Fatalf("nil lists in %+v", r)
	}
	r, err = ScanRule(fakeRow{vals: ruleRow(id, org, []byte(`null`), []byte(`{}`))})
	if err != nil || r.QuietHours != nil {
		t.Fatalf("null quiet hours: %+v %v", r.QuietHours, err)
	}
	if _, err := ScanRule(fakeRow{vals: ruleRow(id, org, []byte(`{bad`), []byte(`{}`))}); err == nil {
		t.Fatal("bad quiet_hours accepted")
	}
	if _, err := ScanRule(fakeRow{vals: ruleRow(id, org, nil, []byte(`[`))}); err == nil {
		t.Fatal("bad recipients accepted")
	}
	if _, err := ScanRule(fakeRow{err: errBoom}); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}

	tx := (&fakeTx{}).on("FROM alert_rules", ruleRow(id, org, nil, []byte(`{}`)))
	rules, err := loadRules(context.Background(), tx, org)
	if err != nil || len(rules) != 1 || rules[0].ID != id {
		t.Fatalf("loadRules %+v %v", rules, err)
	}
	if c := tx.called("FROM alert_rules"); !strings.Contains(c[0].sql, "enabled") || c[0].args[0] != org {
		t.Fatalf("query %+v", c)
	}
	if _, err := loadRules(context.Background(), (&fakeTx{}).fail("FROM alert_rules", errBoom), org); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}
}

func TestLoadEvents(t *testing.T) {
	org, a, b, p := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tx := (&fakeTx{}).on("processed_at IS NULL",
		[]any{a, &p, events.DetectionBlocked, events.Warning, testNow, []byte(`{"score":0.5}`)},
		[]any{b, nil, events.UpstreamError, events.Critical, testNow, []byte(`oops`)})
	evs, err := loadEvents(context.Background(), tx, org)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[0].OrgID != org || *evs[0].ProjectID != p || evs[0].Attrs["score"] != 0.5 {
		t.Fatalf("events %+v", evs)
	}
	if evs[1].ProjectID != nil || evs[1].Attrs == nil || len(evs[1].Attrs) != 0 {
		t.Fatalf("unreadable attrs must read as empty: %+v", evs[1])
	}
	if c := tx.called("processed_at IS NULL"); c[0].args[1] != eventBatch {
		t.Fatalf("batch %v", c[0].args)
	}
	if _, err := loadEvents(context.Background(), (&fakeTx{}).fail("FROM events", errBoom), org); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}
	bad := (&fakeTx{}).on("FROM events", []any{a, nil, errScan, "", testNow, []byte(`{}`)})
	if _, err := loadEvents(context.Background(), bad, org); !errors.Is(err, errScan) {
		t.Fatalf("err %v", err)
	}
}

func TestPrune(t *testing.T) {
	org := uuid.New()
	tx := &fakeTx{}
	if err := prune(context.Background(), tx, org, testNow); err != nil {
		t.Fatal(err)
	}
	want := map[string]time.Duration{
		"DELETE FROM alert_rule_hits":     hitRetention,
		"DELETE FROM events":              EventRetention,
		"DELETE FROM notification_outbox": DeliveryRetention,
		"DELETE FROM notifications":       NotificationRetention,
	}
	if len(tx.calls) != len(want) {
		t.Fatalf("statements %d", len(tx.calls))
	}
	for match, keep := range want {
		c := tx.called(match)
		if len(c) != 1 || c[0].args[0] != org || c[0].args[1] != testNow.Add(-keep) {
			t.Fatalf("%s: %+v", match, c)
		}
	}
	if err := prune(context.Background(), (&fakeTx{}).fail("DELETE FROM events", errBoom), org, testNow); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}
}

func TestPruneDue(t *testing.T) {
	e := &Engine{}
	org, other := uuid.New(), uuid.New()
	if !e.pruneDue(org, testNow) {
		t.Fatal("first prune not due")
	}
	if e.pruneDue(org, testNow.Add(30*time.Second)) {
		t.Fatal("pruned twice within a minute")
	}
	if !e.pruneDue(other, testNow.Add(30*time.Second)) {
		t.Fatal("orgs share the prune clock")
	}
	if !e.pruneDue(org, testNow.Add(time.Minute)) {
		t.Fatal("prune not due after a minute")
	}
}

func TestConditionCache(t *testing.T) {
	e := &Engine{}
	r := validRule(t, Rule{Condition: `attrs.score > 0.5`, UpdatedAt: testNow})
	c1, err := e.condition(&r)
	if err != nil {
		t.Fatal(err)
	}
	if c2, _ := e.condition(&r); c2 != c1 {
		t.Fatal("condition compiled again for the same version")
	}
	r.UpdatedAt = testNow.Add(time.Second)
	r.Condition = `attrs.score > 0.9`
	if err := Validate(&r); err != nil {
		t.Fatal(err)
	}
	c3, err := e.condition(&r)
	if err != nil || c3 == c1 {
		t.Fatalf("updated rule kept the old condition: %v", err)
	}
	ok, err := c3.Match(context.Background(), Vars(&events.Event{Attrs: map[string]any{"score": 0.7}}))
	if err != nil || ok {
		t.Fatalf("new condition not used: %v %v", ok, err)
	}
	r.UpdatedAt = testNow.Add(2 * time.Second)
	r.ConditionCEL = "attrs.score >"
	if _, err := e.condition(&r); err == nil {
		t.Fatal("broken condition compiled")
	}
}

func TestResolveRecipientsSendsEmptyLists(t *testing.T) {
	org, u := uuid.New(), uuid.New()
	tx := (&fakeTx{}).on("SELECT DISTINCT m.user_id", []any{u})
	got, err := ResolveRecipients(context.Background(), tx, org, Recipients{})
	if err != nil || len(got) != 1 || got[0] != u {
		t.Fatalf("%v %v", got, err)
	}
	args := tx.calls[0].args
	if args[0] != org || args[1].([]uuid.UUID) == nil || args[2].([]string) == nil || args[3].([]uuid.UUID) == nil {
		t.Fatalf("nil arrays reach SQL: %#v", args)
	}
	if _, err := ResolveRecipients(context.Background(), (&fakeTx{}).fail("m.user_id", errBoom), org, Recipients{}); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}
}

func TestEngineClockAndDefaults(t *testing.T) {
	if got := (&Engine{Now: func() time.Time { return testNow }}).now(); got != testNow {
		t.Fatalf("injected clock ignored: %v", got)
	}
	if got := (&Engine{}).now(); time.Since(got) > time.Minute {
		t.Fatalf("wall clock %v", got)
	}
	p := DefaultPref(channels.KindSlack)
	if p.ChannelKind != channels.KindSlack || !p.Enabled || p.MinSeverity != events.Info {
		t.Fatalf("default pref %+v", p)
	}
}

func TestEngineWithoutDatabase(t *testing.T) {
	db := closedPool(t)
	e := &Engine{DB: db}
	n, err := e.ProcessOrg(context.Background(), uuid.New())
	if err == nil || n != 0 {
		t.Fatalf("ProcessOrg on a closed pool: %d %v", n, err)
	}
	id, err := e.FireTest(context.Background(), uuid.New(), uuid.New(), uuid.New())
	if err == nil || id != uuid.Nil {
		t.Fatalf("FireTest on a closed pool: %v %v", id, err)
	}
	if err := PruneOrg(context.Background(), db, uuid.New(), testNow); err == nil {
		t.Fatal("PruneOrg on a closed pool")
	}
}
