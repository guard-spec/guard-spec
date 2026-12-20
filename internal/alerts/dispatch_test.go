// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package alerts

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/guard-spec/guard-spec/internal/alerts/channels"
	"github.com/guard-spec/guard-spec/internal/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// fakeSender records the messages it gets and answers with res and err.
type fakeSender struct {
	mu          sync.Mutex
	got         []*channels.Message
	hadDeadline bool
	res         channels.Result
	err         error
}

func (s *fakeSender) Send(ctx context.Context, m *channels.Message) (channels.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, m)
	_, s.hadDeadline = ctx.Deadline()
	return s.res, s.err
}

func (s *fakeSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

// logCapture collects slog records (the worker reports failures only there).
type logCapture struct {
	mu    sync.Mutex
	msgs  []string
	nudge chan struct{}
}

func captureLogs(t *testing.T) *logCapture {
	t.Helper()
	h := &logCapture{nudge: make(chan struct{}, 1)}
	old := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })
	return h
}

func (h *logCapture) Enabled(context.Context, slog.Level) bool { return true }
func (h *logCapture) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *logCapture) WithGroup(string) slog.Handler            { return h }
func (h *logCapture) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.msgs = append(h.msgs, r.Message)
	h.mu.Unlock()
	select {
	case h.nudge <- struct{}{}:
	default:
	}
	return nil
}

func (h *logCapture) count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, m := range h.msgs {
		if m == msg {
			n++
		}
	}
	return n
}

// wait blocks until msg was logged n times.
func (h *logCapture) wait(t *testing.T, msg string, n int) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for h.count(msg) < n {
		select {
		case <-h.nudge:
		case <-deadline:
			t.Fatalf("%q logged %d times, want %d", msg, h.count(msg), n)
		}
	}
}

func deliveries(kind, result string) float64 {
	return testutil.ToFloat64(metrics.Deliveries.WithLabelValues(kind, result))
}

func TestDeliverOutcomes(t *testing.T) {
	org := uuid.New()
	allow, err := ParseSecretOrgs("WEBHOOK_SECRET_OTHER=webhook:" + uuid.New().String())
	if err != nil {
		t.Fatal(err)
	}
	forbidden := "WEBHOOK_SECRET_OTHER"
	cases := []struct {
		name     string
		err      error
		attempts int
		secret   *string
		result   string
		sent     bool
	}{
		{"sent", nil, 1, nil, "sent", true},
		{"permanent", &channels.Error{Permanent: true, Msg: "gone"}, 1, nil, "dead", true},
		{"temporary", errors.New("connection reset"), 1, nil, "retry", true},
		{"rate limited", &channels.Error{Status: 429, RetryAfter: time.Minute, Msg: "slow down"}, 2, nil, "retry", true},
		{"last attempt", &channels.Error{Status: 503, Msg: "down"}, MaxAttempts, nil, "dead", true},
		{"secret of another org", nil, 1, &forbidden, "dead", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			s := &fakeSender{res: channels.Result{Status: 200, RemoteID: "r1"}, err: tc.err}
			d := &Dispatcher{DB: closedPool(t), Senders: map[string]channels.Sender{channels.KindWebhook: s},
				Getenv: func(string) string { return "value" }, SecretOrgs: allow,
				Now: func() time.Time { return testNow }}
			ch := &ChannelRow{ID: uuid.New(), Kind: channels.KindWebhook, SecretEnv: tc.secret,
				Config: map[string]any{"url": "https://hook.example.com"}}
			before := deliveries(channels.KindWebhook, tc.result)
			d.deliver(context.Background(), org, &outboxRow{ID: uuid.New(), Kind: channels.KindWebhook, ChannelID: &ch.ID,
				channel: ch, Attempts: tc.attempts, Key: "gs1_k", Payload: channels.Payload{LastAt: testNow.Add(-time.Second)}})
			if got := deliveries(channels.KindWebhook, tc.result); got != before+1 {
				t.Fatalf("%s deliveries %v -> %v", tc.result, before, got)
			}
			if (s.count() == 1) != tc.sent {
				t.Fatalf("sender called %d times", s.count())
			}
			if tc.sent && (s.got[0].IdempotencyKey != "gs1_k" || s.got[0].Config["url"] != "https://hook.example.com") {
				t.Fatalf("message %+v", s.got[0])
			}
			if tc.result != "sent" && logs.count("alert delivery failed") != 1 {
				t.Fatal("failure not logged")
			}
			// The closed pool makes the result write fail, which is logged.
			if logs.count("alert delivery result not saved") != 1 {
				t.Fatal("failed result write not reported")
			}
		})
	}
}

func TestDeliverEmailChecksTheDailyCap(t *testing.T) {
	captureLogs(t)
	s := &fakeSender{}
	d := &Dispatcher{DB: closedPool(t), Senders: map[string]channels.Sender{channels.KindEmail: s}}
	before := deliveries(channels.KindEmail, "retry")
	d.deliver(context.Background(), uuid.New(), &outboxRow{ID: uuid.New(), Kind: channels.KindEmail, Target: "a@example.com",
		Attempts: 1})
	if s.count() != 0 {
		t.Fatal("email sent without checking the daily cap")
	}
	if got := deliveries(channels.KindEmail, "retry"); got != before+1 {
		t.Fatalf("a cap check that could not run must retry: %v -> %v", before, got)
	}
}

func TestDispatcherSend(t *testing.T) {
	s := &fakeSender{res: channels.Result{Status: 202}}
	d := &Dispatcher{Senders: map[string]channels.Sender{channels.KindTeams: s}}
	res, err := d.Send(context.Background(), &channels.Message{Kind: channels.KindTeams})
	if err != nil || res.Status != 202 || !s.hadDeadline {
		t.Fatalf("%+v %v deadline=%v", res, err, s.hadDeadline)
	}
	_, err = d.Send(context.Background(), &channels.Message{Kind: "fax"})
	var ce *channels.Error
	if !errors.As(err, &ce) || !ce.Permanent || !strings.Contains(ce.Msg, "fax") {
		t.Fatalf("unknown kind: %v", err)
	}
}

func TestTestChannel(t *testing.T) {
	org := uuid.New()
	s := &fakeSender{res: channels.Result{Status: 200}}
	d := &Dispatcher{DB: closedPool(t), Senders: map[string]channels.Sender{channels.KindWebhook: s, channels.KindTelegram: s,
		channels.KindEmail: s}, Getenv: func(string) string { return "" }}
	p := channels.Payload{EventID: "test-1", Test: true}
	ch := &ChannelRow{ID: uuid.New(), Kind: channels.KindWebhook, Config: map[string]any{"url": "https://h.example.com"}}
	res, err := d.TestChannel(context.Background(), org, ch, p)
	if err != nil || res.Status != 200 || s.count() != 1 || s.got[0].IdempotencyKey != "test-1" || !s.got[0].Payload.Test {
		t.Fatalf("%+v %v", res, err)
	}
	tg := &ChannelRow{ID: uuid.New(), Kind: channels.KindTelegram, Config: map[string]any{"chat_id": "1"}}
	if _, err := d.TestChannel(context.Background(), org, tg, p); err == nil || s.count() != 1 {
		t.Fatalf("unverified Telegram chat tested: %v", err)
	}
	em := &ChannelRow{ID: uuid.New(), Kind: channels.KindEmail}
	if _, err := d.TestChannel(context.Background(), org, em, p); err == nil || s.count() != 1 {
		t.Fatalf("email test without the database: %v", err)
	}
}

func TestDispatcherWithoutDatabase(t *testing.T) {
	d := &Dispatcher{DB: closedPool(t)}
	n, err := d.DispatchOrg(context.Background(), uuid.New())
	if err == nil || n != 0 {
		t.Fatalf("DispatchOrg on a closed pool: %d %v", n, err)
	}
	if err := d.checkEmailCap(context.Background(), uuid.New()); err == nil {
		t.Fatal("cap check passed without the database")
	}
	if d.emailCap() != DefaultEmailDailyCap {
		t.Fatalf("default cap %d", d.emailCap())
	}
	d.EmailDailyCap = 7
	if d.emailCap() != 7 {
		t.Fatalf("cap %d", d.emailCap())
	}
	if got := (&Dispatcher{Now: func() time.Time { return testNow }}).now(); got != testNow {
		t.Fatalf("clock %v", got)
	}
	if got := (&Dispatcher{}).now(); time.Since(got) > time.Minute {
		t.Fatalf("wall clock %v", got)
	}
}

func TestMessage(t *testing.T) {
	org := uuid.New()
	allow, err := ParseSecretOrgs("WEBHOOK_SECRET_MAIN=webhook:*")
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"WEBHOOK_SECRET_MAIN": "s3cret"}
	d := &Dispatcher{TelegramToken: "tg", SlackToken: "xoxb", SecretOrgs: allow, Lang: "vi",
		Getenv: func(k string) string { return env[k] }}

	// Personal deliveries use the instance tokens and the row's target.
	m, err := d.message(org, &outboxRow{Kind: channels.KindTelegram, Target: "42", Key: "k"})
	if err != nil || m.Secret != "tg" || m.Target != "42" || m.Lang != "vi" || m.IdempotencyKey != "k" {
		t.Fatalf("telegram %+v %v", m, err)
	}
	m, err = d.message(org, &outboxRow{Kind: channels.KindSlack, Target: "U1"})
	if err != nil || m.Secret != "xoxb" || m.Config["mode"] != "bot" {
		t.Fatalf("slack %+v %v", m, err)
	}
	m, err = d.message(org, &outboxRow{Kind: channels.KindEmail, Target: "a@example.com"})
	if err != nil || m.Secret != "" || m.Config != nil || m.Target != "a@example.com" {
		t.Fatalf("email %+v %v", m, err)
	}

	// A shared channel reads its secret_env when the org may name it.
	name := "WEBHOOK_SECRET_MAIN"
	ch := &ChannelRow{ID: uuid.New(), Kind: channels.KindWebhook, SecretEnv: &name, Config: map[string]any{"url": "u"}}
	m, err = d.message(org, &outboxRow{Kind: channels.KindWebhook, channel: ch})
	if err != nil || m.Secret != "s3cret" || m.Config["url"] != "u" || m.Target != "" {
		t.Fatalf("webhook %+v %v", m, err)
	}
	delete(env, name)
	var ce *channels.Error
	if _, err := d.message(org, &outboxRow{Kind: channels.KindWebhook, channel: ch}); !errors.As(err, &ce) ||
		!ce.Permanent || !strings.Contains(ce.Msg, "not set") {
		t.Fatalf("unset variable: %v", err)
	}
	slack := "SLACK_HOOK"
	ch.SecretEnv = &slack
	if _, err := d.message(org, &outboxRow{Kind: channels.KindWebhook, channel: ch}); !errors.As(err, &ce) || !ce.Permanent {
		t.Fatalf("variable of another kind: %v", err)
	}

	// A Telegram channel with its own bot token needs no /link.
	tgName := "TELEGRAM_BOT_TOKEN_OPS"
	allow, _ = ParseSecretOrgs(tgName + "=telegram:*")
	d.SecretOrgs = allow
	env[tgName] = "own-bot"
	tg := &ChannelRow{ID: uuid.New(), Kind: channels.KindTelegram, SecretEnv: &tgName, Config: map[string]any{"chat_id": "-1"}}
	if m, err := d.message(org, &outboxRow{Kind: channels.KindTelegram, channel: tg}); err != nil || m.Secret != "own-bot" {
		t.Fatalf("own bot %+v %v", m, err)
	}

	// An email channel keeps its language.
	em := &ChannelRow{ID: uuid.New(), Kind: channels.KindEmail, Config: map[string]any{"to": []any{"x@example.com"}, "lang": "en"},
		confirmed: []string{"x@example.com"}}
	if m, err := d.message(org, &outboxRow{Kind: channels.KindEmail, channel: em}); err != nil || m.Config["lang"] != "en" {
		t.Fatalf("email lang %+v %v", m, err)
	}
}

func TestScanChannel(t *testing.T) {
	id := uuid.New()
	env := "WEBHOOK_SECRET_X"
	c, err := ScanChannel(fakeRow{vals: []any{id, "ops", channels.KindWebhook, []byte(`{"url":"https://h"}`), &env, true,
		testNow, testNow, testNow}})
	if err != nil || c.ID != id || c.Name != "ops" || c.Config["url"] != "https://h" || *c.SecretEnv != env ||
		c.VerifiedAt == nil || !c.Enabled {
		t.Fatalf("%+v %v", c, err)
	}
	for _, raw := range [][]byte{[]byte(`null`), []byte(`{bad`)} {
		c, err = ScanChannel(fakeRow{vals: []any{id, "ops", channels.KindSlack, raw, nil, false, nil, testNow, testNow}})
		if err != nil || c.Config == nil || len(c.Config) != 0 || c.SecretEnv != nil || c.VerifiedAt != nil {
			t.Fatalf("%s: %+v %v", raw, c, err)
		}
	}
	if _, err := ScanChannel(fakeRow{err: errBoom}); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}
}

func TestEmailQueries(t *testing.T) {
	org, ch := uuid.New(), uuid.New()
	tx := (&fakeTx{}).
		on("FROM channel_email_addresses WHERE org_id = $1 AND channel_id", []any{"a@example.com"}, []any{"b@example.com"}).
		on("SELECT (SELECT count(*)", []any{12})
	got, err := ConfirmedAddresses(context.Background(), tx, org, ch)
	if err != nil || len(got) != 2 || got[1] != "b@example.com" {
		t.Fatalf("%v %v", got, err)
	}
	if c := tx.called("channel_email_addresses WHERE"); c[0].args[0] != org || c[0].args[1] != ch ||
		!strings.Contains(c[0].sql, "confirmed_at IS NOT NULL") {
		t.Fatalf("query %+v", c[0])
	}
	n, err := EmailsSentToday(context.Background(), tx, org, testNow)
	if err != nil || n != 12 {
		t.Fatalf("%d %v", n, err)
	}
	if c := tx.called("SELECT (SELECT count(*)"); c[0].args[1] != testNow.Add(-24*time.Hour) {
		t.Fatalf("since %v", c[0].args[1])
	}
	if _, err := ConfirmedAddresses(context.Background(), (&fakeTx{}).fail("channel_email", errBoom), org, ch); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}
}

func TestNotifyRead(t *testing.T) {
	user, id := uuid.New(), uuid.New()
	tx := &fakeTx{}
	if err := NotifyRead(context.Background(), tx, user, []uuid.UUID{id}, false); err != nil {
		t.Fatal(err)
	}
	c := tx.called("pg_notify")
	if len(c) != 1 || c[0].args[0] != NotificationsChannel || c[0].args[1] != user.String()+" read "+id.String() {
		t.Fatalf("%+v", c)
	}
	if err := NotifyRead(context.Background(), (&fakeTx{}).fail("pg_notify", errBoom), user, nil, true); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}
}

func newClosedWorker(t *testing.T, sem int) *Worker {
	db := closedPool(t)
	w := &Worker{DB: db, Engine: &Engine{DB: db}, Dispatcher: &Dispatcher{DB: db}}
	w.running, w.again = map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	w.sem = make(chan struct{}, sem)
	return w
}

func (w *Worker) idle() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.running) == 0 && len(w.again) == 0
}

func TestWorkerKickRunsAgainAfterTheRunInProgress(t *testing.T) {
	logs := captureLogs(t)
	w := newClosedWorker(t, 1)
	org := uuid.New()
	w.sem <- struct{}{} // all slots busy: the first run waits
	w.kick(context.Background(), org)
	w.kick(context.Background(), org) // marks the org for one more run
	w.kick(context.Background(), org) // still one more run, not two
	w.mu.Lock()
	again := w.again[org]
	w.mu.Unlock()
	if !again {
		t.Fatal("kick during a run did not ask for another")
	}
	<-w.sem
	w.wg.Wait()
	if n := logs.count("alert rules failed"); n != 2 {
		t.Fatalf("engine ran %d times, want 2", n)
	}
	if n := logs.count("alert dispatch failed"); n != 2 {
		t.Fatalf("dispatcher ran %d times, want 2", n)
	}
	if !w.idle() {
		t.Fatal("org still marked running")
	}
}

func TestWorkerKickStopsWithTheContext(t *testing.T) {
	logs := captureLogs(t)
	w := newClosedWorker(t, 1)
	w.sem <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.kick(ctx, uuid.New())
	w.wg.Wait()
	if !w.idle() || logs.count("alert rules failed") != 0 {
		t.Fatalf("cancelled kick: idle=%v logs=%v", w.idle(), logs.msgs)
	}
}

func TestWorkerRunPollsUntilCancelled(t *testing.T) {
	logs := captureLogs(t)
	db := closedPool(t)
	w := &Worker{DB: db, Engine: &Engine{DB: db}, Dispatcher: &Dispatcher{DB: db}, Poll: time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		w.Run(ctx)
		close(done)
	}()
	logs.wait(t, "alert worker poll failed", 2) // the first poll and one tick
	logs.wait(t, "LISTEN connection lost; reconnecting", 1)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestListenReturnsWhenCancelled(t *testing.T) {
	db := closedPool(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	Listen(ctx, db, []string{OutboxChannel}, func(string, string) { called = true })
	if called {
		t.Fatal("notification from a closed pool")
	}

	logs := captureLogs(t)
	ctx, cancel = context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		NewHub().Run(ctx, db)
		close(done)
	}()
	logs.wait(t, "LISTEN connection lost; reconnecting", 1)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Hub.Run did not return after cancel")
	}
}
