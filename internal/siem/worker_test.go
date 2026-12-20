// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package siem

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/guard-spec/guard-spec/internal/events"
)

type fakeResolver struct {
	secrets   map[string]string
	err       error
	private   bool
	gotOrg    uuid.UUID
	gotAsked  bool
	gotSecret string
}

func (r *fakeResolver) Secret(org uuid.UUID, env string) (string, error) {
	r.gotOrg, r.gotSecret = org, env
	if r.err != nil {
		return "", r.err
	}
	return r.secrets[env], nil
}

func (r *fakeResolver) AllowPrivate(org uuid.UUID, asked bool) bool {
	r.gotOrg, r.gotAsked = org, asked
	return r.private && asked
}

func TestStoredSink(t *testing.T) {
	org := uuid.New()
	env := "SPLUNK_TOKEN"
	st := Stored{OrgID: org, Kind: KindSplunk, Config: map[string]any{"url": "https://hec"}, SecretEnv: &env, AllowPrivate: true}

	r := &fakeResolver{secrets: map[string]string{env: "tok"}, private: true}
	s, err := st.Sink(r)
	if err != nil || s.Kind != KindSplunk || s.Secret != "tok" || !s.AllowPrivate || s.Config["url"] != "https://hec" {
		t.Fatalf("Sink = %+v, %v", s, err)
	}
	if r.gotOrg != org || !r.gotAsked || r.gotSecret != env {
		t.Errorf("resolver saw org %v asked %v env %q", r.gotOrg, r.gotAsked, r.gotSecret)
	}

	// The resolver decides about private addresses.
	r.private = false
	if s, _ := st.Sink(r); s.AllowPrivate {
		t.Error("private allowed against the resolver")
	}

	// A refused secret is an error.
	boom := errors.New("org may not use env secrets")
	if _, err := st.Sink(&fakeResolver{err: boom}); !errors.Is(err, boom) {
		t.Errorf("secret error: %v", err)
	}

	// No secret_env, or an empty one: the resolver is not asked.
	empty := ""
	for _, se := range []*string{nil, &empty} {
		st.SecretEnv = se
		r := &fakeResolver{err: boom}
		if s, err := st.Sink(r); err != nil || s.Secret != "" || r.gotSecret != "" {
			t.Errorf("no secret env: %+v, %v", s, err)
		}
	}
}

func TestStoredWanted(t *testing.T) {
	ev := func(typ, sev string) events.Event { return events.Event{Type: typ, Severity: sev} }
	cases := []struct {
		name  string
		st    Stored
		ev    events.Event
		wants bool
	}{
		{"everything", Stored{}, ev(events.DetectionFlagged, events.Info), true},
		{"below the minimum", Stored{MinSeverity: events.Warning}, ev(events.DetectionFlagged, events.Info), false},
		{"at the minimum", Stored{MinSeverity: events.Warning}, ev(events.DetectionFlagged, events.Warning), true},
		{"above the minimum", Stored{MinSeverity: events.Warning}, ev(events.SecurityMFALocked, events.Critical), true},
		{"exact type", Stored{EventTypes: []string{events.DetectionBlocked}}, ev(events.DetectionBlocked, events.Info), true},
		{"other type", Stored{EventTypes: []string{events.DetectionBlocked}}, ev(events.DetectionFlagged, events.Info), false},
		{"prefix", Stored{EventTypes: []string{"security."}}, ev(events.SecurityRoleChanged, events.Info), true},
		{"prefix needs the dot", Stored{EventTypes: []string{"security"}}, ev(events.SecurityRoleChanged, events.Info), false},
		{"prefix other family", Stored{EventTypes: []string{"config.", "security."}}, ev(events.DetectionBlocked, events.Critical), false},
		{"type and severity", Stored{EventTypes: []string{"security."}, MinSeverity: events.Critical}, ev(events.SecurityRoleChanged, events.Warning), false},
	}
	for _, c := range cases {
		if got := c.st.Wanted(c.ev); got != c.wants {
			t.Errorf("%s: Wanted = %v, want %v", c.name, got, c.wants)
		}
	}
}

func TestTestDelivery(t *testing.T) {
	var c capture
	srv := c.server(t, func(string) (int, string) { return 200, "" })
	org := uuid.New()
	s := Sink{Kind: KindHTTP, Config: map[string]any{"url": srv.URL}, Secret: "bearer-x", AllowPrivate: true}
	if err := Test(context.Background(), s, org, "actor-1"); err != nil {
		t.Fatal(err)
	}
	if c.headers[0].Get("Authorization") != "Bearer bearer-x" {
		t.Errorf("headers %v", c.headers[0])
	}
	var recs []map[string]any
	if err := json.Unmarshal([]byte(c.bodies[0]), &recs); err != nil || len(recs) != 1 {
		t.Fatalf("body %s: %v", c.bodies[0], err)
	}
	um := recs[0]["unmapped"].(map[string]any)
	if recs[0]["message"] != events.AlertTest || um["actor_id"] != "actor-1" || um["org_id"] != org.String() ||
		!strings.Contains(um["note"].(string), "SIEM export test") {
		t.Errorf("record %v", recs[0])
	}

	bad := Sink{Kind: KindHTTP, Config: map[string]any{}}
	if err := Test(context.Background(), bad, org, "a"); err == nil || !strings.HasPrefix(err.Error(), "test delivery: ") {
		t.Errorf("invalid sink: %v", err)
	}
}

// fakeRowQ answers Load's single QueryRow.
type fakeRowQ struct {
	sql  string
	args []any
	row  pgx.Row
}

func (f *fakeRowQ) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	f.sql, f.args = sql, args
	return f.row
}

type errRow struct{ err error }

func (r errRow) Scan(...any) error { return r.err }

type sinkRow struct{ st Stored }

func (r sinkRow) Scan(dest ...any) error {
	*dest[0].(*uuid.UUID) = r.st.ID
	*dest[1].(*uuid.UUID) = r.st.OrgID
	*dest[2].(*string) = r.st.Kind
	*dest[3].(*map[string]any) = r.st.Config
	*dest[4].(**string) = r.st.SecretEnv
	*dest[5].(*[]string) = r.st.EventTypes
	*dest[6].(*string) = r.st.MinSeverity
	*dest[7].(*bool) = r.st.AllowPrivate
	*dest[8].(*time.Time) = r.st.CursorAt
	*dest[9].(*uuid.UUID) = r.st.CursorID
	*dest[10].(*int) = r.st.Failures
	return nil
}

func TestLoad(t *testing.T) {
	org, id := uuid.New(), uuid.New()
	want := Stored{ID: id, OrgID: org, Kind: KindElastic, Config: map[string]any{"url": "https://es"}, EventTypes: []string{"security."},
		MinSeverity: events.Warning, CursorAt: time.Unix(100, 0), CursorID: uuid.New(), Failures: 3}
	q := &fakeRowQ{row: sinkRow{want}}
	got, err := Load(context.Background(), q, org, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != id || got.Kind != KindElastic || got.Failures != 3 || got.MinSeverity != events.Warning || got.CursorID != want.CursorID {
		t.Errorf("Load = %+v", got)
	}
	if !strings.Contains(q.sql, "FROM siem_sinks WHERE org_id = $1 AND id = $2") || q.args[0] != org || q.args[1] != id {
		t.Errorf("query %q %v", q.sql, q.args)
	}
	if _, err := Load(context.Background(), &fakeRowQ{row: errRow{pgx.ErrNoRows}}, org, id); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("missing sink: %v", err)
	}
}

// deadPool fails every connection: nothing listens on port 1. The paths
// that need a real database run in the integration tests of the control
// plane; these check that database errors are returned, not swallowed.
func deadPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://u:p@127.0.0.1:1/db?connect_timeout=2&sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestWorkerDatabaseErrors(t *testing.T) {
	ctx := context.Background()
	pool := deadPool(t)
	org, id := uuid.New(), uuid.New()

	if n, err := Once(ctx, pool, &fakeResolver{}, time.Now()); n != 0 || err == nil {
		t.Errorf("Once = %d, %v", n, err)
	}
	if n, err := deliverSink(ctx, pool, &fakeResolver{}, org, id, time.Now()); n != 0 || err == nil {
		t.Errorf("deliverSink = %d, %v", n, err)
	}
	if err := reschedule(ctx, pool, org, id, nil, nil); err == nil {
		t.Error("reschedule without a database succeeded")
	}
	n := 2
	if err := reschedule(ctx, pool, org, id, &cursor{time.Now(), uuid.New()}, &n); err == nil {
		t.Error("reschedule with a cursor without a database succeeded")
	}
	// fail returns the delivery error joined with the database error.
	cause := errors.New(strings.Repeat("x", 2000))
	for _, failures := range []int{1, 8, 100} {
		err := fail(ctx, pool, org, id, failures, cause)
		if !errors.Is(err, cause) || err.Error() == cause.Error() {
			t.Errorf("fail(%d) = %v", failures, err)
		}
	}

	// Run stops when ctx ends; with ctx already done it makes one pass.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	done := make(chan struct{})
	go func() { Run(cctx, pool, &fakeResolver{}, time.Hour); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
}
