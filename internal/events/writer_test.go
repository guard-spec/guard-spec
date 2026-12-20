// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package events

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/guard-spec/guard-spec/internal/metrics"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	dto "github.com/prometheus/client_model/go"
)

// fakeTx records the statement InsertTx sends. Methods other than Exec are
// not used and panic through the nil embedded interface.
type fakeTx struct {
	pgx.Tx
	sql  string
	args []any
	err  error
}

func (f *fakeTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.sql, f.args = sql, args
	return pgconn.NewCommandTag("INSERT 0 2"), f.err
}

func TestInsertTx(t *testing.T) {
	org, proj := uuid.New(), uuid.New()
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	evs := []Event{
		{ID: uuid.New(), OrgID: org, ProjectID: &proj, Type: DetectionBlocked, Severity: Critical, OccurredAt: at,
			Attrs: map[string]any{"score": 0.9, "categories": []string{"jailbreak"}}},
		{ID: uuid.New(), OrgID: org, Type: SecurityLoginFailed, Severity: Warning, OccurredAt: at.Add(time.Second)},
	}
	tx := &fakeTx{}
	if err := InsertTx(context.Background(), tx, org, evs); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tx.sql, "INSERT INTO events") || !strings.Contains(tx.sql, "ON CONFLICT (id) DO NOTHING") {
		t.Errorf("sql = %q", tx.sql)
	}
	if len(tx.args) != 7 || tx.args[0] != org {
		t.Fatalf("args = %v", tx.args)
	}
	ids := tx.args[1].([]uuid.UUID)
	projects := tx.args[2].([]*uuid.UUID)
	types := tx.args[3].([]string)
	sevs := tx.args[4].([]string)
	times := tx.args[5].([]time.Time)
	attrs := tx.args[6].([]string)
	if ids[0] != evs[0].ID || ids[1] != evs[1].ID {
		t.Errorf("ids = %v", ids)
	}
	if projects[0] == nil || *projects[0] != proj || projects[1] != nil {
		t.Errorf("projects = %v", projects)
	}
	if types[1] != SecurityLoginFailed || sevs[0] != Critical || !times[1].Equal(at.Add(time.Second)) {
		t.Errorf("types %v severities %v times %v", types, sevs, times)
	}
	var a0 map[string]any
	if err := json.Unmarshal([]byte(attrs[0]), &a0); err != nil || a0["score"] != 0.9 {
		t.Errorf("attrs[0] = %q (%v)", attrs[0], err)
	}
	if attrs[1] != "{}" {
		t.Errorf("nil attrs stored as %q, want {}", attrs[1])
	}

	// A database error is returned.
	boom := errors.New("insert failed")
	if err := InsertTx(context.Background(), &fakeTx{err: boom}, org, evs[:1]); !errors.Is(err, boom) {
		t.Errorf("exec error: %v", err)
	}
	// Attributes that do not marshal stop before the database.
	tx = &fakeTx{}
	bad := []Event{{ID: uuid.New(), Attrs: map[string]any{"ch": make(chan int)}}}
	if err := InsertTx(context.Background(), tx, org, bad); err == nil || tx.sql != "" {
		t.Errorf("unmarshalable attrs: err %v, sql %q", err, tx.sql)
	}
}

// deadPool fails every connection: nothing listens on port 1.
func deadPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://u:p@127.0.0.1:1/db?connect_timeout=2&sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestDBWriterWithoutDatabase(t *testing.T) {
	pool := deadPool(t)
	w := DBWriter(pool)
	a, b := uuid.New(), uuid.New()
	err := w(context.Background(), []Event{{OrgID: a, Type: AlertTest}, {OrgID: b, Type: AlertTest}, {OrgID: a, Type: AlertTest}})
	if err == nil {
		t.Fatal("DBWriter without a database succeeded")
	}
	if err := w(context.Background(), nil); err != nil {
		t.Errorf("empty batch: %v", err)
	}
	if err := Insert(context.Background(), pool, a, []Event{{OrgID: a}}); err == nil {
		t.Error("Insert without a database succeeded")
	}
}

func counter(c interface {
	Write(*dto.Metric) error
}) float64 {
	var m dto.Metric
	_ = c.Write(&m)
	return m.GetCounter().GetValue()
}

func TestNewDefaultsAndFailedWrites(t *testing.T) {
	// No Write: the DB writer over a dead pool, so the batch is dropped
	// and counted under the default source.
	before := counter(metrics.EventsDropped.WithLabelValues("unknown"))
	e := New(deadPool(t), Config{})
	if e.cfg.Buffer != DefaultBuffer || e.cfg.Batch != DefaultBatch || e.cfg.FlushEvery != DefaultFlushEvery || e.cfg.Source != "unknown" {
		t.Fatalf("defaults = %+v", e.cfg)
	}
	org := uuid.New()
	for range 2 {
		if !e.Emit(Event{OrgID: org, Type: AlertTest}) {
			t.Fatal("dropped on emit")
		}
	}
	// Events without an org or a type are refused.
	if e.Emit(Event{Type: AlertTest}) || e.Emit(Event{OrgID: org}) {
		t.Error("incomplete event accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	e.Close(ctx)
	if got := counter(metrics.EventsDropped.WithLabelValues("unknown")) - before; got != 2 {
		t.Errorf("dropped %v, want 2", got)
	}
	// Close is idempotent.
	e.Close(context.Background())
}

func TestWrittenCounterAndCloseTimeout(t *testing.T) {
	before := counter(metrics.EventsWritten.WithLabelValues("test_written"))
	e := New(nil, Config{Source: "test_written", FlushEvery: time.Hour, Write: func(context.Context, []Event) error { return nil }})
	e.Emit(Event{OrgID: uuid.New(), Type: AlertTest, Severity: Warning})
	e.Close(context.Background())
	if got := counter(metrics.EventsWritten.WithLabelValues("test_written")) - before; got != 1 {
		t.Errorf("written %v, want 1 (flushed on close)", got)
	}

	// Close returns when ctx ends even if the writer is stuck.
	release := make(chan struct{})
	stuck := New(nil, Config{Source: "test_stuck", Batch: 1, Write: func(context.Context, []Event) error { <-release; return nil }})
	stuck.Emit(Event{OrgID: uuid.New(), Type: AlertTest})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	stuck.Close(ctx)
	if time.Since(start) > 5*time.Second {
		t.Error("Close did not honour ctx")
	}
	close(release)
	stuck.Close(context.Background())
}
