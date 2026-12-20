// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package alerts

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// fakeTx is a pgx.Tx that answers Exec, Query and QueryRow from canned
// responses matched by a substring of the SQL, and records every statement.
// Statements without a response succeed with no rows.
type fakeTx struct {
	pgx.Tx // nil: any other method panics

	mu    sync.Mutex
	resp  []fakeResp
	calls []fakeCall
}

type fakeResp struct {
	match string
	rows  [][]any
	err   error
	// rowsErr is returned by Rows.Err after the rows were read.
	rowsErr error
	// fn computes the rows from the arguments, when set.
	fn func(args []any) [][]any
}

type fakeCall struct {
	sql  string
	args []any
}

// errScan in a row makes Scan fail on that row.
var errScan = errors.New("scan failed")

func (f *fakeTx) on(match string, rows ...[]any) *fakeTx {
	f.resp = append(f.resp, fakeResp{match: match, rows: rows})
	return f
}

func (f *fakeTx) fail(match string, err error) *fakeTx {
	f.resp = append([]fakeResp{{match: match, err: err}}, f.resp...)
	return f
}

func (f *fakeTx) onFunc(match string, fn func(args []any) [][]any) *fakeTx {
	f.resp = append(f.resp, fakeResp{match: match, fn: fn})
	return f
}

func (f *fakeTx) onRowsErr(match string, err error, rows ...[]any) *fakeTx {
	f.resp = append(f.resp, fakeResp{match: match, rows: rows, rowsErr: err})
	return f
}

func (f *fakeTx) find(sql string, args []any) fakeResp {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fakeCall{sql: sql, args: args})
	for _, r := range f.resp {
		if strings.Contains(sql, r.match) {
			if r.fn != nil {
				r.rows = r.fn(args)
			}
			return r
		}
	}
	return fakeResp{}
}

// called returns the recorded statements containing match.
func (f *fakeTx) called(match string) []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeCall
	for _, c := range f.calls {
		if strings.Contains(c.sql, match) {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	r := f.find(sql, args)
	return pgconn.CommandTag{}, r.err
}

func (f *fakeTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	r := f.find(sql, args)
	if r.err != nil {
		return nil, r.err
	}
	return &fakeRows{rows: r.rows, i: -1, err: r.rowsErr}, nil
}

func (f *fakeTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	r := f.find(sql, args)
	if r.err != nil {
		return fakeRow{err: r.err}
	}
	if len(r.rows) == 0 {
		return fakeRow{err: pgx.ErrNoRows}
	}
	return fakeRow{vals: r.rows[0]}
}

type fakeRow struct {
	vals []any
	err  error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	return scanInto(r.vals, dest)
}

type fakeRows struct {
	rows   [][]any
	i      int
	err    error
	failed error
}

func (r *fakeRows) Close()                                       {}
func (r *fakeRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *fakeRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *fakeRows) RawValues() [][]byte                          { return nil }
func (r *fakeRows) Conn() *pgx.Conn                              { return nil }
func (r *fakeRows) Values() ([]any, error)                       { return r.rows[r.i], nil }
func (r *fakeRows) TypeMap() *pgtype.Map                         { return nil }

func (r *fakeRows) Err() error {
	if r.failed != nil {
		return r.failed
	}
	return r.err
}

func (r *fakeRows) Next() bool {
	if r.failed != nil || r.i+1 >= len(r.rows) {
		return false
	}
	r.i++
	return true
}

func (r *fakeRows) Scan(dest ...any) error {
	if err := scanInto(r.rows[r.i], dest); err != nil {
		r.failed = err
		return err
	}
	return nil
}

// scanInto assigns vals to the pointers in dest: nil zeroes the target, and
// a value of T fills a *T target by allocating it.
func scanInto(vals []any, dest []any) error {
	if len(vals) != len(dest) {
		return fmt.Errorf("fake: %d values for %d targets", len(vals), len(dest))
	}
	for i, v := range vals {
		if err, ok := v.(error); ok {
			return err
		}
		dv := reflect.ValueOf(dest[i]).Elem()
		if v == nil {
			dv.Set(reflect.Zero(dv.Type()))
			continue
		}
		vv := reflect.ValueOf(v)
		switch {
		case vv.Type().AssignableTo(dv.Type()):
			dv.Set(vv)
		case dv.Kind() == reflect.Pointer && vv.Type().AssignableTo(dv.Type().Elem()):
			p := reflect.New(dv.Type().Elem())
			p.Elem().Set(vv)
			dv.Set(p)
		default:
			return fmt.Errorf("fake: cannot scan %T into %s", v, dv.Type())
		}
	}
	return nil
}

// closedPool is a pool that refuses every connection at once: the code
// paths that open a transaction on Engine.DB or Dispatcher.DB get an error
// without any network.
func closedPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), "postgres://guardspec@127.0.0.1:1/guardspec?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	return p
}
