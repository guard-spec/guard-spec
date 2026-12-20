// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package datakey

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// keyRow is a row of org_data_keys.
type keyRow struct {
	id, org uuid.UUID
	kek     string
	wrapped []byte
	active  bool
}

// fakeDB answers the statements Store sends, over an in-memory
// org_data_keys table.
type fakeDB struct {
	mu      sync.Mutex
	rows    []*keyRow
	queries int
	// queryErr fails every QueryRow; execErr fails every Exec.
	queryErr, execErr error
	// racer, when set, is inserted by "another process" just before the
	// next INSERT, so that the INSERT hits the unique index.
	racer *keyRow
}

type fakeRow struct {
	vals []any
	err  error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.vals) {
		return fmt.Errorf("scan: %d destinations for %d values", len(dest), len(r.vals))
	}
	for i, d := range dest {
		switch d := d.(type) {
		case *uuid.UUID:
			*d = r.vals[i].(uuid.UUID)
		case *string:
			*d = r.vals[i].(string)
		case *[]byte:
			*d = append([]byte(nil), r.vals[i].([]byte)...)
		default:
			return fmt.Errorf("scan: unexpected %T", d)
		}
	}
	return nil
}

func (f *fakeDB) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries++
	if f.queryErr != nil {
		return fakeRow{err: f.queryErr}
	}
	org := args[0].(uuid.UUID)
	for _, r := range f.rows {
		if r.org != org {
			continue
		}
		switch {
		case strings.HasPrefix(sql, "SELECT id, kek_id, wrapped") && strings.HasSuffix(sql, "AND active"):
			if r.active {
				return fakeRow{vals: []any{r.id, r.kek, r.wrapped}}
			}
		case strings.HasPrefix(sql, "SELECT id, kek_id, wrapped"):
			if r.id == args[1].(uuid.UUID) {
				return fakeRow{vals: []any{r.id, r.kek, r.wrapped}}
			}
		case strings.HasPrefix(sql, "SELECT kek_id, wrapped"):
			if r.id == args[1].(uuid.UUID) {
				return fakeRow{vals: []any{r.kek, r.wrapped}}
			}
		}
	}
	return fakeRow{err: pgx.ErrNoRows}
}

func (f *fakeDB) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.execErr != nil {
		return pgconn.CommandTag{}, f.execErr
	}
	switch {
	case strings.HasPrefix(sql, "INSERT INTO org_data_keys"):
		if f.racer != nil {
			f.rows = append(f.rows, f.racer)
			f.racer = nil
		}
		org := args[1].(uuid.UUID)
		for _, r := range f.rows {
			if r.org == org && r.active {
				return pgconn.NewCommandTag("INSERT 0 0"), nil
			}
		}
		f.rows = append(f.rows, &keyRow{id: args[0].(uuid.UUID), org: org, kek: args[2].(string), wrapped: args[3].([]byte), active: true})
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case strings.HasPrefix(sql, "UPDATE org_data_keys SET active = false"):
		n := 0
		for _, r := range f.rows {
			if r.org == args[0].(uuid.UUID) && r.active {
				r.active = false
				n++
			}
		}
		return pgconn.NewCommandTag(fmt.Sprintf("UPDATE %d", n)), nil
	case strings.HasPrefix(sql, "UPDATE org_data_keys SET kek_id"):
		for _, r := range f.rows {
			if r.org == args[0].(uuid.UUID) && r.id == args[1].(uuid.UUID) {
				r.kek, r.wrapped = args[2].(string), args[3].([]byte)
				return pgconn.NewCommandTag("UPDATE 1"), nil
			}
		}
		return pgconn.NewCommandTag("UPDATE 0"), nil
	}
	return pgconn.CommandTag{}, fmt.Errorf("unexpected statement %q", sql)
}

func (f *fakeDB) find(id uuid.UUID) *keyRow {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rows {
		if r.id == id {
			return r
		}
	}
	return nil
}

func (f *fakeDB) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.queries
}

// renamedKEK gives a KEK another id, e.g. to look like a Vault key.
type renamedKEK struct {
	KEK
	id string
}

func (k renamedKEK) ID() string { return k.id }

// brokenKEK fails or returns a key of the wrong length.
type brokenKEK struct {
	id                 string
	wrapErr, unwrapErr error
	short              bool
}

func (k brokenKEK) ID() string { return k.id }
func (k brokenKEK) Wrap(context.Context, []byte, []byte) ([]byte, error) {
	return []byte("w"), k.wrapErr
}
func (k brokenKEK) Unwrap(context.Context, []byte, []byte) ([]byte, error) {
	if k.short {
		return []byte("sixteen bytes!!!!"), nil
	}
	return nil, k.unwrapErr
}

func localRing(t *testing.T, n int) (*Keyring, []KEK) {
	t.Helper()
	var specs []string
	for i := range n {
		specs = append(specs, fmt.Sprintf("k%d:%s", i, key(t)))
	}
	keys, err := ParseLocal(strings.Join(specs, ","))
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewKeyring(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return ring, keys
}

func TestStoreActiveCreatesAndCaches(t *testing.T) {
	ctx := context.Background()
	ring, _ := localRing(t, 1)
	db := &fakeDB{}
	s := NewStore(ring)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	org := uuid.New()

	d, err := s.Active(ctx, db, org)
	if err != nil {
		t.Fatal(err)
	}
	if d.OrgID != org {
		t.Fatalf("DEK of org %v", d.OrgID)
	}
	row := db.find(d.ID)
	if row == nil || !row.active || row.kek != "local:k0" || len(row.wrapped) == 0 {
		t.Fatalf("stored row = %+v", row)
	}

	// Served from the cache within the TTL.
	q := db.count()
	if d2, err := s.Active(ctx, db, org); err != nil || d2 != d || db.count() != q {
		t.Fatalf("cached Active: %v %v, queries %d -> %d", d2, err, q, db.count())
	}

	// After the TTL (default 10 minutes) it is loaded, not created again.
	now = now.Add(11 * time.Minute)
	d3, err := s.Active(ctx, db, org)
	if err != nil || d3 == d || d3.ID != d.ID || db.count() != q+1 {
		t.Fatalf("reload: %v %v", d3, err)
	}
	if len(db.rows) != 1 {
		t.Fatalf("%d rows, want 1", len(db.rows))
	}

	// A custom TTL applies.
	s.TTL = time.Second
	now = now.Add(2 * time.Second)
	if _, err := s.Active(ctx, db, org); err != nil || db.count() != q+2 {
		t.Fatalf("custom TTL: queries %d, err %v", db.count(), err)
	}

	// The loaded key opens what the created one sealed.
	aad := ContentAAD(org, "request_content", "x")
	sealed, err := d.Seal("hello", aad)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d3.Open(sealed, aad); err != nil || got != "hello" {
		t.Fatalf("open with the reloaded key: %q %v", got, err)
	}
}

func TestStoreActiveLosesRace(t *testing.T) {
	ctx := context.Background()
	ring, keys := localRing(t, 1)
	org := uuid.New()
	// The winner's key, wrapped like Store would wrap it.
	winnerID := uuid.New()
	raw := []byte("0123456789abcdef0123456789abcdef")
	wrapped, err := keys[0].Wrap(ctx, raw, dekAAD(org, winnerID))
	if err != nil {
		t.Fatal(err)
	}
	db := &fakeDB{racer: &keyRow{id: winnerID, org: org, kek: keys[0].ID(), wrapped: wrapped, active: true}}
	d, err := NewStore(ring).Active(ctx, db, org)
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != winnerID || len(db.rows) != 1 {
		t.Fatalf("got key %v (%d rows), want the winner %v", d.ID, len(db.rows), winnerID)
	}
}

func TestStoreActiveErrors(t *testing.T) {
	ctx := context.Background()
	ring, _ := localRing(t, 1)
	org := uuid.New()

	boom := errors.New("db down")
	if _, err := NewStore(ring).Active(ctx, &fakeDB{queryErr: boom}, org); !errors.Is(err, boom) {
		t.Errorf("query error: %v", err)
	}
	if _, err := NewStore(ring).Active(ctx, &fakeDB{execErr: boom}, org); !errors.Is(err, boom) {
		t.Errorf("insert error: %v", err)
	}

	vaultDown, _ := NewKeyring(brokenKEK{id: "vault:transit/k", wrapErr: errors.New("sealed")})
	_, err := NewStore(vaultDown).Active(ctx, &fakeDB{}, org)
	if err == nil || !strings.Contains(err.Error(), "wrap a new data key with vault:transit/k") {
		t.Errorf("wrap error: %v", err)
	}
}

func TestStoreGetAndOpen(t *testing.T) {
	ctx := context.Background()
	ring, _ := localRing(t, 1)
	db := &fakeDB{}
	s := NewStore(ring)
	org, other := uuid.New(), uuid.New()
	d, err := s.Active(ctx, db, org)
	if err != nil {
		t.Fatal(err)
	}
	aad := ContentAAD(org, "response_content", "h")
	sealed, _ := d.Seal("secret body", aad)

	// Plain text passes through without the database.
	q := db.count()
	if got, err := s.Open(ctx, db, org, "plain text", aad); err != nil || got != "plain text" || db.count() != q {
		t.Errorf("plain: %q %v", got, err)
	}
	if _, err := s.Open(ctx, db, org, Prefix+"broken", aad); err == nil {
		t.Error("malformed value opened")
	}
	// Cached by id.
	if got, err := s.Open(ctx, db, org, sealed, aad); err != nil || got != "secret body" || db.count() != q {
		t.Errorf("cached open: %q %v (queries %d -> %d)", got, err, q, db.count())
	}
	// A fresh store loads it by id.
	fresh := NewStore(ring)
	if got, err := fresh.Open(ctx, db, org, sealed, aad); err != nil || got != "secret body" {
		t.Errorf("loaded open: %q %v", got, err)
	}
	// The cached key of another organization is not handed out.
	if _, err := s.Get(ctx, db, other, d.ID); !errors.Is(err, ErrKeyDestroyed) {
		t.Errorf("other org: %v", err)
	}
	// A deleted key.
	if _, err := fresh.Open(ctx, db, org, Prefix+uuid.NewString()+":AAAA", aad); !errors.Is(err, ErrKeyDestroyed) {
		t.Errorf("deleted key: %v", err)
	}
	boom := errors.New("db down")
	if _, err := NewStore(ring).Get(ctx, &fakeDB{queryErr: boom}, org, d.ID); !errors.Is(err, boom) {
		t.Errorf("query error: %v", err)
	}
}

func TestStoreLoadErrors(t *testing.T) {
	ctx := context.Background()
	ring, keys := localRing(t, 2)
	org := uuid.New()
	id := uuid.New()

	// Wrapped by a KEK that is not configured.
	db := &fakeDB{rows: []*keyRow{{id: id, org: org, kek: "local:gone", wrapped: []byte("x"), active: true}}}
	_, err := NewStore(ring).Get(ctx, db, org, id)
	if err == nil || !strings.Contains(err.Error(), "local:gone, which is not configured") ||
		!strings.Contains(err.Error(), "configured: local:k0, local:k1") {
		t.Errorf("unknown KEK: %v", err)
	}

	// The wrapped key does not unwrap (moved to another org).
	wrapped, _ := keys[0].Wrap(ctx, make([]byte, 32), dekAAD(uuid.New(), id))
	db = &fakeDB{rows: []*keyRow{{id: id, org: org, kek: keys[0].ID(), wrapped: wrapped, active: true}}}
	if _, err := NewStore(ring).Active(ctx, db, org); err == nil || !strings.Contains(err.Error(), "unwrap "+id.String()) {
		t.Errorf("bad unwrap: %v", err)
	}

	// The KEK returns a key that is not an AES key.
	odd, _ := NewKeyring(brokenKEK{id: "odd", short: true})
	db = &fakeDB{rows: []*keyRow{{id: id, org: org, kek: "odd", wrapped: []byte("x"), active: true}}}
	if _, err := NewStore(odd).Get(ctx, db, org, id); err == nil {
		t.Error("a 17-byte key was accepted")
	}
}

func TestStoreRotate(t *testing.T) {
	ctx := context.Background()
	ring, _ := localRing(t, 1)
	db := &fakeDB{}
	s := NewStore(ring)
	org := uuid.New()
	old, err := s.Active(ctx, db, org)
	if err != nil {
		t.Fatal(err)
	}
	aad := ContentAAD(org, "request_content", "h")
	sealedOld, _ := old.Seal("old", aad)

	newID, err := s.Rotate(ctx, db, org)
	if err != nil {
		t.Fatal(err)
	}
	if newID == old.ID || db.find(old.ID).active || !db.find(newID).active {
		t.Fatalf("rotate: new %v, rows %+v", newID, db.rows)
	}
	// The active cache was dropped: Active returns the new key.
	cur, err := s.Active(ctx, db, org)
	if err != nil || cur.ID != newID {
		t.Fatalf("Active after rotate = %v, %v", cur, err)
	}
	// The old key still opens old values.
	if got, err := s.Open(ctx, db, org, sealedOld, aad); err != nil || got != "old" {
		t.Errorf("old value after rotate: %q %v", got, err)
	}

	if _, err := s.Rotate(ctx, &fakeDB{execErr: errors.New("down")}, org); err == nil {
		t.Error("rotate with the database down")
	}
	vaultDown, _ := NewKeyring(brokenKEK{id: "v", wrapErr: errors.New("sealed")})
	if _, err := NewStore(vaultDown).Rotate(ctx, &fakeDB{}, org); err == nil {
		t.Error("rotate with the KEK down")
	}
}

func TestStoreRewrap(t *testing.T) {
	ctx := context.Background()
	oldRing, oldKeys := localRing(t, 1)
	db := &fakeDB{}
	org := uuid.New()
	d, err := NewStore(oldRing).Active(ctx, db, org)
	if err != nil {
		t.Fatal(err)
	}
	aad := ContentAAD(org, "request_content", "h")
	sealed, _ := d.Seal("payload", aad)

	// Same KEK: nothing to do.
	if done, err := NewStore(oldRing).Rewrap(ctx, db, org, d.ID); done || err != nil {
		t.Fatalf("same KEK: %v %v", done, err)
	}

	// A new active KEK in front of the old one.
	newKeys, _ := ParseLocal("new:" + key(t))
	ring, _ := NewKeyring(newKeys[0], oldKeys[0])
	before := append([]byte(nil), db.find(d.ID).wrapped...)
	done, err := NewStore(ring).Rewrap(ctx, db, org, d.ID)
	if err != nil || !done {
		t.Fatalf("rewrap: %v %v", done, err)
	}
	row := db.find(d.ID)
	if row.kek != "local:new" || string(row.wrapped) == string(before) {
		t.Fatalf("row after rewrap = %+v", row)
	}
	// Only the new KEK is needed now.
	onlyNew, _ := NewKeyring(newKeys[0])
	if got, err := NewStore(onlyNew).Open(ctx, db, org, sealed, aad); err != nil || got != "payload" {
		t.Fatalf("open after rewrap: %q %v", got, err)
	}

	// A Vault key is rewrapped even when it is already active, so that a
	// new key version in Vault is used.
	vault := renamedKEK{KEK: newKeys[0], id: "vault:transit/k"}
	row.kek = vault.id
	vaultRing, _ := NewKeyring(vault)
	if done, err := NewStore(vaultRing).Rewrap(ctx, db, org, d.ID); !done || err != nil {
		t.Errorf("vault rewrap: %v %v", done, err)
	}

	// Errors: unknown row, unknown KEK, unwrap and wrap failures, update failure.
	if _, err := NewStore(ring).Rewrap(ctx, db, org, uuid.New()); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("unknown row: %v", err)
	}
	row.kek = "local:gone"
	if _, err := NewStore(ring).Rewrap(ctx, db, org, d.ID); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("unknown KEK: %v", err)
	}
	row.kek = "bad"
	bad, _ := NewKeyring(newKeys[0], brokenKEK{id: "bad", unwrapErr: errors.New("nope")})
	if _, err := NewStore(bad).Rewrap(ctx, db, org, d.ID); err == nil || err.Error() != "nope" {
		t.Errorf("unwrap failure: %v", err)
	}
	row.kek = "local:new"
	wrapFail, _ := NewKeyring(brokenKEK{id: "w", wrapErr: errors.New("sealed")}, newKeys[0])
	if _, err := NewStore(wrapFail).Rewrap(ctx, db, org, d.ID); err == nil || err.Error() != "sealed" {
		t.Errorf("wrap failure: %v", err)
	}
	row.kek = oldKeys[0].ID()
	row.wrapped = before
	db.execErr = errors.New("update failed")
	if _, err := NewStore(ring).Rewrap(ctx, db, org, d.ID); err == nil || err.Error() != "update failed" {
		t.Errorf("update failure: %v", err)
	}
}

func TestDEKOpenShortAndKeyringIDs(t *testing.T) {
	id := uuid.New()
	d, err := newDEK(id, uuid.New(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	short := Prefix + id.String() + ":" + base64.RawStdEncoding.EncodeToString([]byte("abc"))
	if _, err := d.Open(short, nil); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Errorf("short: %v", err)
	}
	if _, err := newDEK(id, uuid.New(), make([]byte, 7)); err == nil {
		t.Error("7-byte key accepted")
	}
	if _, err := NewKeyring(); err == nil {
		t.Error("empty keyring accepted")
	}
	ring, _ := localRing(t, 3)
	ids := ring.IDs()
	if len(ids) != 3 || ids[0] != "local:k0" {
		t.Errorf("IDs = %v", ids)
	}
	if _, ok := ring.Get("local:k2"); !ok {
		t.Error("Get(local:k2)")
	}
	keys, _ := ParseLocal(key(t))
	if _, err := keys[0].Unwrap(context.Background(), []byte("short"), nil); err == nil {
		t.Error("short wrapped key accepted")
	}
}

func TestVaultTransitOptionsAndErrors(t *testing.T) {
	ctx := context.Background()
	var gotPath, gotNS string
	answer := `{"data":{"ciphertext":"vault:v1:abc","plaintext":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotNS = r.URL.Path, r.Header.Get("X-Vault-Namespace")
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	tok := func() (string, error) { return "t", nil }

	v := &VaultTransit{Addr: srv.URL + "/", Mount: "/kv-transit/", Key: "k", Namespace: "team-a", Token: tok, Client: srv.Client()}
	if v.ID() != "vault:kv-transit/k" {
		t.Errorf("ID = %q", v.ID())
	}
	if w, err := v.Wrap(ctx, []byte("dek"), nil); err != nil || string(w) != "vault:v1:abc" {
		t.Fatalf("wrap: %q %v", w, err)
	}
	if gotPath != "/v1/kv-transit/encrypt/k" || gotNS != "team-a" {
		t.Errorf("request path %q namespace %q", gotPath, gotNS)
	}
	if raw, err := v.Unwrap(ctx, []byte("vault:v1:abc"), nil); err != nil || len(raw) != 32 {
		t.Fatalf("unwrap: %v", err)
	}

	// Answers without a ciphertext or with a key of the wrong size.
	answer = `{"data":{"ciphertext":"plain","plaintext":"c2hvcnQ="}}`
	if _, err := v.Wrap(ctx, []byte("dek"), nil); err == nil || !strings.Contains(err.Error(), "no ciphertext") {
		t.Errorf("no ciphertext: %v", err)
	}
	if _, err := v.Unwrap(ctx, []byte("x"), nil); err == nil || !strings.Contains(err.Error(), "not a 32-byte key") {
		t.Errorf("short key: %v", err)
	}
	answer = `not json`
	if _, err := v.Unwrap(ctx, []byte("x"), nil); err == nil {
		t.Error("bad JSON accepted")
	}

	// Token failure, and an unreachable Vault.
	noTok := &VaultTransit{Addr: srv.URL, Key: "k", Token: func() (string, error) { return "", errors.New("no token") }}
	if _, err := noTok.Unwrap(ctx, []byte("x"), nil); err == nil || !strings.Contains(err.Error(), "vault token: no token") {
		t.Errorf("token error: %v", err)
	}
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	gone := &VaultTransit{Addr: dead.URL, Key: "k", Token: tok}
	if _, err := gone.Wrap(ctx, []byte("x"), nil); err == nil || !strings.Contains(err.Error(), "vault transit encrypt") {
		t.Errorf("unreachable: %v", err)
	}
	badURL := &VaultTransit{Addr: "http://bad host", Key: "k", Token: tok}
	if _, err := badURL.Wrap(ctx, []byte("x"), nil); err == nil {
		t.Error("invalid address accepted")
	}
}

func TestTokenSource(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	if tok, err := tokenSource(env(map[string]string{"VAULT_TOKEN": " s.abc "}))(); err != nil || tok != "s.abc" {
		t.Errorf("VAULT_TOKEN: %q %v", tok, err)
	}
	if _, err := tokenSource(env(nil))(); err == nil || !strings.Contains(err.Error(), "VAULT_TOKEN") {
		t.Errorf("nothing set: %v", err)
	}
	dir := t.TempDir()
	if _, err := tokenSource(env(map[string]string{"VAULT_TOKEN_FILE": filepath.Join(dir, "missing")}))(); !os.IsNotExist(err) {
		t.Errorf("missing file: %v", err)
	}
	empty := filepath.Join(dir, "empty")
	_ = os.WriteFile(empty, []byte("\n"), 0o600)
	if _, err := tokenSource(env(map[string]string{"VAULT_TOKEN_FILE": empty}))(); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("empty file: %v", err)
	}

	// The file is read once a minute: a renewed token shows up only later.
	path := filepath.Join(dir, "token")
	_ = os.WriteFile(path, []byte("first\n"), 0o600)
	src := tokenSource(env(map[string]string{"VAULT_TOKEN_FILE": path}))
	if tok, err := src(); err != nil || tok != "first" {
		t.Fatalf("first read: %q %v", tok, err)
	}
	_ = os.WriteFile(path, []byte("second\n"), 0o600)
	if tok, _ := src(); tok != "first" {
		t.Errorf("cached read = %q, want first", tok)
	}
}

func TestFromEnvMoreErrors(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if _, err := FromEnv(env(map[string]string{"CONTENT_KEK_FILE": filepath.Join(t.TempDir(), "missing")})); err == nil ||
		!strings.Contains(err.Error(), "CONTENT_KEK_FILE") {
		t.Errorf("missing file: %v", err)
	}
	if _, err := FromEnv(env(map[string]string{"CONTENT_KEK": "short"})); err == nil {
		t.Error("bad CONTENT_KEK accepted")
	}
	r, err := FromEnv(env(map[string]string{"CONTENT_KEK_VAULT_KEY": "k", "VAULT_ADDR": "https://v", "VAULT_TOKEN": "t", "CONTENT_KEK_VAULT_MOUNT": "m"}))
	if err != nil || r.Active().ID() != "vault:m/k" || len(r.IDs()) != 1 {
		t.Errorf("vault only: %v %v", r, err)
	}
}
