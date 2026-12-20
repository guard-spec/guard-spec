// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package alerts

import (
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/guard-spec/guard-spec/internal/alerts/channels"
	"github.com/guard-spec/guard-spec/internal/events"
)

func TestVarsConvertsAttributeTypes(t *testing.T) {
	cases := []struct {
		attr  string
		value any
		field string
		want  any
	}{
		{"score", float32(0.5), "attrs.score", 0.5},
		{"score", 2, "attrs.score", 2.0},
		{"score", int64(3), "attrs.score", 3.0},
		{"score", "0.25", "attrs.score", 0.25},
		{"score", "high", "attrs.score", 0.0},
		{"score", true, "attrs.score", 0.0},
		{"status", "503", "attrs.status", int64(503)},
		{"request_id", nil, "attrs.request_id", ""},
		{"request_id", 12.5, "attrs.request_id", "12.5"},
		{"request_id", true, "attrs.request_id", "true"},
		{"request_id", 7, "attrs.request_id", "7"},
		{"categories", []string{"a", "b"}, "attrs.categories", []string{"a", "b"}},
		{"categories", []any{"a", 1, "b"}, "attrs.categories", []string{"a", "b"}},
		{"categories", "solo", "attrs.categories", []string{"solo"}},
		{"categories", "", "attrs.categories", []string{}},
		{"categories", 5, "attrs.categories", []string{}},
		{"unknown_attr", "x", "attrs.unknown_attr", nil},
	}
	for _, tc := range cases {
		v := Vars(&events.Event{Type: events.DetectionBlocked, Attrs: map[string]any{tc.attr: tc.value}})
		if got := v[tc.field]; !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s=%#v: %s is %#v, want %#v", tc.attr, tc.value, tc.field, got, tc.want)
		}
	}
	v := Vars(&events.Event{Attrs: map[string]any{"categories": "pii"}})
	if v["attrs.category"] != "pii" {
		t.Fatalf("category from categories: %v", v["attrs.category"])
	}
}

func TestSafeAttrsTypes(t *testing.T) {
	many := make([]string, 30)
	for i := range many {
		many[i] = strings.Repeat("x", 150)
	}
	out := SafeAttrs(map[string]any{
		"pii_kinds": many, "status": 503, "layer": nil, "decision": true, "reason": map[string]any{"text": "free"},
		"categories": []any{"a"}, "score": float32(0.5),
	})
	if l := out["pii_kinds"].([]string); len(l) != 20 || len(l[0]) != 100 {
		t.Fatalf("list not capped: %d items", len(l))
	}
	if out["status"] != 503 || out["decision"] != true || out["score"] != float32(0.5) {
		t.Fatalf("scalars %v", out)
	}
	if v, ok := out["layer"]; !ok || v != nil {
		t.Fatalf("nil dropped: %v", out)
	}
	if _, ok := out["reason"]; ok {
		t.Fatal("an object reached the payload")
	}
}

func TestValidateLimits(t *testing.T) {
	ids := func(n int) []uuid.UUID {
		out := make([]uuid.UUID, n)
		for i := range out {
			out[i] = uuid.New()
		}
		return out
	}
	types := make([]string, 21)
	for i := range types {
		types[i] = events.DetectionBlocked
	}
	cases := []struct {
		name string
		r    Rule
		err  string
	}{
		{"long name", Rule{Name: strings.Repeat("n", 101), EventTypes: []string{events.DetectionBlocked}}, "name"},
		{"too many types", Rule{Name: "x", EventTypes: types}, "event_types"},
		{"throttle", Rule{Name: "x", EventTypes: []string{events.DetectionBlocked}, ThrottleSeconds: -1}, "throttle_seconds"},
		{"recipients", Rule{Name: "x", EventTypes: []string{events.DetectionBlocked},
			Recipients: Recipients{UserIDs: ids(MaxRecipients + 1)}}, "recipients"},
		{"channels", Rule{Name: "x", EventTypes: []string{events.DetectionBlocked}, ChannelIDs: ids(21)}, "channel_ids"},
	}
	for _, tc := range cases {
		r := tc.r
		if err := Validate(&r); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.err)
		}
	}
	r := Rule{Name: "dup", EventTypes: []string{events.DetectionBlocked, events.DetectionBlocked}}
	if err := Validate(&r); err != nil || len(r.EventTypes) != 1 {
		t.Fatalf("duplicates kept: %v %v", r.EventTypes, err)
	}
}

func TestParseSignalRejects(t *testing.T) {
	user := uuid.New()
	for _, p := range []string{"", "   ", user.String() + " unread", user.String() + " read x,y"} {
		u, s, ok := ParseSignal(p)
		if strings.HasSuffix(p, "x,y") {
			// A read of ids that do not parse asks for a refresh.
			if !ok || u != user || !s.Refresh {
				t.Fatalf("%q: %v %v %+v", p, ok, u, s)
			}
			continue
		}
		if ok {
			t.Fatalf("%q accepted", p)
		}
	}
	if u, s, ok := ParseSignal(user.String() + " read"); !ok || u != user || !s.Refresh {
		t.Fatalf("plain read: %v %+v", ok, s)
	}
}

func TestPrivateOrgIDsAndKindPrefixes(t *testing.T) {
	a, b := "b0000000-0000-0000-0000-000000000000", "a0000000-0000-0000-0000-000000000000"
	if got := (PrivateOrgs{a: true, b: true}).IDs(); !reflect.DeepEqual(got, []string{b, a}) {
		t.Fatalf("ids %v", got)
	}
	if got := (PrivateOrgs{}).IDs(); got == nil || len(got) != 0 {
		t.Fatalf("empty ids %v", got)
	}
	if got := KindPrefixes(channels.KindA2A); !reflect.DeepEqual(got, []string{"A2A_", "GUARDSPEC_ALERT_"}) {
		t.Fatalf("a2a prefixes %v", got)
	}
	if KindPrefixes("fax") != nil {
		t.Fatal("prefixes for an unknown kind")
	}
}
