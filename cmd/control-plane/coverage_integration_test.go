// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package main

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/guard-spec/guard-spec/internal/auth"
	"github.com/guard-spec/guard-spec/internal/tenant"
	"github.com/jackc/pgx/v5"
)

// Editing channels, rules and groups, reading one alert and the personal
// preferences.
func TestAlertsEditAndRead(t *testing.T) {
	h := newAlertsHarness(t)
	org, adminID, admin := h.org(auth.RoleAdmin)
	base := "/v1/organizations/" + org.String()

	// A channel: rename, disable, change its config; the refusals.
	pd := h.expect(201, "POST", base+"/notification-channels", admin, jsonBody(map[string]any{
		"name": "on-call", "kind": "pagerduty", "secret_env": "PAGERDUTY_TEST"}))
	pdID := pd["id"].(string)
	up := h.expect(200, "PATCH", base+"/notification-channels/"+pdID, admin,
		`{"name":"pager","enabled":false,"config":{"region":"eu"}}`)
	if up["name"] != "pager" || up["enabled"] != false || up["secret_set"] != true ||
		up["config"].(map[string]any)["region"] != "eu" || up["secret_env"] != "PAGERDUTY_TEST" {
		t.Fatalf("updated channel %v", up)
	}
	if got := h.expect(200, "GET", base+"/notification-channels/"+pdID, admin, ""); got["name"] != "pager" || got["enabled"] != false {
		t.Errorf("after the update %v", got)
	}
	h.expect(201, "POST", base+"/notification-channels", admin, jsonBody(map[string]any{
		"name": "other", "kind": "opsgenie", "secret_env": "OPSGENIE_TEST"}))
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"kind":"opsgenie"}`, 400},                 // kind cannot change
		{`{"secret_env":5}`, 400},                    // not a variable name
		{`{"config":{"region":"apac"}}`, 400},        // invalid config
		{`{"secret_env":null}`, 400},                 // pagerduty needs its routing key
		{`{"name":"other"}`, 409},                    // the name is taken
		{`{"secret_env":"WEBHOOK_SECRET_SEC"}`, 400}, // a secret of another kind
	} {
		if code, out := h.do("PATCH", base+"/notification-channels/"+pdID, admin, tc.body); code != tc.want {
			t.Errorf("PATCH %s: %d %v, want %d", tc.body, code, out, tc.want)
		}
	}
	if code, _ := h.do("PATCH", base+"/notification-channels/"+uuid.NewString(), admin, `{"name":"x"}`); code != 404 {
		t.Errorf("PATCH of an unknown channel: %d", code)
	}

	// A Telegram channel on the instance bot keeps its (empty) chat; a client
	// cannot choose one.
	tg := h.expect(201, "POST", base+"/notification-channels", admin, `{"name":"tg","kind":"telegram","config":{}}`)
	tgID := tg["id"].(string)
	if got := h.expect(200, "PATCH", base+"/notification-channels/"+tgID, admin, `{"name":"tg2","config":{}}`); got["name"] != "tg2" ||
		got["verified"] != false {
		t.Errorf("telegram update %v", got)
	}
	if code, _ := h.do("PATCH", base+"/notification-channels/"+tgID, admin, `{"config":{"chat_id":"12345"}}`); code != 400 {
		t.Errorf("a chosen chat_id: %d", code)
	}
	if code, _ := h.do("POST", base+"/notification-channels/"+tgID+"/email-confirmations", admin, ""); code != 400 {
		t.Errorf("confirmations of a telegram channel: %d", code)
	}

	// An email channel: a new address is added unconfirmed, and the
	// confirmations can be sent again.
	a, b := "soc-"+uuid.NewString()[:8]+"@example.com", "noc-"+uuid.NewString()[:8]+"@example.com"
	em := h.expect(201, "POST", base+"/notification-channels", admin, `{"name":"mail","kind":"email","config":{"to":["`+a+`"]}}`)
	emID := em["id"].(string)
	em = h.expect(200, "PATCH", base+"/notification-channels/"+emID, admin,
		`{"config":{"to":["`+a+`","`+strings.ToUpper(b)+`"],"lang":"vi"}}`)
	addrs, _ := em["addresses"].([]any)
	if len(addrs) != 2 || em["verified"] != false {
		t.Fatalf("email channel after adding an address %v", em)
	}
	for _, x := range addrs {
		if addr := x.(map[string]any)["address"].(string); addr != a && addr != b {
			t.Errorf("address %q not lower-cased", addr)
		}
	}
	resent := h.expect(200, "POST", base+"/notification-channels/"+emID+"/email-confirmations", admin, "")
	if resent["id"] != emID || len(resent["addresses"].([]any)) != 2 {
		t.Errorf("resend %v", resent)
	}
	waitFor(t, 5*time.Second, "confirmation mails", func() bool { return len(h.smtp.to(b)) >= 1 })
	if code, _ := h.do("POST", base+"/notification-channels/"+uuid.NewString()+"/email-confirmations", admin, ""); code != 404 {
		t.Errorf("confirmations of an unknown channel: %d", code)
	}

	// Rules.
	rule := h.expect(201, "POST", base+"/alert-rules", admin, `{"name":"r1","event_types":["upstream.error"]}`)
	ruleID := rule["id"].(string)
	h.expect(201, "POST", base+"/alert-rules", admin, `{"name":"r2","event_types":["upstream.error"]}`)
	got := h.expect(200, "PATCH", base+"/alert-rules/"+ruleID, admin, jsonBody(map[string]any{
		"enabled": false, "severity": "critical", "threshold": 3, "window_seconds": 600, "channel_ids": []string{pdID},
		"quiet_hours": map[string]any{"tz": "UTC", "start": "22:00", "end": "07:00", "mode": "suppress"}}))
	if got["enabled"] != false || got["severity"] != "critical" || got["threshold"] != float64(3) ||
		len(got["channel_ids"].([]any)) != 1 || got["quiet_hours"] == nil {
		t.Fatalf("updated rule %v", got)
	}
	if got := h.expect(200, "PATCH", base+"/alert-rules/"+ruleID, admin, `{"quiet_hours":null}`); got["quiet_hours"] != nil {
		t.Errorf("quiet hours not cleared: %v", got)
	}
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"threshold":100001}`, 400},
		{`{"channel_ids":["` + uuid.NewString() + `"]}`, 400},
		{`{"condition":"attrs.score >"}`, 400},
		{`{"quiet_hours":{"tz":"UTC","bogus":1}}`, 400},
		{`{"name":"r2"}`, 409},
	} {
		if code, out := h.do("PATCH", base+"/alert-rules/"+ruleID, admin, tc.body); code != tc.want {
			t.Errorf("PATCH rule %s: %d %v, want %d", tc.body, code, out, tc.want)
		}
	}
	if code, _ := h.do("PATCH", base+"/alert-rules/"+uuid.NewString(), admin, `{"enabled":true}`); code != 404 {
		t.Errorf("PATCH of an unknown rule: %d", code)
	}

	// Groups.
	g1 := h.expect(201, "POST", base+"/user-groups", admin, `{"name":"g1"}`)["id"].(string)
	h.expect(201, "POST", base+"/user-groups", admin, `{"name":"g2"}`)
	if g := h.expect(200, "PATCH", base+"/user-groups/"+g1, admin, `{"name":" Security ","description":"on call"}`); g["name"] != "Security" ||
		g["description"] != "on call" {
		t.Errorf("updated group %v", g)
	}
	for _, tc := range []struct {
		body string
		want int
	}{{`{"name":""}`, 400}, {`{"name":"g2"}`, 409}} {
		if code, out := h.do("PATCH", base+"/user-groups/"+g1, admin, tc.body); code != tc.want {
			t.Errorf("PATCH group %s: %d %v, want %d", tc.body, code, out, tc.want)
		}
	}
	if code, _ := h.do("PATCH", base+"/user-groups/"+uuid.NewString(), admin, `{"name":"x"}`); code != 404 {
		t.Errorf("PATCH of an unknown group: %d", code)
	}

	// One alert, with its sample events.
	toMe := h.expect(201, "POST", base+"/alert-rules", admin, jsonBody(map[string]any{
		"name": "to me", "event_types": []string{"upstream.error"}, "recipients": map[string]any{"user_ids": []uuid.UUID{adminID}}}))
	fired := h.expect(200, "POST", base+"/alert-rules/"+toMe["id"].(string)+"/test", admin, "")
	alertID := fired["alert_id"].(string)
	al := h.expect(200, "GET", base+"/alerts/"+alertID, admin, "")
	samples, _ := al["samples"].([]any)
	if al["id"] != alertID || al["test"] != true || al["rule_name"] != "to me" || len(samples) != 1 ||
		samples[0].(map[string]any)["type"] != "alert.test" {
		t.Fatalf("alert %v", al)
	}
	if code, _ := h.do("GET", base+"/alerts/"+uuid.NewString(), admin, ""); code != 404 {
		t.Errorf("an unknown alert: %d", code)
	}
	otherOrg, _, otherAdmin := h.org(auth.RoleAdmin)
	if code, _ := h.do("GET", "/v1/organizations/"+otherOrg.String()+"/alerts/"+alertID, otherAdmin, ""); code != 404 {
		t.Errorf("another org read the alert: %d", code)
	}

	// Personal preferences: the defaults, then a stored one.
	readPrefs := func() map[string]map[string]any {
		t.Helper()
		status, raw := h.raw("GET", base+"/me/notification-prefs", admin, "", "")
		var list []map[string]any
		if status != 200 || json.Unmarshal([]byte(raw), &list) != nil {
			t.Fatalf("prefs: %d %s", status, raw)
		}
		out := map[string]map[string]any{}
		for _, p := range list {
			out[p["channel_kind"].(string)] = p
		}
		return out
	}
	prefs := readPrefs()
	if len(prefs) != 3 || prefs["email"]["enabled"] != true || prefs["email"]["min_severity"] != "info" {
		t.Fatalf("default prefs %v", prefs)
	}
	h.expect(200, "PUT", base+"/me/notification-prefs", admin, `[{"channel_kind":"email","enabled":false,"min_severity":"critical"}]`)
	prefs = readPrefs()
	if prefs["email"]["enabled"] != false || prefs["email"]["min_severity"] != "critical" || prefs["slack"]["enabled"] != true {
		t.Errorf("stored prefs %v", prefs)
	}
}

// scimUserID returns the account behind SCIM user sid.
func scimUserID(t *testing.T, h *cpHarness, org uuid.UUID, sid string) uuid.UUID {
	t.Helper()
	var user uuid.UUID
	if err := tenant.WithOrg(context.Background(), h.db, org, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT user_id FROM scim_users WHERE id = $1`, sid).Scan(&user)
	}); err != nil {
		t.Fatal(err)
	}
	return user
}

// Listing groups, replacing one, and the member operations of PATCH.
func TestSCIMGroupOperations(t *testing.T) {
	h := newCPHarness(t, func(s *appSettings) { s.publicURL = "http://cp.test" })
	org, _, owner := h.org(auth.RoleOwner)
	tok, _ := h.scimToken(org, owner)
	h.expect(200, "PUT", "/v1/organizations/"+org.String()+"/group-roles", owner,
		`{"items":[{"provider_id":null,"group_key":"admins","role":"admin"}]}`)
	ids := make([]string, 3)
	users := make([]uuid.UUID, 3)
	for i := range ids {
		ids[i] = str(h.scimExpect(201, "POST", "/Users", tok, `{"userName":"`+uniqueEmail()+`"}`)["id"])
		users[i] = scimUserID(t, h, org, ids[i])
	}
	member := func(i int) string { return `{"value":"` + ids[i] + `"}` }
	g := h.scimExpect(201, "POST", "/Groups", tok, `{"displayName":"Readers","externalId":"ext-1","members":[`+member(0)+`]}`)
	gid := str(g["id"])
	h.scimExpect(201, "POST", "/Groups", tok, `{"displayName":"Writers"}`)

	// Listing, filtering, paging and leaving the members out.
	list := h.scimExpect(200, "GET", "/Groups", tok, "")
	res, _ := list["Resources"].([]any)
	if list["totalResults"] != float64(2) || len(res) != 2 || list["startIndex"] != float64(1) {
		t.Fatalf("groups %v", list)
	}
	list = h.scimExpect(200, "GET", "/Groups?filter="+url.QueryEscape(`displayName eq "readers"`), tok, "")
	res, _ = list["Resources"].([]any)
	if list["totalResults"] != float64(1) || len(res) != 1 {
		t.Fatalf("filtered %v", list)
	}
	first := res[0].(map[string]any)
	if first["externalId"] != "ext-1" || len(first["members"].([]any)) != 1 ||
		first["meta"].(map[string]any)["location"] != "http://cp.test/v1/scim/v2/Groups/"+gid {
		t.Errorf("filtered group %v", first)
	}
	list = h.scimExpect(200, "GET", "/Groups?excludedAttributes=members&startIndex=2&count=1", tok, "")
	res, _ = list["Resources"].([]any)
	if list["totalResults"] != float64(2) || list["itemsPerPage"] != float64(1) || len(res) != 1 {
		t.Fatalf("second page %v", list)
	}
	if _, has := res[0].(map[string]any)["members"]; has {
		t.Errorf("members not left out: %v", res[0])
	}
	if l := h.scimExpect(200, "GET", "/Groups?filter="+url.QueryEscape(`externalId eq "none"`), tok, ""); l["totalResults"] != float64(0) {
		t.Errorf("no match %v", l)
	}

	// PUT replaces the name and the members; the mapped role follows.
	rep := h.scimExpect(200, "PUT", "/Groups/"+gid, tok, `{"displayName":"admins","externalId":"","members":[`+member(1)+`,`+member(2)+`]}`)
	if rep["displayName"] != "admins" || len(rep["members"].([]any)) != 2 {
		t.Fatalf("replaced %v", rep)
	}
	if _, has := rep["externalId"]; has {
		t.Errorf("an empty externalId is kept: %v", rep)
	}
	if r := h.role(users[0], org); r != "member" {
		t.Errorf("removed member's role %q", r)
	}
	if r := h.role(users[1], org); r != "admin" {
		t.Errorf("new member's role %q", r)
	}
	h.scimExpect(400, "PUT", "/Groups/"+gid, tok, `{"displayName":"admins","members":[{"value":"`+uuid.NewString()+`"}]}`)
	h.scimExpect(409, "PUT", "/Groups/"+gid, tok, `{"displayName":"writers"}`)
	h.scimExpect(404, "PUT", "/Groups/"+uuid.NewString(), tok, `{"displayName":"x"}`)

	patch := func(want int, ops string) map[string]any {
		t.Helper()
		return h.scimExpect(want, "PATCH", "/Groups/"+gid, tok, `{"schemas":["`+scimPatchSchema+`"],"Operations":`+ops+`}`)
	}
	count := func(g map[string]any) int { m, _ := g["members"].([]any); return len(m) }
	if g := patch(200, `[{"op":"add","path":"members","value":[`+member(0)+`]}]`); count(g) != 3 {
		t.Errorf("after add %v", g)
	}
	if g := patch(200, `[{"op":"remove","path":"members","value":[`+member(1)+`]}]`); count(g) != 2 {
		t.Errorf("after remove %v", g)
	}
	if r := h.role(users[1], org); r != "member" {
		t.Errorf("role after leaving %q", r)
	}
	if g := patch(200, `[{"op":"replace","path":"members","value":[`+member(2)+`]}]`); count(g) != 1 {
		t.Errorf("after replace %v", g)
	}
	if g := patch(200, `[{"op":"replace","path":"displayName","value":"Admins Team"},{"op":"replace","path":"externalId","value":"ext-2"}]`); g["displayName"] != "Admins Team" ||
		g["externalId"] != "ext-2" {
		t.Errorf("after rename %v", g)
	}
	if r := h.role(users[2], org); r != "member" {
		t.Errorf("role after the group lost its mapped name %q", r)
	}
	if g := patch(200, `[{"op":"add","value":{"displayName":"admins","members":[`+member(0)+`]}}]`); count(g) != 2 || g["displayName"] != "admins" {
		t.Errorf("after a path-less add %v", g)
	}
	if r := h.role(users[0], org); r != "admin" {
		t.Errorf("role after a path-less add %q", r)
	}
	if g := patch(200, `[{"op":"remove","path":"members"}]`); count(g) != 0 {
		t.Errorf("after removing all %v", g)
	}
	for _, bad := range []string{
		`[{"op":"move","path":"members","value":[]}]`,
		`[{"op":"add","path":"members","value":"x"}]`,
		`[{"op":"add","path":"members","value":[{"value":"` + uuid.NewString() + `"}]}]`,
		`[{"op":"remove","path":"members[value eq \"nope\"]"}]`,
		`[{"op":"replace","path":"title","value":"x"}]`,
		`[{"op":"replace","path":"displayName","value":5}]`,
		`[{"op":"replace","path":"displayName","value":" "}]`,
		`[{"op":"replace","value":"x"}]`,
		`[{"op":"replace","value":{"members":[{"value":"nope"}]}}]`,
	} {
		patch(400, bad)
	}
	h.scimExpect(404, "PATCH", "/Groups/"+uuid.NewString(), tok, `{"Operations":[{"op":"remove","path":"members"}]}`)
	if status, _ := h.scimDo("PATCH", "/Groups/"+gid+"?excludedAttributes=members", tok,
		`{"Operations":[{"op":"add","path":"members","value":[`+member(1)+`]}]}`); status != 204 {
		t.Errorf("PATCH without members in the answer: %d", status)
	}
}

// PUT and PATCH of a user change its name, external id and display name.
func TestSCIMReplaceUser(t *testing.T) {
	h := newCPHarness(t, func(s *appSettings) { s.publicURL = "http://cp.test" })
	ctx := context.Background()
	org, _, owner := h.org(auth.RoleOwner)
	tok, _ := h.scimToken(org, owner)
	u := h.scimExpect(201, "POST", "/Users", tok, `{"userName":"`+uniqueEmail()+`","externalId":"00u1"}`)
	sid := str(u["id"])
	user := scimUserID(t, h, org, sid)

	email := uniqueEmail()
	got := h.scimExpect(200, "PUT", "/Users/"+sid, tok,
		`{"userName":"`+strings.ToUpper(email)+`","externalId":"00u2","name":{"givenName":"Ann","familyName":"Lee"},"active":"True"}`)
	if got["userName"] != strings.ToUpper(email) || got["externalId"] != "00u2" || got["displayName"] != "Ann Lee" || got["active"] != true {
		t.Fatalf("replaced %v", got)
	}
	var stored string
	if err := h.db.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, user).Scan(&stored); err != nil || stored != email {
		t.Errorf("a SCIM-created account's email follows userName: %q %v", stored, err)
	}

	got = h.scimExpect(200, "PATCH", "/Users/"+sid, tok, `{"Operations":[
		{"op":"replace","path":"externalId","value":"00u3"},
		{"op":"replace","path":"name.formatted","value":" Ann B. Lee "},
		{"op":"add","path":"title","value":"ignored"}]}`)
	if got["externalId"] != "00u3" || got["displayName"] != "Ann B. Lee" {
		t.Errorf("patched %v", got)
	}

	// Another provisioned user's name, and another account's email, are taken.
	other := h.scimExpect(201, "POST", "/Users", tok, `{"userName":"`+uniqueEmail()+`"}`)
	h.scimExpect(409, "PUT", "/Users/"+sid, tok, `{"userName":"`+str(other["userName"])+`"}`)
	taken := uniqueEmail()
	h.passwordUser(taken, "taken-password-123")
	h.scimExpect(409, "PATCH", "/Users/"+sid, tok, `{"Operations":[{"op":"replace","path":"userName","value":"`+taken+`"}]}`)
	h.scimExpect(404, "PUT", "/Users/"+uuid.NewString(), tok, `{"userName":"`+uniqueEmail()+`"}`)
}

// keys status without -org counts the 2FA secrets of every user.
func TestKeysStatusAllOrganizations(t *testing.T) {
	_, url := ownerDB(t)
	code, out := keys(t, map[string]string{"DATABASE_URL": url}, "status")
	if code != 0 || !strings.Contains(out, "key-encryption keys: none configured") ||
		!strings.Contains(out, "2FA secrets: ") || !strings.Contains(out, "(MFA_ENC_KEY not set here)") {
		t.Fatalf("status without keys: %d %s", code, out)
	}
	code, out = keys(t, map[string]string{"DATABASE_URL": url, "MFA_ENC_KEY": testMFAKey + "," + randKey()}, "status")
	if code != 0 || !strings.Contains(out, "2FA secrets: ") || !strings.Contains(out, "key 1: ") || !strings.Contains(out, "key 2: ") {
		t.Fatalf("status with two MFA keys: %d %s", code, out)
	}
}

// The instance's identity providers, as an instance administrator lists them.
func TestListIdentityProviders(t *testing.T) {
	h := newCPHarness(t, func(s *appSettings) { s.publicURL = "http://cp.test" })
	admin, _ := h.instanceAdmin()
	prov := h.expect(201, "POST", "/v1/admin/identity-providers", admin,
		`{"type":"oidc","display_name":"Listed `+uuid.NewString()[:8]+`","issuer":"https://idp.example.com","client_id":"c",
		  "client_secret_env":"OIDC_SECRET_LISTED","enabled":false}`)
	pid := prov["id"].(string)
	defer h.expect(204, "DELETE", "/v1/admin/identity-providers/"+pid, admin, "")
	list := h.expect(200, "GET", "/v1/admin/identity-providers", admin, "")
	items, _ := list["items"].([]any)
	found := false
	for _, it := range items {
		if it.(map[string]any)["id"] == pid {
			found = it.(map[string]any)["enabled"] == false
		}
	}
	if !found || list["total"] != float64(len(items)) || list["next_cursor"] != nil {
		t.Errorf("providers %v", list)
	}
	plain, _ := h.user("plain-password-123")
	h.expect(403, "GET", "/v1/admin/identity-providers", plain, "")
}
