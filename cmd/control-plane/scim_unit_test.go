// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// offlinePool is a pool that never connects: handlers fail at their first
// query, so a test of what they check before it needs no database.
func offlinePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	db, err := pgxpool.New(context.Background(), offlineDBURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

// directApp mounts handlers without the role checks, as if they had passed:
// org_id and user_id are set the way auth.RequireRole and auth.Required set
// them, and the SCIM organization the way authenticate does.
func directApp(org, user uuid.UUID, mount func(app *fiber.App)) *fiber.App {
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		c.Locals("org_id", org)
		c.Locals("user_id", user)
		c.Locals(scimLocalsOrg, org)
		return c.Next()
	})
	mount(app)
	return app
}

// call sends a request to app and returns the status and the decoded body.
func call(t *testing.T, app *fiber.App, method, path, body string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out, resp.Header.Get("Content-Type")
}

type reqCase struct {
	name, method, path, body string
	status                   int
	want                     string // in the error or detail
}

func runCases(t *testing.T, app *fiber.App, cases []reqCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, out, _ := call(t, app, tc.method, tc.path, tc.body)
			if status != tc.status {
				t.Fatalf("%s %s: %d %v, want %d", tc.method, tc.path, status, out, tc.status)
			}
			msg, _ := out["error"].(string)
			if d, ok := out["detail"].(string); ok {
				msg = d
			}
			if !strings.Contains(msg, tc.want) {
				t.Errorf("message %q lacks %q", msg, tc.want)
			}
		})
	}
}

func scimTestApp(t *testing.T) *fiber.App {
	s := &scimAPI{db: offlinePool(t), base: "http://cp.test/v1/scim/v2"}
	return directApp(uuid.New(), uuid.New(), func(app *fiber.App) {
		app.Get("/ServiceProviderConfig", s.serviceProviderConfig)
		app.Get("/ResourceTypes", s.resourceTypes)
		app.Get("/Schemas", s.schemas)
		app.Get("/Users", s.listUsers)
		app.Post("/Users", s.createUser)
		app.Put("/Users/:id", s.replaceUser)
		app.Patch("/Users/:id", s.patchUser)
		app.Get("/Groups", s.listGroups)
		app.Post("/Groups", s.createGroup)
		app.Put("/Groups/:id", s.replaceGroup)
		app.Patch("/Groups/:id", s.patchGroup)
		app.Get("/auth", s.authenticate, func(c *fiber.Ctx) error { return c.SendStatus(204) })
	})
}

func TestSCIMDiscovery(t *testing.T) {
	app := scimTestApp(t)
	status, out, ct := call(t, app, "GET", "/ResourceTypes", "")
	if status != 200 || ct != scimContentType || out["totalResults"] != float64(2) {
		t.Fatalf("resource types: %d %q %v", status, ct, out)
	}
	res := out["Resources"].([]any)
	user := res[0].(map[string]any)
	if user["id"] != "User" || user["schema"] != scimUserSchema ||
		user["meta"].(map[string]any)["location"] != "http://cp.test/v1/scim/v2/ResourceTypes/User" {
		t.Errorf("user resource type %v", user)
	}
	if res[1].(map[string]any)["endpoint"] != "/Groups" {
		t.Errorf("group resource type %v", res[1])
	}

	status, out, _ = call(t, app, "GET", "/Schemas", "")
	if status != 200 || out["totalResults"] != float64(2) {
		t.Fatalf("schemas: %d %v", status, out)
	}
	schemas := out["Resources"].([]any)
	userAttrs := schemas[0].(map[string]any)["attributes"].([]any)
	first := userAttrs[0].(map[string]any)
	if schemas[0].(map[string]any)["id"] != scimUserSchema || len(userAttrs) != 4 || first["name"] != "userName" || first["required"] != true {
		t.Errorf("user schema %v", schemas[0])
	}
	if groupAttrs := schemas[1].(map[string]any)["attributes"].([]any); len(groupAttrs) != 2 {
		t.Errorf("group schema %v", schemas[1])
	}

	status, out, _ = call(t, app, "GET", "/ServiceProviderConfig", "")
	if status != 200 || out["patch"].(map[string]any)["supported"] != true || out["bulk"].(map[string]any)["supported"] != false {
		t.Errorf("service provider config: %d %v", status, out)
	}
}

func TestSCIMAuthenticateWithoutDatabase(t *testing.T) {
	app := scimTestApp(t)
	for _, h := range []string{"", "Basic abc", "Bearer not-a-scim-token", "Bearer gss_" + strings.Repeat("a", 200)} {
		req := httptest.NewRequest("GET", "/auth", nil)
		if h != "" {
			req.Header.Set("Authorization", h)
		}
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != `Bearer realm="scim"` {
			t.Errorf("%q: %d %q", h, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}
	// A token of the right shape is looked up; without a database that fails
	// as a SCIM error without details.
	req := httptest.NewRequest("GET", "/auth", nil)
	req.Header.Set("Authorization", "Bearer gss_"+strings.Repeat("b", 40))
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 500 || !strings.Contains(string(data), `"detail":"internal error"`) ||
		!strings.Contains(string(data), scimErrorSchema) {
		t.Errorf("lookup failure: %d %s", resp.StatusCode, data)
	}
}

func TestSCIMRequestValidation(t *testing.T) {
	app := scimTestApp(t)
	long := strings.Repeat("e", 300)
	id := uuid.NewString()
	runCases(t, app, []reqCase{
		{"list users, bad filter", "GET", "/Users?filter=userName%20sw%20%22a%22", "", 400, "attribute eq"},
		{"list users, unknown attribute", "GET", "/Users?filter=title%20eq%20%22x%22", "", 400, "filtering on title"},
		{"list groups, bad filter", "GET", "/Groups?filter=members%20eq%20%22x%22", "", 400, "filtering on members"},
		{"list groups, long filter", "GET", "/Groups?filter=" + strings.Repeat("a", 600), "", 400, "too long"},

		{"create user, not JSON", "POST", "/Users", `{`, 400, "not a SCIM User"},
		{"create user, no userName", "POST", "/Users", `{"emails":[{"value":"a@example.com"}]}`, 400, "userName is required"},
		{"create user, no email", "POST", "/Users", `{"userName":"ann"}`, 400, "must be an email address"},
		{"create user, long externalId", "POST", "/Users", `{"userName":"a@example.com","externalId":"` + long + `"}`, 400, "externalId is too long"},
		{"create user, bad active", "POST", "/Users", `{"userName":"a@example.com","active":"maybe"}`, 400, "active must be a boolean"},

		{"replace user, not JSON", "PUT", "/Users/" + id, `[`, 400, "not a SCIM User"},
		{"replace user, bad active", "PUT", "/Users/" + id, `{"userName":"a@example.com","active":3}`, 400, "active must be a boolean"},
		{"replace user, blank userName", "PUT", "/Users/" + id, `{"userName":"  "}`, 400, "userName must be 1 to 320"},
		{"replace user, long externalId", "PUT", "/Users/" + id, `{"externalId":"` + long + `"}`, 400, "externalId is too long"},

		{"patch user, not JSON", "PATCH", "/Users/" + id, `nope`, 400, "not a SCIM PatchOp"},
		{"patch user, no operations", "PATCH", "/Users/" + id, `{"Operations":[]}`, 400, "not a SCIM PatchOp"},
		{"patch user, bad op", "PATCH", "/Users/" + id, `{"Operations":[{"op":"move","path":"active","value":true}]}`, 400, "op must be add"},
		{"patch user, no value", "PATCH", "/Users/" + id, `{"Operations":[{"op":"replace","path":"active"}]}`, 400, "cannot be read"},
		{"patch user, bad active", "PATCH", "/Users/" + id, `{"Operations":[{"op":"replace","path":"active","value":"yes"}]}`, 400, "active must be a boolean"},
		{"patch user, value not an object", "PATCH", "/Users/" + id, `{"Operations":[{"op":"add","value":"x"}]}`, 400, "needs an object value"},
		{"patch user, bad active in object", "PATCH", "/Users/" + id,
			`{"Operations":[{"op":"remove","path":"title"},{"op":"replace","value":{"name":{"formatted":"Ann"},"active":"later"}}]}`, 400, "active must be a boolean"},
		{"patch user, blank userName", "PATCH", "/Users/" + id,
			`{"Operations":[{"op":"replace","path":"displayName","value":" Ann "},{"op":"Replace","path":"userName","value":""}]}`, 400, "userName must be 1 to 320"},
		{"patch user, long externalId", "PATCH", "/Users/" + id,
			`{"Operations":[{"op":"add","value":{"externalId":"` + long + `","name.formatted":"Ann"}}]}`, 400, "externalId is too long"},

		{"create group, not JSON", "POST", "/Groups", `{`, 400, "not a SCIM Group"},
		{"create group, no displayName", "POST", "/Groups", `{"members":[]}`, 400, "displayName must be 1 to 256"},
		{"create group, long externalId", "POST", "/Groups", `{"displayName":"g","externalId":"` + long + `"}`, 400, "externalId is too long"},
		{"replace group, not JSON", "PUT", "/Groups/" + id, `{`, 400, "not a SCIM Group"},
		{"replace group, blank displayName", "PUT", "/Groups/" + id, `{"displayName":"  "}`, 400, "displayName must be 1 to 256"},
		{"replace group, long displayName", "PUT", "/Groups/" + id, `{"displayName":"` + long + `"}`, 400, "displayName must be 1 to 256"},
		{"replace group, long externalId", "PUT", "/Groups/" + id, `{"displayName":"g","externalId":"` + long + `"}`, 400, "externalId is too long"},
		{"patch group, not JSON", "PATCH", "/Groups/" + id, `x`, 400, "not a SCIM PatchOp"},
		{"patch group, no operations", "PATCH", "/Groups/" + id, `{"Operations":[]}`, 400, "not a SCIM PatchOp"},
	})
}

func TestSCIMHelpers(t *testing.T) {
	primary := userInput{Emails: []struct {
		Value   string `json:"value"`
		Primary any    `json:"primary"`
	}{{Value: "second@example.com"}, {Value: " First@Example.com ", Primary: "True"}}}
	if got := primary.email(); got != "first@example.com" {
		t.Errorf("primary email %q", got)
	}
	primary.Emails[1].Primary = false
	if got := primary.email(); got != "second@example.com" {
		t.Errorf("first email without a primary %q", got)
	}
	name := "Ann@Example.com"
	if got := (userInput{UserName: &name}).email(); got != "ann@example.com" {
		t.Errorf("userName email %q", got)
	}
	if got := (userInput{}).email(); got != "" {
		t.Errorf("no email %q", got)
	}

	type nameT = struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	}
	display := " Ann Lee "
	for _, tt := range []struct {
		in   userInput
		want string
	}{
		{userInput{DisplayName: &display}, "Ann Lee"},
		{userInput{Name: &nameT{Formatted: "Dr. Ann"}}, "Dr. Ann"},
		{userInput{Name: &nameT{GivenName: "Ann", FamilyName: "Lee"}}, "Ann Lee"},
	} {
		if got := tt.in.display(); got == nil || *got != tt.want {
			t.Errorf("display %v, want %q", got, tt.want)
		}
	}
	if got := (userInput{Name: &nameT{}}).display(); got != nil {
		t.Errorf("empty name display %q", *got)
	}

	for v, want := range map[any][2]bool{true: {true, true}, " FALSE ": {false, true}, "True": {true, true}, "yes": {false, false}, 1: {false, false}} {
		got, ok := scimBool(v)
		if got != want[0] || ok != want[1] {
			t.Errorf("scimBool(%v) = %v %v", v, got, ok)
		}
	}

	err := scimError(409, "uniqueness", "taken")
	var se *scimErr
	if !errors.As(err, &se) || se.status != 409 || err.Error() != "taken" {
		t.Errorf("scimError %v", err)
	}
	if _, err := validDisplayName(nil); err == nil {
		t.Error("nil displayName accepted")
	}
	if n, err := validDisplayName(&display); err != nil || n != "Ann Lee" {
		t.Errorf("validDisplayName %q %v", n, err)
	}

	col, val, err := parseFilter(`externalId eq "a\"b"`, map[string]string{"externalid": "external_id = $2"})
	if err != nil || col != "external_id = $2" || val != `a"b` {
		t.Errorf("parseFilter %q %q %v", col, val, err)
	}
	if _, _, err := parseFilter(`id eq "\q"`, map[string]string{"id": "id = $2"}); err == nil {
		t.Error("an unreadable value accepted")
	}
}

func TestSCIMPaging(t *testing.T) {
	app := fiber.New()
	app.Get("/", func(c *fiber.Ctx) error {
		start, count := paging(c)
		return c.JSON(fiber.Map{"start": start, "count": count})
	})
	for q, want := range map[string][2]float64{
		"":                          {1, 100},
		"?startIndex=0&count=-5":    {1, 100},
		"?startIndex=3&count=x":     {3, 100},
		"?startIndex=2&count=10":    {2, 10},
		"?startIndex=1&count=99999": {1, scimMaxPage},
	} {
		_, out, _ := call(t, app, "GET", "/"+q, "")
		if out["start"] != want[0] || out["count"] != want[1] {
			t.Errorf("paging %q: %v, want %v", q, out, want)
		}
	}
}

func TestSCIMTokenAndGroupRoleValidation(t *testing.T) {
	db := offlinePool(t)
	app := directApp(uuid.New(), uuid.New(), func(app *fiber.App) {
		app.Post("/scim/tokens", createSCIMToken(db))
		app.Delete("/scim/tokens/:id", revokeSCIMToken(db))
		app.Put("/group-roles", putGroupRoles(db))
	})
	items := make([]string, 101)
	for i := range items {
		items[i] = `{"group_key":"g","role":"member"}`
	}
	runCases(t, app, []reqCase{
		{"token, not JSON", "POST", "/scim/tokens", `{`, 400, "invalid body"},
		{"token, no name", "POST", "/scim/tokens", `{"name":"  "}`, 400, "name must be 1 to 100"},
		{"token, expired", "POST", "/scim/tokens", `{"name":"okta","expires_at":"2020-01-01T00:00:00Z"}`, 400, "in the future"},
		{"token, database down", "POST", "/scim/tokens", `{"name":"okta"}`, 500, "internal error"},
		{"revoke, bad id", "DELETE", "/scim/tokens/nope", "", 404, "not found"},
		{"group roles, not JSON", "PUT", "/group-roles", `{`, 400, "invalid body"},
		{"group roles, too many", "PUT", "/group-roles", `{"items":[` + strings.Join(items, ",") + `]}`, 400, "at most 100"},
		{"group roles, blank key", "PUT", "/group-roles", `{"items":[{"group_key":" ","role":"admin"}]}`, 400, "items[0]: group_key"},
		{"group roles, owner", "PUT", "/group-roles", `{"items":[{"group_key":"g","role":"owner"}]}`, 400, "items[0]: role must be"},
		{"group roles, twice", "PUT", "/group-roles",
			`{"items":[{"group_key":"Admins","role":"admin"},{"group_key":"admins","role":"viewer"}]}`, 400, "items[1]: admins is listed twice"},
		{"group roles, provider lookup fails", "PUT", "/group-roles",
			`{"items":[{"provider_id":"` + uuid.NewString() + `","group_key":"g","role":"admin"}]}`, 500, "internal error"},
	})
}
