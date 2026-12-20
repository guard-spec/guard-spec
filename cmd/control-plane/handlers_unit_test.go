// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/guard-spec/guard-spec/internal/auth"
	"github.com/guard-spec/guard-spec/internal/policy"
)

// TestHandlerRequestValidation covers what the handlers refuse before they
// read the database: malformed ids, bodies and query parameters. The routes
// are mounted without their role checks (directApp), on a pool that never
// connects; a request that got past the checks would answer 500.
func TestHandlerRequestValidation(t *testing.T) {
	db := offlinePool(t)
	eng, err := policy.New()
	if err != nil {
		t.Fatal(err)
	}
	settings := &appSettings{}
	sessions := auth.NewSessions(db)
	id := newIdentity(db, unitSecret, settings)
	rt := unitAlertsRuntime(t, alertsConfig{})
	org, user := uuid.New(), uuid.New()

	app := directApp(org, user, func(app *fiber.App) {
		app.Post("/organizations", createOrg(db))
		app.Post("/cel/validate", validateCEL(eng))
		app.Post("/policy/format", formatCondition())
		app.Get("/requests", listRequests(db))
		app.Get("/api-keys", listAPIKeys(db))
		app.Patch("/api-keys/:keyId", updateAPIKey(db))
		app.Post("/api-keys/:keyId/rotate", rotateAPIKey(db))
		app.Get("/policies", listPolicies(db))
		app.Post("/policies/simulate", simulatePolicies(db, eng, settings))
		app.Post("/policies", createPolicy(db, eng))
		app.Put("/policies/:id", updatePolicy(db, eng))
		app.Delete("/policies/:id", deletePolicy(db))
		app.Get("/policies/:id/versions", listPolicyVersions(db))
		app.Get("/policies/:id/versions/diff", diffPolicyVersions(db))
		app.Post("/policies/:id/rollback", rollbackPolicy(db, eng))
		app.Patch("/org", updateOrgSettings(db))
		app.Delete("/org", deleteOrg(db))
		app.Get("/approvals", listApprovals(db))
		app.Post("/approvals/:id/approve", approveRequest(db))
		app.Post("/approvals/:id/reject", rejectRequest(db))
		app.Post("/requests/:requestId/content", readRequestContent(db, nil))
		app.Get("/exemplars", listExemplars(db))
		app.Post("/exemplars", createExemplar(db))
		app.Put("/exemplars/:id", updateExemplar(db))
		app.Delete("/exemplars/:id", deleteExemplar(db))
		app.Post("/invites", createInvite(db))
		app.Delete("/invites/:inviteId", revokeInvite(db))
		app.Post("/invites/accept", acceptInvite(db, id))
		app.Get("/members", listMembers(db))
		app.Put("/members/:userId", updateMember(db))
		app.Delete("/members/:userId", removeMember(db))
		app.Post("/members/:userId/reset-mfa", resetMemberMFA(db, sessions))
		app.Post("/members/:userId/revoke-sessions", revokeMemberSessions(db, sessions))
		app.Get("/projects/:projectId/members", listProjectMembers(db))
		app.Put("/projects/:projectId/members/:userId", putProjectMember(db))
		app.Delete("/projects/:projectId/members/:userId", deleteProjectMember(db))
		app.Post("/projects", createProject(db))
		app.Get("/projects", listProjects(db))
		app.Get("/admin/users", listAdminUsers(db))
		app.Post("/admin/users", createAdminUser(db))
		app.Put("/admin/users/:id", updateAdminUser(db, sessions))
		app.Delete("/admin/users/:id", deleteAdminUser(db, sessions))
		app.Get("/my-orgs", listMyOrgs(db))
		app.Put("/security", putOrgSecurity(db))
		app.Get("/shadow/disagreements", listShadowDisagreements(db))
		app.Get("/upstreams", listUpstreams(db))
		app.Post("/upstreams", createUpstream(db, settings))
		app.Put("/upstreams/:id", updateUpstream(db, settings))
		app.Delete("/upstreams/:id", deleteUpstream(db))
		app.Post("/upstreams/:id/test", testUpstream(db, settings))
		app.Put("/projects/:projectId/default-upstream", putProjectDefaultUpstream(db))
		app.Delete("/input-settings", deleteInputSettings(db, settings))
		app.Get("/reports/requests.csv", getRequestsReport(db))

		app.Post("/auth/mfa/verify", id.mfaVerify)
		app.Post("/auth/mfa/totp/setup", id.totpSetup)
		app.Post("/auth/mfa/totp/confirm", id.totpConfirm)
		app.Post("/auth/mfa/recovery-codes/regenerate", id.regenerateRecoveryCodes)
		app.Delete("/auth/mfa", id.disableMFA)
		app.Delete("/auth/sessions/:id", id.revokeSession)
		app.Post("/auth/password", id.changePassword)
		app.Get("/auth/oidc/:id/start", id.oidcStart)
		app.Post("/auth/oidc/exchange", id.oidcExchange)
		app.Post("/auth/identities/:providerId/link/start", id.linkStart)
		app.Post("/auth/identities/link/complete", id.linkComplete)
		app.Delete("/auth/identities/:providerId", id.unlinkIdentity)
		app.Post("/admin/identity-providers", id.createProvider)
		app.Put("/admin/identity-providers/:id", id.updateProvider)
		app.Delete("/admin/identity-providers/:id", id.deleteProvider)

		app.Get("/alerts/capabilities", rt.capabilities)
		app.Delete("/me/channel-links/:kind", rt.deleteLink)
		app.Put("/me/channel-links/email", rt.emailLink)
		app.Post("/me/channel-links/email/confirm", rt.emailLinkConfirm)
		app.Post("/me/channel-links/telegram/start", rt.telegramStart)
		app.Post("/me/channel-links/slack", rt.slackLink)
		app.Get("/notifications", rt.listNotifications)
		app.Post("/notifications/read", rt.readNotifications)
		app.Get("/alert-rules", rt.listRules)
		app.Post("/alert-rules", rt.createRule)
		app.Get("/alert-rules/:id", rt.getRule)
		app.Patch("/alert-rules/:id", rt.updateRule)
		app.Delete("/alert-rules/:id", rt.deleteRule)
		app.Post("/alert-rules/:id/test", rt.testRule)
		app.Get("/notification-channels", rt.listChannels)
		app.Post("/notification-channels", rt.createChannel)
		app.Patch("/notification-channels/:id", rt.updateChannel)
		app.Delete("/notification-channels/:id", rt.deleteChannel)
		app.Get("/user-groups", rt.listGroups)
		app.Post("/user-groups", rt.createGroup)
		app.Get("/user-groups/:id", rt.getGroup)
		app.Patch("/user-groups/:id", rt.updateGroup)
		app.Delete("/user-groups/:id", rt.deleteGroup)
		app.Put("/user-groups/:id/members", rt.putGroupMembers)
		app.Get("/alerts", rt.listAlerts)
		app.Get("/alerts/:id", rt.getAlert)
		app.Get("/notification-deliveries", rt.listDeliveries)
		app.Put("/me/notification-prefs", rt.putPrefs)
		app.Get("/integrations/email/confirm", rt.confirmEmail)
		app.Post("/integrations/telegram/webhook", rt.telegramWebhook)
	})

	long := strings.Repeat("r", 2001)
	badCursor := "cursor=not-base64!"
	cases := []reqCase{
		// Organizations, policies, keys and requests (main.go).
		{"create org without slug", "POST", "/organizations", `{"name":"Acme"}`, 400, "name and slug are required"},
		{"create org, database down", "POST", "/organizations", `{"name":"Acme","slug":"acme"}`, 500, "internal error"},
		{"validate CEL, not JSON", "POST", "/cel/validate", `{`, 400, "invalid body"},
		{"validate CEL, bad tree", "POST", "/cel/validate", `{"condition":{"op":"nope"}}`, 400, ""},
		{"format condition without one", "POST", "/policy/format", `{}`, 400, "condition is required"},
		{"requests, bad cursor", "GET", "/requests?" + badCursor, "", 400, "invalid cursor"},
		{"api keys, bad limit", "GET", "/api-keys?limit=0", "", 400, "limit must be between"},
		{"update key, not JSON", "PATCH", "/api-keys/gs_1", `{`, 400, ""},
		{"update key, nothing to change", "PATCH", "/api-keys/gs_1", `{}`, 400, "rpm_limit, tpm_limit, allowed_cidrs or expires_at is required"},
		{"update key, bad CIDR", "PATCH", "/api-keys/gs_1", `{"allowed_cidrs":["not-a-cidr"]}`, 400, ""},
		{"rotate key, not JSON", "POST", "/api-keys/gs_1/rotate", `{`, 400, "invalid body"},
		{"rotate key, overlap too long", "POST", "/api-keys/gs_1/rotate", `{"overlap_hours":100000}`, 400, "overlap_hours must be between 0 and"},
		{"policies, bad cursor", "GET", "/policies?" + badCursor, "", 400, "invalid cursor"},
		{"simulate, not JSON", "POST", "/policies/simulate", `{`, 400, "invalid body"},
		{"simulate, bad rules", "POST", "/policies/simulate", `{"rules":[{"name":""}]}`, 400, "rules:"},
		{"create policy without name", "POST", "/policies", `{"rules":[]}`, 400, "name and rules are required"},
		{"create policy, long reason", "POST", "/policies", `{"name":"p","reason":"` + long + `"}`, 400, "reason must be at most"},
		{"create policy, bad rules", "POST", "/policies", `{"name":"p","rules":"nope"}`, 400, ""},
		{"update policy, bad id", "PUT", "/policies/nope", `{}`, 400, "invalid policy id"},
		{"update policy, not JSON", "PUT", "/policies/" + uuid.NewString(), `{`, 400, "invalid body"},
		{"update policy, long reason", "PUT", "/policies/" + uuid.NewString(), `{"reason":"` + long + `"}`, 400, "reason must be at most"},
		{"update policy, bad rules", "PUT", "/policies/" + uuid.NewString(), `{"rules":"nope"}`, 400, ""},
		{"delete policy, bad id", "DELETE", "/policies/nope", "", 400, "invalid policy id"},
		{"versions, bad id", "GET", "/policies/nope/versions", "", 400, "invalid policy id"},
		{"diff, bad id", "GET", "/policies/nope/versions/diff", "", 400, "invalid policy id"},
		{"diff, negative version", "GET", "/policies/" + uuid.NewString() + "/versions/diff?from=-1", "", 400, "from and to must be version numbers"},
		{"rollback, bad id", "POST", "/policies/nope/rollback", `{}`, 400, "invalid policy id"},
		{"rollback, not JSON", "POST", "/policies/" + uuid.NewString() + "/rollback", `{`, 400, "invalid body"},
		{"rollback, negative version", "POST", "/policies/" + uuid.NewString() + "/rollback", `{"version":-2}`, 400, "version must be a version number"},
		{"org settings without audit_store_content", "PATCH", "/org", `{}`, 400, "audit_store_content (boolean) is required"},

		// Approvals and stored content.
		{"delete org, not JSON", "DELETE", "/org", `{`, 400, "confirm (the organization's slug) is required"},
		{"delete org, long reason", "DELETE", "/org", `{"confirm":"x","reason":"` + long + `"}`, 400, "reason must be at most"},
		{"approvals, bad status", "GET", "/approvals?status=lost", "", 400, "status must be pending"},
		{"approve, bad id", "POST", "/approvals/nope/approve", "", 400, "invalid request id"},
		{"approve, not JSON", "POST", "/approvals/" + uuid.NewString() + "/approve", `{`, 400, "invalid body"},
		{"reject, bad id", "POST", "/approvals/nope/reject", "", 400, "invalid request id"},
		{"reject, long note", "POST", "/approvals/" + uuid.NewString() + "/reject", `{"note":"` + long + `"}`, 400, "note must be at most"},
		{"content, bad id", "POST", "/requests/nope/content", "", 400, "invalid request id"},

		// Exemplars.
		{"exemplars, bad limit", "GET", "/exemplars?limit=x", "", 400, "limit must be between"},
		{"create exemplar, not JSON", "POST", "/exemplars", `{`, 400, "invalid body"},
		{"create exemplar, no text", "POST", "/exemplars", `{"label":"block"}`, 400, "label and text are required"},
		{"create exemplar, bad label", "POST", "/exemplars", `{"label":"maybe","text":"t"}`, 400, "label must be block or allow"},
		{"create exemplar, blank text", "POST", "/exemplars", `{"label":"allow","text":"  "}`, 400, "text must be 1 to 4000"},
		{"create exemplar, long source", "POST", "/exemplars", `{"label":"allow","text":"t","source":"` + strings.Repeat("s", 201) + `"}`, 400, "source must be at most 200"},
		{"update exemplar, bad id", "PUT", "/exemplars/nope", `{}`, 400, "invalid exemplar id"},
		{"update exemplar, not JSON", "PUT", "/exemplars/" + uuid.NewString(), `{`, 400, "invalid body"},
		{"update exemplar, bad label", "PUT", "/exemplars/" + uuid.NewString(), `{"label":"x"}`, 400, "label must be block or allow"},
		{"delete exemplar, bad id", "DELETE", "/exemplars/nope", "", 400, "invalid exemplar id"},

		// Invites.
		{"invite, not JSON", "POST", "/invites", `{`, 400, "invalid body"},
		{"invite, bad email", "POST", "/invites", `{"email":"@example.com"}`, 400, "a valid email is required"},
		{"invite, bad role", "POST", "/invites", `{"email":"a@example.com","role":"king"}`, 400, "role must be viewer"},
		{"invite, above own role", "POST", "/invites", `{"email":"a@example.com","role":"owner"}`, 403, "above your own"},
		{"revoke invite, bad id", "DELETE", "/invites/nope", "", 400, "invalid invite id"},
		{"accept invite, no token", "POST", "/invites/accept", `{"password":"x"}`, 400, "token and password are required"},
		{"accept invite, short password", "POST", "/invites/accept", `{"token":"t","password":"short"}`, 400, "password must be 12 to 72"},

		// Members, projects and instance users.
		{"members, bad role", "GET", "/members?role=king", "", 400, "role must be viewer"},
		{"members, bad cursor", "GET", "/members?" + badCursor, "", 400, "invalid cursor"},
		{"update member, bad id", "PUT", "/members/nope", `{}`, 400, "invalid user id"},
		{"update member, not JSON", "PUT", "/members/" + uuid.NewString(), `{`, 400, "invalid body"},
		{"remove member, bad id", "DELETE", "/members/nope", "", 400, "invalid user id"},
		{"reset MFA, bad id", "POST", "/members/nope/reset-mfa", "", 400, "invalid user id"},
		{"revoke sessions, bad id", "POST", "/members/nope/revoke-sessions", "", 400, "invalid user id"},
		{"project members, bad project", "GET", "/projects/nope/members", "", 400, "invalid project id"},
		{"put project member, bad project", "PUT", "/projects/nope/members/" + uuid.NewString(), `{}`, 400, "invalid project id"},
		{"put project member, bad user", "PUT", "/projects/" + uuid.NewString() + "/members/nope", `{}`, 400, "invalid user id"},
		{"delete project member, bad project", "DELETE", "/projects/nope/members/" + uuid.NewString(), "", 400, "invalid project id"},
		{"delete project member, bad user", "DELETE", "/projects/" + uuid.NewString() + "/members/nope", "", 400, "invalid user id"},
		{"create project, bad slug", "POST", "/projects", `{"name":"P","slug":"Not A Slug"}`, 400, "name and slug"},
		{"projects, bad limit", "GET", "/projects?limit=-1", "", 400, "limit must be between"},
		{"admin users, bad cursor", "GET", "/admin/users?" + badCursor, "", 400, "invalid cursor"},
		{"create admin user, not JSON", "POST", "/admin/users", `{`, 400, "invalid body"},
		{"create admin user, bad email", "POST", "/admin/users", `{"email":"nope"}`, 400, "a valid email is required"},
		{"create admin user, short password", "POST", "/admin/users", `{"email":"a@example.com","password":"short"}`, 400, "password must be 12 to 72"},
		{"update admin user, bad id", "PUT", "/admin/users/nope", `{}`, 400, "invalid user id"},
		{"update admin user, not JSON", "PUT", "/admin/users/" + uuid.NewString(), `{`, 400, "invalid body"},
		{"delete admin user, bad id", "DELETE", "/admin/users/nope", "", 400, "invalid user id"},
		{"my orgs, bad limit", "GET", "/my-orgs?limit=abc", "", 400, "limit must be between"},
		{"security, not JSON", "PUT", "/security", `{`, 400, "invalid body"},

		// Shadow mode, upstreams, input settings, reports, activity.
		{"disagreements, bad limit", "GET", "/shadow/disagreements?limit=0", "", 400, "limit must be between"},
		{"disagreements, bad project", "GET", "/shadow/disagreements?project_id=nope", "", 400, "invalid project_id"},
		{"upstreams, bad cursor", "GET", "/upstreams?" + badCursor, "", 400, "invalid cursor"},
		{"create upstream, not JSON", "POST", "/upstreams", `{`, 400, "invalid body"},
		{"update upstream, bad id", "PUT", "/upstreams/nope", `{}`, 400, "invalid upstream id"},
		{"update upstream, not JSON", "PUT", "/upstreams/" + uuid.NewString(), `{`, 400, "invalid body"},
		{"delete upstream, bad id", "DELETE", "/upstreams/nope", "", 400, "invalid upstream id"},
		{"test upstream, bad id", "POST", "/upstreams/nope/test", "", 400, "invalid upstream id"},
		{"project default upstream, bad project", "PUT", "/projects/nope/default-upstream", `{}`, 400, "invalid project id"},
		{"project default upstream, not JSON", "PUT", "/projects/" + uuid.NewString() + "/default-upstream", `{`, 400, ""},
		{"delete input settings, not JSON", "DELETE", "/input-settings", `{`, 400, "invalid body"},
		{"delete input settings, long reason", "DELETE", "/input-settings", `{"reason":"` + long + `"}`, 400, "reason must be at most"},
		{"report, bad window", "GET", "/reports/requests.csv?window=forever", "", 400, ""},
		{"report, bad project", "GET", "/reports/requests.csv?project_id=nope", "", 400, "invalid project_id"},

		// Identity: 2FA, sessions, passwords, SSO and providers.
		{"MFA verify without code", "POST", "/auth/mfa/verify", `{"mfa_token":"t"}`, 400, "mfa_token and code are required"},
		{"TOTP setup without MFA_ENC_KEY", "POST", "/auth/mfa/totp/setup", "", 503, "MFA_ENC_KEY"},
		{"TOTP confirm without MFA_ENC_KEY", "POST", "/auth/mfa/totp/confirm", `{"code":"123456"}`, 503, "MFA_ENC_KEY"},
		{"regenerate codes without code", "POST", "/auth/mfa/recovery-codes/regenerate", `{"code":" "}`, 400, "code is required"},
		{"disable MFA without code", "DELETE", "/auth/mfa", `{}`, 400, "code is required"},
		{"revoke session, bad id", "DELETE", "/auth/sessions/nope", "", 400, "invalid session id"},
		{"change password, not JSON", "POST", "/auth/password", `{`, 400, "invalid body"},
		{"change password, short", "POST", "/auth/password", `{"current_password":"x","new_password":"short"}`, 400, "password must be 12 to 72"},
		{"OIDC start, bad provider", "GET", "/auth/oidc/nope/start", "", 404, ""},
		{"OIDC start, bad redirect", "GET", "/auth/oidc/" + uuid.NewString() + "/start?redirect=https://evil.example.com", "", 400, "redirect must be a path under /ui/"},
		{"OIDC exchange without code", "POST", "/auth/oidc/exchange", `{}`, 400, "code is required"},
		{"link start, bad provider", "POST", "/auth/identities/nope/link/start", "", 404, ""},
		{"link complete without code", "POST", "/auth/identities/link/complete", `{}`, 400, "code is required"},
		{"unlink, bad provider", "DELETE", "/auth/identities/nope", "", 404, "not found"},
		{"create provider, not JSON", "POST", "/admin/identity-providers", `{`, 400, "invalid body"},
		{"create provider, bad type", "POST", "/admin/identity-providers", `{"type":"ldap","display_name":"x"}`, 400, ""},
		{"update provider, bad id", "PUT", "/admin/identity-providers/nope", `{}`, 404, "not found"},
		{"delete provider, bad id", "DELETE", "/admin/identity-providers/nope", "", 404, "not found"},

		// Alerts: rules, channels, groups, history, links, notifications.
		{"capabilities, bad org", "GET", "/alerts/capabilities?org_id=nope", "", 400, "invalid org_id"},
		{"delete link, unknown kind", "DELETE", "/me/channel-links/fax", "", 404, "not found"},
		{"email link without SMTP", "PUT", "/me/channel-links/email", `{"address":"a@example.com"}`, 503, "SMTP is not configured"},
		{"telegram start without a bot", "POST", "/me/channel-links/telegram/start", "", 503, "Telegram is not configured"},
		{"slack link without a token", "POST", "/me/channel-links/slack", "", 503, "Slack is not configured"},
		{"email link confirm, unknown field", "POST", "/me/channel-links/email/confirm", `{"nope":1}`, 400, "invalid body"},
		{"notifications, bad cursor", "GET", "/notifications?" + badCursor, "", 400, "invalid cursor"},
		{"read notifications, unknown field", "POST", "/notifications/read", `{"every":true}`, 400, "invalid body"},
		{"read notifications, nothing named", "POST", "/notifications/read", `{}`, 400, "ids or all is required"},
		{"read notifications, too many", "POST", "/notifications/read", `{"ids":[` + strings.Repeat(`"`+uuid.NewString()+`",`, 500) + `"` + uuid.NewString() + `"]}`, 400, "at most 500 ids"},
		{"rules, bad limit", "GET", "/alert-rules?limit=0", "", 400, "limit must be between"},
		{"create rule, unknown field", "POST", "/alert-rules", `{"nope":1}`, 400, "invalid body"},
		{"create rule, invalid", "POST", "/alert-rules", `{"name":"r","event_types":[]}`, 400, "event_types"},
		{"get rule, bad id", "GET", "/alert-rules/nope", "", 404, "not found"},
		{"update rule, bad id", "PATCH", "/alert-rules/nope", `{}`, 404, "not found"},
		{"update rule, unknown field", "PATCH", "/alert-rules/" + uuid.NewString(), `{"nope":1}`, 400, "invalid body"},
		{"delete rule, bad id", "DELETE", "/alert-rules/nope", "", 404, "not found"},
		{"test rule, bad id", "POST", "/alert-rules/nope/test", "", 404, "not found"},
		{"channels, bad cursor", "GET", "/notification-channels?" + badCursor, "", 400, "invalid cursor"},
		{"create channel, unknown field", "POST", "/notification-channels", `{"nope":1}`, 400, "invalid body"},
		{"create channel without kind", "POST", "/notification-channels", `{"name":"x"}`, 400, "kind is required"},
		{"create channel, bad secret_env", "POST", "/notification-channels", `{"name":"x","kind":"teams","secret_env":7}`, 400, "secret_env must be a variable name or null"},
		{"create channel, invalid", "POST", "/notification-channels", `{"name":"x","kind":"teams"}`, 400, "secret_env is required"},
		{"update channel, bad id", "PATCH", "/notification-channels/nope", `{}`, 404, "not found"},
		{"update channel, unknown field", "PATCH", "/notification-channels/" + uuid.NewString(), `{"nope":1}`, 400, "invalid body"},
		{"delete channel, bad id", "DELETE", "/notification-channels/nope", "", 404, "not found"},
		{"groups, bad cursor", "GET", "/user-groups?" + badCursor, "", 400, "invalid cursor"},
		{"create group, unknown field", "POST", "/user-groups", `{"nope":1}`, 400, "invalid body"},
		{"create group, no name", "POST", "/user-groups", `{"name":""}`, 400, "name is required"},
		{"get group, bad id", "GET", "/user-groups/nope", "", 404, "not found"},
		{"update group, bad id", "PATCH", "/user-groups/nope", `{}`, 404, "not found"},
		{"update group, unknown field", "PATCH", "/user-groups/" + uuid.NewString(), `{"nope":1}`, 400, "invalid body"},
		{"delete group, bad id", "DELETE", "/user-groups/nope", "", 404, "not found"},
		{"group members, bad id", "PUT", "/user-groups/nope/members", `{}`, 404, "not found"},
		{"group members, unknown field", "PUT", "/user-groups/" + uuid.NewString() + "/members", `{"ids":[]}`, 400, "invalid body"},
		{"alerts, bad limit", "GET", "/alerts?limit=0", "", 400, "limit must be between"},
		{"alerts, bad state", "GET", "/alerts?state=open", "", 400, "state must be firing or resolved"},
		{"alerts, bad rule", "GET", "/alerts?rule_id=nope", "", 400, "invalid rule_id"},
		{"alert, bad id", "GET", "/alerts/nope", "", 404, "not found"},
		{"deliveries, bad limit", "GET", "/notification-deliveries?limit=0", "", 400, "limit must be between"},
		{"deliveries, bad state", "GET", "/notification-deliveries?state=lost", "", 400, "state must be pending"},
		{"deliveries, bad rule", "GET", "/notification-deliveries?rule_id=nope", "", 400, "invalid rule_id"},
		{"prefs, unknown field", "PUT", "/me/notification-prefs", `[{"kind":"email"}]`, 400, "invalid body"},
		{"prefs, too many", "PUT", "/me/notification-prefs", `[{"channel_kind":"email","min_severity":"info"},{"channel_kind":"slack","min_severity":"info"},{"channel_kind":"telegram","min_severity":"info"},{"channel_kind":"email","min_severity":"info"}]`, 400, "one entry per channel kind"},
		{"prefs, twice", "PUT", "/me/notification-prefs", `[{"channel_kind":"email","min_severity":"info"},{"channel_kind":"email","min_severity":"info"}]`, 400, "once each"},
		{"prefs, bad severity", "PUT", "/me/notification-prefs", `[{"channel_kind":"slack","min_severity":"loud"}]`, 400, "min_severity must be"},
		{"telegram webhook without a bot", "POST", "/integrations/telegram/webhook", `{}`, 404, "not found"},
	}
	runCases(t, app, cases)

	// The email confirmation link answers in plain text.
	status, _, ct := call(t, app, "GET", "/integrations/email/confirm?token=", "")
	if status != 400 || !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("confirm without a token: %d %q", status, ct)
	}
	if status, _, _ := call(t, app, "GET", "/integrations/email/confirm?token="+strings.Repeat("t", 65), ""); status != 400 {
		t.Errorf("confirm with a long token: %d", status)
	}
	if status, _, _ := call(t, app, "GET", "/integrations/email/confirm?token=abc", ""); status != 500 {
		t.Errorf("confirm, database down: %d", status)
	}
}

// The default organization cannot be deleted.
func TestDeleteDefaultOrgRefused(t *testing.T) {
	db := offlinePool(t)
	app := directApp(defaultOrgID, uuid.New(), func(app *fiber.App) { app.Delete("/org", deleteOrg(db)) })
	runCases(t, app, []reqCase{{"default org", "DELETE", "/org", `{"confirm":"default"}`, 409, "cannot be deleted"}})
}

// With MFA_ENC_KEY set, the 2FA handlers check the code before the database.
func TestTOTPConfirmNeedsCode(t *testing.T) {
	db := offlinePool(t)
	box, err := auth.NewSecretBox("aW50ZWdyYXRpb24tdGVzdC1tZmEta2V5LTMyYnl0ZXM=")
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity(db, unitSecret, &appSettings{mfaBox: box})
	app := directApp(uuid.New(), uuid.New(), func(app *fiber.App) {
		app.Post("/confirm", id.totpConfirm)
		app.Post("/setup", id.totpSetup)
	})
	runCases(t, app, []reqCase{
		{"no code", "POST", "/confirm", `{}`, 400, "code is required"},
		{"setup, database down", "POST", "/setup", "", 500, "internal error"},
	})
}
