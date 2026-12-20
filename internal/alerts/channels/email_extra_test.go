// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package channels

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// smtpServer is a scripted SMTP server on loopback. fail maps a command
// (MAIL, RCPT, DATA, AUTH, ".", GREETING) to the reply that refuses it.
type smtpServer struct {
	implicitTLS bool
	startTLS    bool
	auth        bool
	fail        map[string]string
}

// testTLS returns a server config and a client config that trusts it
// (httptest's certificate is valid for 127.0.0.1).
func testTLS(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv.TLS, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
}

func (s smtpServer) start(t *testing.T, serverTLS *tls.Config) (string, chan string) {
	t.Helper()
	var ln net.Listener
	var err error
	if s.implicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		r := bufio.NewReader(conn)
		say := func(l string) { _, _ = io.WriteString(conn, l+"\r\n") }
		if reply, ok := s.fail["GREETING"]; ok {
			say(reply)
			return
		}
		say("220 fake ESMTP")
		var data strings.Builder
		inData, secure := false, s.implicitTLS
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					if reply, ok := s.fail["."]; ok {
						say(reply)
						continue
					}
					got <- data.String()
					say("250 queued")
					continue
				}
				data.WriteString(line)
				continue
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			verb := strings.Fields(cmd + " x")[0]
			if reply, ok := s.fail[verb]; ok {
				say(reply)
				continue
			}
			switch verb {
			case "EHLO":
				// The first line is the server name; extensions follow.
				lines := []string{"fake"}
				if s.startTLS && !secure {
					lines = append(lines, "STARTTLS")
				}
				if s.auth {
					lines = append(lines, "AUTH PLAIN")
				}
				for i, l := range lines {
					sep := "-"
					if i == len(lines)-1 {
						sep = " "
					}
					say("250" + sep + l)
				}
			case "STARTTLS":
				say("220 go ahead")
				tc := tls.Server(conn, serverTLS)
				if err := tc.Handshake(); err != nil {
					return
				}
				conn, r, secure = tc, bufio.NewReader(tc), true
			case "AUTH":
				say("235 ok")
			case "DATA":
				inData = true
				say("354 go")
			case "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return ln.Addr().String(), got
}

func decodeBody(t *testing.T, msg string) (headers, body string) {
	t.Helper()
	parts := strings.SplitN(msg, "\r\n\r\n", 2)
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(parts[1], "\r\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	return parts[0], string(raw)
}

func TestSendTextOverStartTLS(t *testing.T) {
	serverTLS, clientTLS := testTLS(t)
	addr, got := smtpServer{startTLS: true, auth: true}.start(t, serverTLS)
	e := &Email{SMTP: SMTPConfig{URL: "smtp://alerts:smtp-pass-123@" + addr, From: "alerts@example.com"}, TLS: clientTLS}
	body := "Your code is 123456.\n" + strings.Repeat("Confirm at https://guard.example.com/confirm ", 5)
	if err := e.SendText(context.Background(), "sec@example.com", "Confirm\r\nBcc: x@example.com", body); err != nil {
		t.Fatal(err)
	}
	headers, text := decodeBody(t, <-got)
	if text != body {
		t.Fatalf("body %q", text)
	}
	if !strings.Contains(headers, "To: sec@example.com") || strings.Contains(headers, "\r\nBcc:") ||
		!strings.Contains(headers, "Auto-Submitted: auto-generated") {
		t.Fatalf("headers\n%s", headers)
	}
}

func TestSendTextRefusals(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		e    *Email
		to   string
	}{
		{"disabled", &Email{}, "a@example.com"},
		{"bad recipient", &Email{SMTP: SMTPConfig{URL: "smtp://127.0.0.1:1", From: "a@example.com"}}, "Name <a@example.com>"},
		{"bad from", &Email{SMTP: SMTPConfig{URL: "smtp://127.0.0.1:1", From: "not an address"}}, "a@example.com"},
		{"bad url", &Email{SMTP: SMTPConfig{URL: "smtp:///nohost", From: "a@example.com"}}, "a@example.com"},
	}
	for _, tc := range cases {
		err := tc.e.SendText(ctx, tc.to, "s", "b")
		if ce := asError(t, err); !ce.Permanent {
			t.Errorf("%s: %+v", tc.name, ce)
		}
	}
	e := &Email{SMTP: SMTPConfig{URL: "smtp://alerts:smtp-pass-123@127.0.0.1:1", From: "a@example.com"}}
	err := e.SendText(ctx, "b@example.com", "s", "b")
	if ce := asError(t, err); ce.Permanent || strings.Contains(ce.Msg, "smtp-pass-123") || !strings.HasPrefix(ce.Msg, "email: ") {
		t.Fatalf("dial failure: %+v", ce)
	}
}

func TestEmailOverImplicitTLSToConfiguredRecipients(t *testing.T) {
	serverTLS, clientTLS := testTLS(t)
	addr, got := smtpServer{implicitTLS: true}.start(t, serverTLS)
	e := &Email{SMTP: SMTPConfig{URL: "smtps://" + addr, From: "Guard Spec <alerts@example.com>"}, TLS: clientTLS}
	res, err := e.Send(context.Background(), &Message{Config: map[string]any{"to": []any{"a@example.com", 7, "B <b@example.com>"},
		"lang": "vi"}, Payload: testPayload(), Lang: "en"})
	if err != nil || res.Status != 250 {
		t.Fatalf("%+v %v", res, err)
	}
	headers, text := decodeBody(t, <-got)
	if !strings.Contains(headers, "To: a@example.com, b@example.com") || !strings.Contains(text, "Mở cảnh báo") {
		t.Fatalf("headers\n%s\nbody\n%s", headers, text)
	}
}

func TestEmailSMTPFailures(t *testing.T) {
	serverTLS, clientTLS := testTLS(t)
	// Trusts no certificate: the STARTTLS handshake fails.
	untrusted := &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	cases := []struct {
		name      string
		srv       smtpServer
		tls       *tls.Config
		user      bool
		permanent bool
	}{
		{"greeting", smtpServer{fail: map[string]string{"GREETING": "554 go away"}}, clientTLS, false, true},
		{"auth", smtpServer{auth: true, fail: map[string]string{"AUTH": "535 bad credentials"}}, clientTLS, true, true},
		{"mail", smtpServer{fail: map[string]string{"MAIL": "451 try later"}}, clientTLS, false, false},
		{"rcpt", smtpServer{fail: map[string]string{"RCPT": "550 no such user"}}, clientTLS, false, true},
		{"data", smtpServer{fail: map[string]string{"DATA": "452 full"}}, clientTLS, false, false},
		{"end of data", smtpServer{fail: map[string]string{".": "554 rejected"}}, clientTLS, false, true},
		{"starttls", smtpServer{startTLS: true}, untrusted, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := tc.srv.start(t, serverTLS)
			u := "smtp://" + addr
			if tc.user {
				u = "smtp://alerts:smtp-pass-123@" + addr
			}
			e := &Email{SMTP: SMTPConfig{URL: u, From: "alerts@example.com"}, TLS: tc.tls}
			_, err := e.Send(context.Background(), &Message{Target: "sec@example.com", Payload: testPayload()})
			ce := asError(t, err)
			if ce.Permanent != tc.permanent || strings.Contains(ce.Msg, "smtp-pass-123") {
				t.Fatalf("%+v, want permanent=%v", ce, tc.permanent)
			}
		})
	}
}

func TestEmailRefusals(t *testing.T) {
	ctx := context.Background()
	p := testPayload()
	cases := []struct {
		name string
		e    *Email
		m    *Message
	}{
		{"disabled", &Email{}, &Message{Target: "a@example.com", Payload: p}},
		{"no recipient", &Email{SMTP: SMTPConfig{URL: "smtp://h", From: "a@example.com"}}, &Message{Payload: p}},
		{"no address in config", &Email{SMTP: SMTPConfig{URL: "smtp://h", From: "a@example.com"}},
			&Message{Config: map[string]any{"to": []any{1}}, Payload: p}},
		{"bad recipient", &Email{SMTP: SMTPConfig{URL: "smtp://h", From: "a@example.com"}}, &Message{Target: "nope", Payload: p}},
		{"bad from", &Email{SMTP: SMTPConfig{URL: "smtp://h", From: "nope"}}, &Message{Target: "a@example.com", Payload: p}},
		{"bad url", &Email{SMTP: SMTPConfig{URL: "smtp://", From: "a@example.com"}}, &Message{Target: "a@example.com", Payload: p}},
	}
	for _, tc := range cases {
		_, err := tc.e.Send(ctx, tc.m)
		if ce := asError(t, err); !ce.Permanent {
			t.Errorf("%s: %+v", tc.name, ce)
		}
	}
}

func TestBuildEmailHeaders(t *testing.T) {
	p := testPayload()
	msg, err := BuildEmail("Alerts <a@example.com>\r\nBcc: x@example.com", []string{"b@example.com"}, &p, "fr", "id\r\n1")
	if err != nil {
		t.Fatal(err)
	}
	headers, body := decodeBody(t, string(msg))
	if strings.Contains(headers, "\r\nBcc:") || !strings.Contains(headers, "Message-ID: <id  1@guard-spec>") {
		t.Fatalf("header injection:\n%s", headers)
	}
	if !strings.Contains(body, "Open the alert") {
		t.Fatalf("unknown language must fall back to English:\n%s", body)
	}
	if isLoopback("mail.example.com") || !isLoopback("localhost") || !isLoopback("::1") {
		t.Fatal("isLoopback")
	}
}
