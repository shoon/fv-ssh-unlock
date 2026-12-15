// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2025-2026 ncdents, LLC.

package fvcore

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestLogSafeInlineEscapesControlAndFormattingCharacters(t *testing.T) {
	got := logSafeInline("host\r\nspoof\x1b]52;c;value\a\u202e\U000E0001")
	if strings.ContainsAny(got, "\r\n\x1b\a") || strings.ContainsRune(got, '\u202e') {
		t.Fatalf("logSafeInline retained a control or formatting character: %q", got)
	}
	if !strings.Contains(got, `\U000E0001`) {
		t.Fatalf("non-BMP formatting character was not escaped: %q", got)
	}
}

func newClient(hostKey ssh.HostKeyCallback) *RealSSHClient {
	return &RealSSHClient{DialTimeout: 5 * time.Second, HostKeyCallback: hostKey}
}

func TestAnalyzePromptLockedCorrectPassword(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret"})
	c := newClient(ts.fixedHostKey())

	status, out, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "s3cret", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusUnlocked {
		t.Fatalf("expected StatusUnlocked, got %v", status)
	}
	if !ts.receivedPassword("s3cret") {
		t.Errorf("server never received the password over keyboard-interactive")
	}
	if out == "" {
		t.Errorf("expected captured banner text")
	}
}

func TestUnlockReturnsImmediatelyWhenServerHoldsAfterSuccess(t *testing.T) {
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	ts := startTestServer(t, testServerConfig{
		password:         "s3cret",
		holdAfterSuccess: hold,
	})
	c := newClient(ts.fixedHostKey())

	started := time.Now()
	result := Unlock(context.Background(), c, &mockStore{pw: "s3cret"}, ts.addr, "user", "credential", "", 2*time.Second)
	if result.Error != nil || result.Status != StatusUnlocked {
		t.Fatalf("unlock result = %+v", result)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("unlock waited %v for a server that held the connection after success", elapsed)
	}
	if !ts.receivedPassword("s3cret") {
		t.Fatal("server never received the password")
	}
}

func TestAnalyzePromptMarksTimeoutAfterPasswordAsUnacknowledged(t *testing.T) {
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	ts := startTestServer(t, testServerConfig{
		password:         "s3cret",
		successMsg:       "server is transitioning without an acknowledgement",
		holdAfterSuccess: hold,
	})
	c := newClient(ts.fixedHostKey())
	c.DialTimeout = 100 * time.Millisecond

	status, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "s3cret", "")
	if status != StatusUnknown || !errors.Is(err, ErrUnlockOutcomeUnknown) {
		t.Fatalf("status=%v err=%v, want unknown unacknowledged outcome", status, err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v does not preserve the transport deadline", err)
	}
	if !ts.receivedPassword("s3cret") {
		t.Fatal("server never received the password")
	}
}

func TestWatchSSHServiceTransitionDetectsTCPDown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	passwordAnswered := make(chan struct{})
	detected := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go watchSSHServiceTransition(ctx, address, passwordAnswered, 10*time.Millisecond, 10*time.Millisecond, func() {
		close(detected)
	})

	// The watcher's baseline connection proves that this endpoint accepts a
	// separate TCP connection before password submission.
	baseline, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = baseline.Close()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	close(passwordAnswered)

	select {
	case <-detected:
	case <-ctx.Done():
		t.Fatal("TCP service transition was not detected")
	}
}

func TestAnalyzePromptLockedWrongPassword(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret"})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "wrong", "")
	if status != StatusLocked {
		t.Fatalf("expected StatusLocked, got %v", status)
	}
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed, got %v", err)
	}
}

func TestAnalyzePromptAlreadyUnlocked(t *testing.T) {
	ts := startTestServer(t, testServerConfig{state: "unlocked"})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "whatever", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusUnlockedRecently {
		t.Fatalf("expected StatusUnlockedRecently, got %v", status)
	}
}

// TestAnalyzePromptEofIsNotSuccess ensures that a connection that closes
// without the success banner is NOT reported as a successful unlock.
func TestAnalyzePromptEofIsNotSuccess(t *testing.T) {
	// A raw TCP server that accepts then immediately closes: no SSH, no banner.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	c := newClient(ssh.FixedHostKey(mustHostKey(t)))
	status, _, err := c.AnalyzePrompt(context.Background(), ln.Addr().String(), "user", "pw", "")
	if status == StatusUnlocked {
		t.Fatalf("a bare connection close must not be reported as unlocked")
	}
	if err == nil {
		t.Fatalf("expected an error for a closed connection")
	}
}

func TestAnalyzePromptHostKeyMismatch(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret"})
	// Pin a DIFFERENT key than the server presents.
	c := newClient(ssh.FixedHostKey(mustHostKey(t)))

	status, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "s3cret", "")
	if err == nil {
		t.Fatalf("expected host-key verification to fail")
	}
	if status == StatusUnlocked {
		t.Fatalf("must not report unlocked when the host key does not match")
	}
	if ts.receivedPassword("s3cret") {
		t.Errorf("password must NOT be sent to a host that fails key verification")
	}
}

func TestAnalyzePromptNoHostKeyFailsClosed(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret"})
	// No HostKeyCallback and not insecure -> must refuse to connect.
	c := &RealSSHClient{DialTimeout: 5 * time.Second}

	_, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "s3cret", "")
	if err == nil {
		t.Fatalf("expected fail-closed error with no host-key verification configured")
	}
	if ts.receivedPassword("s3cret") {
		t.Errorf("password must NOT be sent when host-key verification is unconfigured")
	}
}

func TestAnalyzePromptConnectionRefused(t *testing.T) {
	// Grab a free port, then close it so the dial is refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	c := newClient(ssh.FixedHostKey(mustHostKey(t)))
	_, _, err = c.AnalyzePrompt(context.Background(), addr, "user", "pw", "")
	if !errors.Is(err, ErrConnectionRefused) {
		t.Fatalf("expected ErrConnectionRefused, got %v", err)
	}
}

func TestAnalyzePromptContextCancelled(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := newClient(ts.fixedHostKey())
	status, _, err := c.AnalyzePrompt(ctx, ts.addr, "user", "s3cret", "")
	if err == nil {
		t.Fatalf("expected context cancellation error")
	}
	if status == StatusUnlocked {
		t.Fatalf("cancelled context must not report unlocked")
	}
}

// TestAnalyzePromptRefusesUnexpectedPrompts verifies the client never answers a
// multi-question challenge, so a hostile server cannot harvest the password.
func TestAnalyzePromptRefusesUnexpectedPrompts(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret", extraQuestions: 2})
	c := newClient(ts.fixedHostKey())

	status, _, _ := c.AnalyzePrompt(context.Background(), ts.addr, "user", "s3cret", "")
	if status == StatusUnlocked {
		t.Fatalf("must not report unlocked for an unexpected multi-question challenge")
	}
	if ts.receivedPassword("s3cret") {
		t.Fatalf("password must NOT be sent in answer to an unexpected challenge")
	}
}

func TestAnalyzePromptRefusesArbitraryHiddenPromptAndPasswordFallback(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret", prompt: "Enter recovery token: "})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "s3cret", "")
	if err == nil || status == StatusUnlocked {
		t.Fatalf("unexpected prompt must fail, got status=%v err=%v", status, err)
	}
	if ts.receivedPassword("s3cret") {
		t.Fatalf("password leaked through an unexpected prompt or password-auth fallback")
	}
}

func TestAnalyzePromptIgnoresSuccessPhraseBeforePassword(t *testing.T) {
	ts := startTestServer(t, testServerConfig{
		password:      "s3cret",
		preAuthBanner: "System successfully unlocked.",
	})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "wrong", "")
	if status != StatusLocked || !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("pre-auth success text forged status=%v err=%v", status, err)
	}
}

func TestAnalyzePromptRejectsPasswordPromptAsCustomSuccess(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret", successMsg: "Password:"})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "s3cret", "Password:")
	if status == StatusUnlocked || err == nil {
		t.Fatalf("password prompt forged custom success: status=%v err=%v", status, err)
	}
}

func TestProbeStatusLockedSendsNoPassword(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret"})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.ProbeStatus(context.Background(), ts.addr, "user")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusLocked {
		t.Fatalf("expected StatusLocked, got %v", status)
	}
	if len(ts.gotPass) != 0 {
		t.Errorf("ProbeStatus must not send any password; server received %v", ts.gotPass)
	}
}

func TestProbeStatusUnlocked(t *testing.T) {
	ts := startTestServer(t, testServerConfig{state: "unlocked"})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.ProbeStatus(context.Background(), ts.addr, "user")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusUnlockedRecently {
		t.Fatalf("expected StatusUnlockedRecently, got %v", status)
	}
}

func TestParseOutput(t *testing.T) {
	cases := []struct {
		in   string
		want DeviceStatus
	}{
		{"This system is locked. Enter password:", StatusLocked},
		{"Password:", StatusLocked},
		{"System successfully unlocked.", StatusUnlocked},
		{"Last login: user@host", StatusUnlockedRecently},
		{"some unrelated text", StatusUnknown},
		{"", StatusUnknown},
	}
	for _, c := range cases {
		if got := ParseOutput(c.in); got != c.want {
			t.Errorf("ParseOutput(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// mustHostKey returns a fresh, unrelated public key for negative host-key tests.
func mustHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	ts := startTestServer(t, testServerConfig{})
	return ts.hostKey
}

// A connection that ends after the password was sent, with no success banner
// and no authentication failure from the server, is not a rejected password:
// the outcome is unknown and the caller verifies without resubmitting.
func TestAnalyzePromptDropAfterPasswordIsOutcomeUnknown(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret", dropAfterPassword: true})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "s3cret", "")
	if !ts.receivedPassword("s3cret") {
		t.Fatal("test server never received the password")
	}
	if status != StatusUnknown || !errors.Is(err, ErrUnlockOutcomeUnknown) {
		t.Fatalf("drop after password: status=%v err=%v, want StatusUnknown and ErrUnlockOutcomeUnknown", status, err)
	}
	if errors.Is(err, ErrAuthFailed) {
		t.Fatalf("drop after password must not be reported as a rejected credential: %v", err)
	}
}

// A second Password: challenge after an answer is the server rejecting it.
func TestAnalyzePromptRepeatedPromptIsRejectedCredential(t *testing.T) {
	ts := startTestServer(t, testServerConfig{password: "s3cret", repeatPrompt: true})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.AnalyzePrompt(context.Background(), ts.addr, "user", "wrong", "")
	if status != StatusLocked || !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("repeated prompt: status=%v err=%v, want StatusLocked and ErrAuthFailed", status, err)
	}
}

func TestClassifyHandshakeErrAfterPasswordSubmission(t *testing.T) {
	client := &RealSSHClient{}
	answered := handshakeEvidence{promptedForPassword: true, passwordAnswered: true}
	for _, tc := range []struct {
		name       string
		seen       handshakeEvidence
		err        error
		wantStatus DeviceStatus
		wantErr    error
	}{
		{"eof", answered, io.EOF, StatusUnknown, ErrUnlockOutcomeUnknown},
		{"reset", answered, errors.New("read: connection reset by peer"), StatusUnknown, ErrUnlockOutcomeUnknown},
		{"timeout", answered, context.DeadlineExceeded, StatusUnknown, ErrUnlockOutcomeUnknown},
		{"server auth failure", answered, errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none keyboard-interactive], no supported methods remain"), StatusLocked, ErrAuthFailed},
		{"reprompt", handshakeEvidence{promptedForPassword: true, passwordAnswered: true, repromptedAfterAnswer: true}, errors.New("unexpected repeated password challenge"), StatusLocked, ErrAuthFailed},
		{"nothing submitted", handshakeEvidence{}, io.EOF, StatusUnknown, io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _, err := client.classifyHandshakeErr("host", "", tc.seen, tc.err)
			if status != tc.wantStatus || !errors.Is(err, tc.wantErr) {
				t.Fatalf("status=%v err=%v, want %v and %v", status, err, tc.wantStatus, tc.wantErr)
			}
		})
	}
}

// A booted sshd whose own banner mentions a locked system must not be reported
// as the FileVault pre-boot state: only the complete locked explanation is.
func TestProbeStatusGenericLockedNoticeIsIndeterminate(t *testing.T) {
	ts := startTestServer(t, testServerConfig{
		password: "s3cret",
		banner:   "NOTICE: this system is locked down for maintenance. Authorized users only.",
	})
	c := newClient(ts.fixedHostKey())

	status, _, err := c.ProbeStatus(context.Background(), ts.addr, "user")
	if status == StatusLocked {
		t.Fatalf("generic locked notice classified as FileVault locked (err=%v)", err)
	}
	if !errors.Is(err, ErrIndeterminate) {
		t.Fatalf("expected ErrIndeterminate, got status=%v err=%v", status, err)
	}
	if len(ts.gotPass) != 0 {
		t.Fatal("status probe sent a password")
	}
}

// A server that sends far more banner text than the genuine pre-boot service
// is cut off: the handshake ends, only a bounded prefix is kept, and no
// password is sent.
func TestOversizedBannerEndsTheHandshake(t *testing.T) {
	ts := startTestServer(t, testServerConfig{
		password:      "s3cret",
		preAuthBanner: strings.Repeat("A", 8*MaxCapturedText),
	})
	c := newClient(ts.fixedHostKey())

	status, out, err := c.ProbeStatus(context.Background(), ts.addr, "user")
	if status != StatusUnknown || !errors.Is(err, ErrCapturedTextLimit) {
		t.Fatalf("probe: status=%v err=%v, want StatusUnknown and ErrCapturedTextLimit", status, err)
	}
	if len(out) > MaxCapturedText {
		t.Fatalf("probe kept %d bytes of banner text, limit is %d", len(out), MaxCapturedText)
	}

	status, out, err = c.AnalyzePrompt(context.Background(), ts.addr, "user", "s3cret", "")
	if status != StatusUnknown || !errors.Is(err, ErrCapturedTextLimit) {
		t.Fatalf("unlock: status=%v err=%v, want StatusUnknown and ErrCapturedTextLimit", status, err)
	}
	if len(out) > MaxCapturedText {
		t.Fatalf("unlock kept %d bytes of banner text, limit is %d", len(out), MaxCapturedText)
	}
	if ts.receivedPassword("s3cret") {
		t.Fatal("the password was sent after the banner limit was exceeded")
	}
}

func TestBannerBufKeepsABoundedPrefix(t *testing.T) {
	var b bannerBuf
	if !b.add("locked") {
		t.Fatal("short text was refused")
	}
	if b.add(strings.Repeat("x", MaxCapturedText)) {
		t.Fatal("text past the limit was accepted")
	}
	if b.add("more") {
		t.Fatal("text was accepted after the limit was reached")
	}
	if got := b.String(); len(got) != MaxCapturedText || !strings.HasPrefix(got, "locked\n") {
		t.Fatalf("kept %d bytes", len(got))
	}
}
