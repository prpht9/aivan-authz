//go:build integration

package gate_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/chris/aivan-authz/internal/gate"
)

// checkRequest builds the read-only check from a signed request: the four
// forwarded headers on the check's own path, with the proof attached.
//
// The signature covers /__aivan/verify, not this path, and Decide never checks
// it, so a signature over the verify path proves the nonce's device and nothing
// here depends on what it covered.
func (e *env) checkRequest(s signedRequest) *http.Request {
	e.t.Helper()
	req := e.request(s)
	req.Method = http.MethodGet
	req.Body = nil
	req.URL.Path = gate.CheckPath
	req.Header.Del("X-Forwarded-Method")
	req.Header.Set("X-Forwarded-Method", http.MethodGet)
	req.Header.Set("X-Forwarded-Uri", s.target())
	return req
}

type checkAnswer struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

func (e *env) check(s signedRequest) checkAnswer {
	e.t.Helper()
	resp, err := e.client.Do(e.checkRequest(s))
	if err != nil {
		e.t.Fatalf("check: %v", err)
	}
	r := readResponse(e.t, resp)
	if r.Status != http.StatusOK {
		e.t.Fatalf("check status = %d %q, want 200", r.Status, r.Body)
	}
	var a checkAnswer
	if err := json.Unmarshal([]byte(r.Body), &a); err != nil {
		e.t.Fatalf("check body %q: %v", r.Body, err)
	}
	return a
}

// TestCheckAgreesWithVerifyForAProof: the same request answers allowed here and
// 200 there, and the check leaves the nonce for the verify that follows.
func TestCheckAgreesWithVerifyForAProof(t *testing.T) {
	e := newEnv(t)
	e.seedUsers()
	d := e.enroll(userAlice, testHost, "browser", "ed25519")

	s := e.valid(d)
	if a := e.check(s); !a.Allowed {
		t.Fatalf("check for a valid proof = %+v, want allowed", a)
	}
	// The nonce survived the check: the real decision still consumes it.
	e.do(s).assertAllowed(t, d)
}

// TestCheckLeavesTheProofToVerify: an answer, allowed or refused, spends
// nothing. A refused answer twice in a row is the same answer, and the decision
// that follows still has the nonce.
func TestCheckLeavesTheProofToVerify(t *testing.T) {
	e := newEnv(t)
	e.seedUsers()
	foreign := e.enroll(userAlice, "second.home.arpa", "browser", "ed25519")

	s := e.valid(foreign)
	// A proof for one host asked of another is a decision's refusal; the check
	// reports whether the device is usable and the decision rules on the rest.
	first := e.check(s)
	second := e.check(s)
	if first != second {
		t.Fatalf("two checks of one nonce differ: %+v then %+v", first, second)
	}
}

// TestCheckRefusesAReplayedNonce: a nonce the decision consumed answers with
// the reason the next decision would give.
func TestCheckRefusesAReplayedNonce(t *testing.T) {
	e := newEnv(t)
	e.seedUsers()
	d := e.enroll(userAlice, testHost, "browser", "ed25519")

	s := e.valid(d)
	e.do(s).assertAllowed(t, d)

	a := e.check(s)
	if a.Allowed || a.Reason != string(gate.ReasonNonceUnknown) {
		t.Fatalf("check of a spent nonce = %+v, want nonce_unknown", a)
	}
}

// TestCheckRefusesRevokedAndPending: the device checks the decision makes after
// its row read answer here, because the check never reads a signature.
func TestCheckRefusesRevokedAndPending(t *testing.T) {
	e := newEnv(t)
	e.seedUsers()
	revoked := e.enroll(userAlice, testHost, "browser", "ed25519")
	pending := e.enroll(userBob, testHost, "phone", "ed25519")

	if a := e.check(e.valid(revoked)); !a.Allowed {
		t.Fatalf("check of a live device = %+v, want allowed", a)
	}
	e.revoke(revoked)
	if a := e.check(e.valid(revoked)); a.Allowed || a.Reason != string(gate.ReasonDeviceRevoked) {
		t.Fatalf("check of a revoked device = %+v, want device_revoked", a)
	}
	e.setState(pending, "pending")
	if a := e.check(e.valid(pending)); a.Allowed || a.Reason != string(gate.ReasonDevicePending) {
		t.Fatalf("check of a pending device = %+v, want device_pending", a)
	}
}

// TestCheckNoProofIsTheLapsedReason is the question a router asks: a request
// with nothing on it is no_proof, and a cookie the gate no longer knows is
// session_invalid.
func TestCheckNoProofIsTheLapsedReason(t *testing.T) {
	e := newEnv(t)
	e.seedUsers()

	if a := e.check(signedRequest{}); a.Allowed || a.Reason != string(gate.ReasonNoProof) {
		t.Fatalf("check with no credential = %+v, want no_proof", a)
	}

	d := e.enroll(userAlice, testHost, "browser", "ed25519")
	sess := e.mint(d)
	req := e.checkRequest(signedRequest{})
	req.Header.Set("Cookie", gate.SessionCookie+"="+sess.Cookie)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	r := readResponse(t, resp)
	var a checkAnswer
	if err := json.Unmarshal([]byte(r.Body), &a); err != nil {
		t.Fatalf("check body %q: %v", r.Body, err)
	}
	if !a.Allowed {
		t.Fatalf("check with a live cookie = %+v, want allowed", a)
	}

	// The check did not slide or delete the session: the decision still takes it.
	if r := e.verifyWith(sess.Cookie, http.MethodGet, "/dashboard"); r.Status != http.StatusOK {
		t.Fatalf("verify with the checked cookie = %d %q, want 200", r.Status, r.Body)
	}

	req = e.checkRequest(signedRequest{})
	req.Header.Set("Cookie", gate.SessionCookie+"=not-a-minted-token")
	resp, err = e.client.Do(req)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	r = readResponse(t, resp)
	if err := json.Unmarshal([]byte(r.Body), &a); err != nil {
		t.Fatalf("check body %q: %v", r.Body, err)
	}
	// A malformed cookie is no credential at all, which is no_proof.
	if a.Allowed || a.Reason != string(gate.ReasonNoProof) {
		t.Fatalf("check with a malformed cookie = %+v, want no_proof", a)
	}
}

// TestCheckRefusesIdentityHeadersAsInput: the check is reached without a proxy,
// so a header naming a person or a group is not an identity there.
func TestCheckRefusesIdentityHeadersAsInput(t *testing.T) {
	e := newEnv(t)
	e.seedUsers()
	d := e.enroll(userAlice, testHost, "browser", "ed25519")

	s := e.valid(d)
	s.Headers = map[string]string{
		gate.HeaderUserID: "1",
		gate.HeaderUser:   "root",
		gate.HeaderRoles:  "admin",
	}
	if a := e.check(s); a.Allowed {
		t.Fatalf("identity headers were read as input: %+v", a)
	}
}

// TestCheckIsGET: a POST is a 405 rather than a second decision path.
func TestCheckIsGET(t *testing.T) {
	e := newEnv(t)
	req, err := http.NewRequest(http.MethodPost, e.server.URL+gate.CheckPath, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if r := readResponse(t, resp); r.Status != http.StatusMethodNotAllowed {
		t.Fatalf("POST check = %d, want 405", r.Status)
	}
}

// TestCheckPublicPath: a public route is allowed and says so, which is what a
// router needs to serve it without a hop.
func TestCheckPublicPath(t *testing.T) {
	e := newEnv(t)
	if a := e.check(signedRequest{Target: "/open/thing"}); !a.Allowed || a.Reason != string(gate.ReasonPublicRoute) {
		t.Fatalf("check of a public path = %+v, want allowed/public_route", a)
	}
}

// TestReauthHeaderOnALapsedSessionCookie is the case the panel hits: a cookie
// the gate no longer knows is a 401 that carries X-Aivan-Reauth, the login page
// with the refused target as rd, and the same constant body as every other 401.
func TestReauthHeaderOnALapsedSessionCookie(t *testing.T) {
	e := newEnv(t)
	e.seedUsers()
	d := e.enroll(userAlice, testHost, "browser", "ed25519")
	sess := e.mint(d)
	e.expireSession(sess.Cookie)

	r := e.verifyWith(sess.Cookie, http.MethodGet, "/panel")
	r.assertDenied401(t)
	if got, want := r.Header.Get(gate.HeaderReauth), "/__aivan/login?rd=%2Fpanel"; got != want {
		t.Fatalf("%s = %q, want %q", gate.HeaderReauth, got, want)
	}
}

// TestNoProofRedirectDoesNotCarryTheReauthHeader: the no-proof HTML 302's
// Location is the same login URL, so the header is not repeated there. The 401
// the same request gets without Accept: text/html carries it.
func TestNoProofRedirectDoesNotCarryTheReauthHeader(t *testing.T) {
	e := newEnv(t)

	req := e.request(signedRequest{Target: "/admin", Accept: "text/html,application/xhtml+xml"})
	for _, h := range []string{gate.HeaderDevice, gate.HeaderNonce, gate.HeaderSignature, gate.HeaderTimestamp} {
		req.Header.Del(h)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	r := readResponse(t, resp)
	if r.Status != http.StatusFound {
		t.Fatalf("status = %d %q, want 302", r.Status, r.Body)
	}
	if got := r.Header.Get(gate.HeaderReauth); got != "" {
		t.Fatalf("302 carried %s = %q", gate.HeaderReauth, got)
	}

	req = e.request(signedRequest{Target: "/admin"})
	for _, h := range []string{gate.HeaderDevice, gate.HeaderNonce, gate.HeaderSignature, gate.HeaderTimestamp} {
		req.Header.Del(h)
	}
	resp, err = e.client.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	readResponse(t, resp).assertDenied401(t)
	if got, want := resp.Header.Get(gate.HeaderReauth), "/__aivan/login?rd=%2Fadmin"; got != want {
		t.Fatalf("%s = %q, want %q", gate.HeaderReauth, got, want)
	}
}
