package gate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chris/aivan-authz/internal/audit"
	"github.com/chris/aivan-authz/internal/policy"
	"github.com/chris/aivan-authz/internal/proof"
	"github.com/chris/aivan-authz/internal/reqid"
	"github.com/chris/aivan-authz/internal/store"
)

// denialBody is the one 401 body. S14 is why it is a constant: a client must
// not be able to tell "no such device" from "bad signature" by status, length
// or header set.
const denialBody = "authentication required: POST /__aivan/nonce\n"

// Options configure a Gate. Everything with a default is optional so the tests
// can inject a clock without building an environment.
type Options struct {
	Pool  *pgxpool.Pool
	Table *policy.Table
	Log   *slog.Logger

	NonceTTL time.Duration
	Skew     time.Duration
	MaxBody  int64

	// SessionIdle and SessionMax bound a cookie session. Zero means the
	// package defaults, which are the spec's 15 minutes and 8 hours.
	SessionIdle time.Duration
	SessionMax  time.Duration

	TrustedProxies []*net.IPNet
	Counter        *store.Counter
	Now            func() time.Time
	// RatePerMinute and RateBurst override the nonce token bucket. Zero means
	// the package constants, which is what production uses.
	RatePerMinute int
	RateBurst     int

	// Page is the embedded enrollment page. A nil Page mounts the routes but
	// answers 404, which is what a test that does not build the web directory
	// wants; a shipped binary always has one.
	Page *PageSource
}

// Gate decides requests. It is safe for concurrent use: the policy table is
// immutable after construction and the only mutable state is the rate limiter
// and the maintenance schedule, each with its own lock.
type Gate struct {
	pool   *pgxpool.Pool
	table  *policy.Table
	log    *slog.Logger
	decide decisionLogger

	nonceTTL time.Duration
	skew     time.Duration
	maxBody  int64

	// sessionIdle and sessionMax are written only through the prepared
	// statements as intervals; the idle value is also the 60 s write window's
	// unit.
	sessionIdle time.Duration
	sessionMax  time.Duration

	TrustedProxies []*net.IPNet
	counter        *store.Counter
	now            func() time.Time
	page           *PageSource

	limiter *rateLimiter
	maint   maintainer
}

// New validates and builds a Gate.
func New(o Options) (*Gate, error) {
	if o.Pool == nil {
		return nil, errors.New("gate: no database pool")
	}
	if o.Table == nil {
		return nil, errors.New("gate: no policy table")
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.NonceTTL <= 0 || o.Skew <= 0 {
		return nil, errors.New("gate: nonce ttl and skew must be positive")
	}
	if o.NonceTTL > o.Skew {
		return nil, errors.New("gate: nonce ttl must not exceed the skew window")
	}
	if o.MaxBody <= 0 {
		return nil, errors.New("gate: max body must be positive")
	}
	if o.SessionIdle == 0 {
		o.SessionIdle = DefaultSessionIdle
	}
	if o.SessionMax == 0 {
		o.SessionMax = DefaultSessionMax
	}
	if o.SessionIdle < 0 || o.SessionMax <= 0 || o.SessionIdle >= o.SessionMax {
		return nil, errors.New("gate: session idle must be positive and below the absolute cap")
	}

	g := &Gate{
		pool:           o.Pool,
		table:          o.Table,
		log:            o.Log,
		decide:         decisionLogger{log: o.Log},
		nonceTTL:       o.NonceTTL,
		skew:           o.Skew,
		maxBody:        o.MaxBody,
		sessionIdle:    o.SessionIdle,
		sessionMax:     o.SessionMax,
		TrustedProxies: o.TrustedProxies,
		counter:        o.Counter,
		now:            o.Now,
		page:           o.Page,
	}
	if o.RatePerMinute == 0 {
		o.RatePerMinute = NonceRatePerMinute
	}
	if o.RateBurst == 0 {
		o.RateBurst = NonceBurst
	}
	g.limiter = newRateLimiter(o.RatePerMinute, o.RateBurst, o.Now)
	g.maint.now = o.Now
	return g, nil
}

// Counter exposes the statement counter, for tests and the benchmark.
func (g *Gate) Counter() *store.Counter { return g.counter }

// Verify is the forwardAuth target. It accepts every method because
// preserveRequestMethod forwards the real one: HEAD, OPTIONS and DELETE all
// arrive here, and the method that matters is X-Forwarded-Method.
func (g *Gate) Verify(w http.ResponseWriter, r *http.Request) {
	f, ok := forwardedFrom(r)
	if !ok {
		// The gate cannot reproduce the request the client signed, so it
		// refuses rather than guessing (plan §5.1).
		g.refuse(w, r, http.StatusBadRequest, ReasonForwardedMissing, f, "forwarded headers incomplete")
		return
	}

	scheme, known := g.table.Scheme(f.Host)
	if !known {
		// A host outside AIVAN_HOSTS did not arrive through a gated route.
		g.refuse(w, r, http.StatusForbidden, ReasonHostUnknown, f, "host is not configured")
		return
	}
	if f.Scheme != scheme {
		// Every configured host is https; a plaintext arrival is refused
		// before the canonical string is built (C1).
		g.refuse(w, r, http.StatusForbidden, ReasonPlainHTTP, f, "scheme is not https")
		return
	}

	m, ok := g.route(w, r, f)
	if !ok {
		return
	}

	if m.Class == policy.ClassPublic {
		// A public path is served by a router that does not pass through the
		// gate. Reaching here means the routing is wrong, but refusing would
		// break the public page, so allow and say so.
		g.log.Warn("public path reached the gate",
			"host", f.Host, "route", m.Route, "target", f.Target,
			"request_id", reqid.From(r.Context()))
		g.decide.write(r, decision{RequestID: reqid.From(r.Context()), Host: f.Host,
			Method: f.Method, Route: m.Route, Allow: true, Reason: ReasonPublicRoute, Status: http.StatusOK})
		w.WriteHeader(http.StatusOK)
		return
	}

	// A request claiming any proof header is on the proof path, cookie or not:
	// the signature covers the method, target and body, so a client that did
	// both does not also need the CSRF rule (D5). Only a cookie with no proof
	// at all is the session path.
	if anyProofHeader(r) {
		g.verifyProof(w, r, f, m)
		return
	}

	if token, ok := sessionToken(r); ok {
		g.verifySession(w, r, f, m, token)
		return
	}

	g.denyNoProof(w, r, f)
}

// Decide answers without writing. It is the same decision Verify reaches, with
// the refusals returned as a reason instead of a response, for an application
// that wants to route its own page for a lapsed session before the gate does.
//
// Nothing is minted, consumed or written: a proof path answers with the reason
// its next request would be refused for, and a request it would allow reports
// ok. A cookie is read, never slid and never deleted; an unknown or expired one
// is the lapsed reason.
//
// The identity headers are refused here as input because nothing marks the
// caller as trusted: on a proxied 2xx Traefik removes every X-Aivan-* header
// it did not put there, and this handler is a second way in that has no
// proxy. An application that read identity from a client's header would turn
// this into a way to be an administrator.
func (g *Gate) Decide(r *http.Request) (audit.Reason, bool) {
	if r.Header.Get(HeaderUserID) != "" || r.Header.Get(HeaderUser) != "" ||
		r.Header.Get(HeaderRoles) != "" || r.Header.Get(HeaderDeviceID) != "" ||
		r.Header.Get(HeaderDeviceKind) != "" || r.Header.Get(HeaderProof) != "" {
		return ReasonNoProof, false
	}
	f, ok := forwardedFrom(r)
	if !ok {
		return ReasonForwardedMissing, false
	}
	m, reason, ok := g.readRoute(f)
	if !ok {
		return reason, false
	}
	if m.Class == policy.ClassPublic {
		return ReasonPublicRoute, true
	}
	if anyProofHeader(r) {
		// A proof's nonce belongs to the request that will consume it, so this
		// reads the device and never spends the nonce.
		return g.probeProof(r, f, m)
	}
	token, ok := sessionToken(r)
	if !ok {
		return ReasonNoProof, false
	}
	return g.probeSession(r.Context(), token, f.Host, m)
}

// readRoute resolves host, scheme and policy without answering. It is route's
// checks with the refusal returned instead of sent; the reasons are the ones
// route would log, so the check cannot say a plaintext arrival is an unknown
// host.
func (g *Gate) readRoute(f forwarded) (policy.Match, audit.Reason, bool) {
	scheme, known := g.table.Scheme(f.Host)
	if !known {
		return policy.Match{}, ReasonHostUnknown, false
	}
	if f.Scheme != scheme {
		return policy.Match{}, ReasonPlainHTTP, false
	}
	m, err := g.table.Match(f.Host, f.Target)
	if err != nil {
		return policy.Match{}, ReasonHostUnknown, false
	}
	return m, "", true
}

// probeProof is proofIdentity without the consume: it runs every check a real
// proof runs except the nonce, whose one row this must not spend, and the
// signature, which covers a request this one is not.
func (g *Gate) probeProof(r *http.Request, f forwarded, m policy.Match) (audit.Reason, bool) {
	deviceHeader := r.Header.Get(HeaderDevice)
	nonceHeader := r.Header.Get(HeaderNonce)
	if deviceHeader == "" || nonceHeader == "" ||
		r.Header.Get(HeaderSignature) == "" || r.Header.Get(HeaderTimestamp) == "" {
		return ReasonMalformedProof, false
	}
	deviceID, err := proof.ParseDeviceID(deviceHeader)
	if err != nil {
		return ReasonMalformedProof, false
	}
	nonceBytes, err := decodeNonce(nonceHeader)
	if err != nil {
		return ReasonMalformedProof, false
	}
	row, err := g.readDevice(r.Context(), proof.SHA256Sum(nonceBytes), deviceID)
	if err != nil {
		if errors.Is(err, errNoNonce) {
			return ReasonNonceUnknown, false
		}
		return ReasonDatabase, false
	}
	if ok, reason := deviceUsable(row); !ok {
		return reason, false
	}
	id := newIdentity(proof.FormatDeviceID(row.id), row.kind, row.userID,
		row.username, row.roles, ProofNonce)
	return classReason(id, m)
}

// probeSession is verifySession without the CSRF rule and the response. The
// session row answers for its own device, so a revoked device and a lapsed
// session have the reasons the deciding path gives.
func (g *Gate) probeSession(ctx context.Context, token, origin string, m policy.Match) (audit.Reason, bool) {
	row, err := g.readSession(ctx, token, origin)
	if err != nil {
		if errors.Is(err, errNoSession) {
			return ReasonSessionInvalid, false
		}
		return ReasonDatabase, false
	}
	if row.revokedAt != nil {
		return ReasonDeviceRevoked, false
	}
	if row.state != deviceStateLive {
		return ReasonDevicePending, false
	}
	if !row.userActive {
		return ReasonUserInactive, false
	}
	if hasOccupant(row.kind) && !safeUsername(row.username) {
		return ReasonUsername, false
	}
	id := newIdentity(proof.FormatDeviceID(row.id), row.kind, row.userID,
		row.username, row.roles, ProofSession)
	return classReason(id, m)
}

// deviceUsable runs the per-device checks the proof path makes after its row
// read, in the same order, so the two paths cannot disagree about a device.
func deviceUsable(row verifyRow) (bool, audit.Reason) {
	switch {
	case row.revokedAt != nil:
		return false, ReasonDeviceRevoked
	case row.state != deviceStateLive:
		return false, ReasonDevicePending
	case !row.userActive:
		return false, ReasonUserInactive
	}
	return true, ""
}

// classReason is the policy check both paths end on.
func classReason(id *identity, m policy.Match) (audit.Reason, bool) {
	if err := CheckClass(id, m); err != nil {
		if reason, ok := IsDenial(err); ok && reason != "" {
			return reason, false
		}
		return ReasonRoleInsufficient, false
	}
	return "", true
}

// sessionAdminSignature runs the admin console's body proof and answers when the
// request carries one. It reports whether it answered, not whether it allowed:
// a refusal is an answer too.
//
// The session is read first, in verifySession, so a request with no valid cookie
// is the ordinary no-proof denial and never asks for a signature. A valid
// session whose device is not the signing device is refused: the signature
// proves the body, the cookie names the actor, and combining two devices'
// credentials is a confused deputy. The session's device comes from the row the
// cookie resolved, not from a client header: X-Aivan-Device is the proof path's
// header and a console page never sends it.
func (g *Gate) sessionAdminSignature(w http.ResponseWriter, r *http.Request, f forwarded, m policy.Match, session *identity) bool {
	if !signedAdminRequest(r, f) {
		return false
	}
	v, ok := g.verifyAdminSignature(w, r, f, m)
	if !ok {
		return true
	}
	sessionDevice, err := proof.ParseDeviceID(session.DeviceID)
	if err != nil || !strings.EqualFold(proof.FormatDeviceID(sessionDevice), proof.FormatDeviceID(v.deviceID)) {
		g.refuse(w, r, http.StatusForbidden, ReasonRoleInsufficient, f, "signing device is not the session's")
		return true
	}
	g.finishAdminSignature(w, r, f, m, v)
	return true
}

func (g *Gate) verifyProof(w http.ResponseWriter, r *http.Request, f forwarded, m policy.Match) {
	id, ok := g.proofIdentity(w, r, f)
	if !ok {
		// The denial is already written; every reason went through the one
		// writer in proofIdentity.
		return
	}

	if err := CheckClass(id, m); err != nil {
		reason, _ := IsDenial(err)
		if reason == "" {
			reason = ReasonRoleInsufficient
		}
		// The note names the reason's own word. One note for every class
		// refusal said "role insufficient" for a device whose *kind* was
		// refused, which made the log and the reason disagree.
		g.refuse(w, r, http.StatusForbidden, reason, f, classRefusalNote(reason))
		return
	}

	g.success(w, r, f, m, id)
}

// proofIdentity verifies a signed proof and returns the identity it carries.
// It writes the denial itself and returns false when the proof is refused, so
// every caller gets the same refusal shape.
func (g *Gate) proofIdentity(w http.ResponseWriter, r *http.Request, f forwarded) (*identity, bool) {
	deviceHeader := r.Header.Get(HeaderDevice)
	nonceHeader := r.Header.Get(HeaderNonce)
	signatureHeader := r.Header.Get(HeaderSignature)
	timestampHeader := r.Header.Get(HeaderTimestamp)

	if deviceHeader == "" && nonceHeader == "" && signatureHeader == "" && timestampHeader == "" {
		g.denyNoProof(w, r, f)
		return nil, false
	}
	if deviceHeader == "" || nonceHeader == "" || signatureHeader == "" || timestampHeader == "" {
		g.deny401(w, r, f, ReasonMalformedProof)
		return nil, false
	}

	deviceID, err := proof.ParseDeviceID(deviceHeader)
	if err != nil {
		g.deny401(w, r, f, ReasonMalformedProof)
		return nil, false
	}
	nonceBytes, err := decodeNonce(nonceHeader)
	if err != nil {
		g.deny401(w, r, f, ReasonMalformedProof)
		return nil, false
	}
	timestamp, err := proof.ParseTimestamp(timestampHeader)
	if err != nil {
		g.deny401(w, r, f, ReasonMalformedProof)
		return nil, false
	}
	signature, err := decodeSignature(signatureHeader)
	if err != nil {
		g.deny401(w, r, f, ReasonMalformedProof)
		return nil, false
	}

	bodyHash, ok := g.bodyDigest(w, r, f.Method)
	if !ok {
		g.refuse(w, r, http.StatusRequestEntityTooLarge, ReasonBodyTooLarge, f, "body exceeds AIVAN_MAX_BODY")
		return nil, false
	}

	canonical := proof.Canonical(proof.Request{
		Method:     f.Method,
		Scheme:     f.Scheme,
		Host:       f.Host,
		Target:     f.Target,
		BodySHA256: bodyHash,
		Nonce:      nonceHeader,
		Timestamp:  timestampHeader,
	})

	// The consume statement is the whole database cost of a successful
	// request. Everything after it reads only what it returned.
	row, err := g.consume(r.Context(), proof.SHA256Sum(nonceBytes), deviceID)
	if err != nil {
		if errors.Is(err, errNoNonce) {
			// A nonce with no matching row covers four different situations,
			// one of which — a device id that has no device row — would
			// otherwise return before the signature work and be measurably
			// faster. The dummy verification below spends the same order of
			// time on that path so the refusal does not advertise which
			// situation it was (S14).
			_ = proof.Verify(string(proof.AlgorithmEd25519), dummy.key, []byte(canonical), dummy.signature)
			g.deny401(w, r, f, ReasonNonceUnknown)
			return nil, false
		}
		g.databaseError(w, r, f, err)
		return nil, false
	}

	now := g.now()
	skew := g.skew
	switch {
	case timestamp < row.issuedAt.Unix():
		g.deny401(w, r, f, ReasonTimestampBefore)
		return nil, false
	case timestamp > now.Unix()+int64(skew/time.Second),
		timestamp < now.Unix()-int64(skew/time.Second):
		g.deny401(w, r, f, ReasonTimestampSkewed)
		return nil, false
	case row.origin != f.Host:
		// S21: a key enrolled for one application is refused by another even
		// with a valid signature.
		g.deny401(w, r, f, ReasonOriginMismatch)
		return nil, false
	case row.revokedAt != nil:
		g.deny401(w, r, f, ReasonDeviceRevoked)
		return nil, false
	case row.state != deviceStateLive:
		// A pending device proves a key it has, and has no authority yet. The
		// reason is its own so an operator reading a 401 can tell "waiting for
		// approval" from "wrong key".
		g.deny401(w, r, f, ReasonDevicePending)
		return nil, false
	case !row.userActive:
		// Before the signature check on purpose: an inactive user is refused
		// without spending CPU on a verification.
		g.deny401(w, r, f, ReasonUserInactive)
		return nil, false
	}

	if !proof.Supported(row.alg) {
		// S17: the algorithm comes from devices.alg, never from a request
		// field, so a client has no vote.
		g.deny401(w, r, f, ReasonAlgUnsupported)
		return nil, false
	}
	if err := proof.Verify(row.alg, row.publicKey, []byte(canonical), signature); err != nil {
		g.deny401(w, r, f, ReasonBadSignature)
		return nil, false
	}

	// Only a device with an occupant carries the owner's name as a header, so
	// only that case has a name whose representability matters.
	if hasOccupant(row.kind) && !safeUsername(row.username) {
		g.refuse(w, r, http.StatusForbidden, ReasonUsername, f, "username cannot be a header value")
		return nil, false
	}

	return newIdentity(proof.FormatDeviceID(row.id), row.kind, row.userID,
		row.username, row.roles, ProofNonce), true
}

// success writes the identity headers and the 200 the application's identity
// comes from. Every allow path ends here so the header set cannot drift.
func (g *Gate) success(w http.ResponseWriter, r *http.Request, f forwarded, m policy.Match, id *identity) {
	g.allow(w, r, f, m, id, http.StatusOK)
}

// allow is success with an explicit status, for the mint's 204.
//
// The person's headers are written only when there is a person. A shared device
// with no occupant reaches the application as *anonymous at that device*: the
// device headers are present and `X-Aivan-User-Id` is **absent**, not "0"
// (spec §6.1). An absent header is what every application already reads as "no
// identity"; a zero is a value that would key a foreign key.
func (g *Gate) allow(w http.ResponseWriter, r *http.Request, f forwarded, m policy.Match, id *identity, status int) {
	h := w.Header()
	if hasOccupant(id.DeviceKind) && id.UserID != 0 {
		h.Set(HeaderUserID, strconv.FormatInt(id.UserID, 10))
		h.Set(HeaderUser, id.Username)
		h.Set(HeaderRoles, joinRoles(id.Roles))
	}
	h.Set(HeaderDeviceID, id.DeviceID)
	h.Set(HeaderDeviceKind, id.DeviceKind)
	h.Set(HeaderProof, id.Proof)
	h.Set("Cache-Control", "no-store")

	g.decide.write(r, decision{RequestID: reqid.From(r.Context()), Host: f.Host, Method: f.Method,
		Route: m.Route, UserID: id.UserID, DeviceID: id.DeviceID, Allow: true, Status: status})
	w.WriteHeader(status)
}

// dummy is a real key and a real signature over a fixed message, used only so
// the no-row denial path performs the full verification arithmetic. A zero key
// or zero signature could fail fast in point decoding, which would leave the
// timing difference the dummy exists to remove.
var dummy = func() struct{ key, signature []byte } {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		// A gate that cannot generate a key cannot generate request ids or
		// nonces either, so there is nothing to degrade to.
		panic("gate: entropy unavailable: " + err.Error())
	}
	return struct{ key, signature []byte }{
		key:       pub,
		signature: ed25519.Sign(priv, []byte("aivan-dummy")),
	}
}()

// verifyRow is the single row the consume statement returns.
type verifyRow struct {
	id         [16]byte
	publicKey  []byte
	alg        string
	kind       string
	state      string
	revokedAt  *time.Time
	userID     int64
	origin     string
	username   string
	userActive bool
	issuedAt   time.Time
	roles      []string
}

var errNoNonce = errors.New("gate: nonce not consumed")

// consume runs the one prepared statement. A second use of a nonce deletes no
// row, so a replay returns no rows and loses the race (S1).
func (g *Gate) consume(ctx context.Context, nonceHash [32]byte, deviceID [16]byte) (verifyRow, error) {
	var row verifyRow
	err := g.pool.QueryRow(ctx, store.StmtVerify, nonceHash[:], deviceID).Scan(
		&row.id, &row.publicKey, &row.alg, &row.kind, &row.state, &row.revokedAt, &row.userID,
		&row.origin, &row.username, &row.userActive, &row.issuedAt, &row.roles,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return row, errNoNonce
	}
	if err != nil {
		return row, err
	}
	if row.roles == nil {
		row.roles = []string{}
	}
	return row, nil
}

// bodyDigest hashes the body exactly once. Methods that cannot carry a body we
// hash use the empty-body digest and the body is not read at all (C7).
func (g *Gate) bodyDigest(w http.ResponseWriter, r *http.Request, method string) (string, bool) {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodDelete:
		return proof.EmptyBodySHA256, true
	}
	if r.Body == nil {
		return proof.EmptyBodySHA256, true
	}

	r.Body = http.MaxBytesReader(w, r.Body, g.maxBody)
	var buf []byte
	var err error
	if buf, err = io.ReadAll(r.Body); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return "", false
		}
		// A body that dies mid-read cannot be hashed, so it cannot be
		// verified. Treated as a proof that does not match.
		return "", true
	}
	return proof.SHA256Hex(buf), true
}

// denyNoProof follows the denial matrix: an HTML navigation is redirected to
// the login page, everything else gets the constant 401. A non-GET method is
// never redirected, because redirecting a body loses it.
//
// The redirect does not carry HeaderReauth: Location already names the same
// page and query, and a 302 is a browser-shaped answer with a destination to
// follow. HeaderReauth exists for the 401s, where no Location can be set.
//
// The login page, not the enrollment page, because the gate cannot tell an
// unenrolled browser from one whose session merely lapsed: both arrive with no
// cookie. The login page can tell, from the key in IndexedDB, and it is the one
// place that decides between minting and enrolling. The enrollment page stays
// reachable at its own path and is linked from the login page.
func (g *Gate) denyNoProof(w http.ResponseWriter, r *http.Request, f forwarded) {
	html := false
	for _, v := range r.Header.Values("Accept") {
		if containsToken(v, "text/html") {
			html = true
			break
		}
	}
	if html && (f.Method == http.MethodGet || f.Method == http.MethodHead) {
		w.Header().Set("Location", LoginPath+"?rd="+url.QueryEscape(f.Target))
		w.Header().Set("Cache-Control", "no-store")
		g.decide.write(r, decision{RequestID: reqid.From(r.Context()), Host: f.Host, Method: f.Method,
			Allow: false, Reason: ReasonNoProof, Status: http.StatusFound})
		w.WriteHeader(http.StatusFound)
		return
	}
	g.deny401(w, r, f, ReasonNoProof)
}

// HeaderReauth names, on a 401, the gate's own re-proof page and the request
// that refusal was for: LoginPath plus ?rd=<url.QueryEscape(Target)>, the same
// value the no-proof redirect's Location carries. It is the same for every
// reason, so the header is not an oracle (S14); what it adds is an answer a
// client without a browser can read, which is the whole of a forwardAuth
// denial whose 401 has no Location.
//
// It is an absolute path on the request's own origin, not a destination on
// another host: the no-proof 302 already carries LoginPath in Location, and
// Traefik rewrites Location on its way out unless preserveLocationHeader is
// set (doc/traefik-contract.md). A client proxying the denial (the touchscreen
// supervisor's /snapshot) reads this header and chooses where the browser
// goes. The page at LoginPath is served on this gate's own router, so the
// header names a page that needs no policy entry and no session.
const HeaderReauth = "X-Aivan-Reauth"

// deny401 is the single writer of the 401 response. Every reason goes through
// it so the response cannot drift between reasons (S14).
func (g *Gate) deny401(w http.ResponseWriter, r *http.Request, f forwarded, reason Reason) {
	h := w.Header()
	h.Set("WWW-Authenticate", "Aivan")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set(HeaderReauth, LoginPath+"?rd="+url.QueryEscape(f.Target))
	g.decide.write(r, decision{RequestID: reqid.From(r.Context()), Host: f.Host, Method: f.Method,
		Allow: false, Reason: reason, Status: http.StatusUnauthorized})
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(denialBody))
}

// refuse writes an empty-bodied refusal and logs it. A 403 is a valid proof
// with insufficient authority, which is the client's business; every other
// status is a condition an operator should see.
func (g *Gate) refuse(w http.ResponseWriter, r *http.Request, status int, reason Reason, f forwarded, note string) {
	g.decide.write(r, decision{RequestID: reqid.From(r.Context()), Host: f.Host, Method: f.Method,
		Allow: false, Reason: reason, Status: status})
	if status != http.StatusForbidden {
		g.log.Warn("refused", "reason", string(reason), "note", note,
			"request_id", reqid.From(r.Context()))
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

func (g *Gate) databaseError(w http.ResponseWriter, r *http.Request, f forwarded, err error) {
	// The error is described, not quoted: a pgx error can carry the connection
	// string, so only SQLSTATE and a short server message are published.
	g.decide.write(r, decision{RequestID: reqid.From(r.Context()), Host: f.Host, Method: f.Method,
		Allow: false, Reason: ReasonDatabase, Status: http.StatusServiceUnavailable})
	g.log.Error("database error", "error", audit.Error(err), "request_id", reqid.From(r.Context()))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
}

func containsToken(header, token string) bool {
	return strings.Contains(strings.ToLower(header), token)
}
