package gate

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/chris/aivan-authz/internal/policy"
	"github.com/chris/aivan-authz/internal/proof"
	"github.com/chris/aivan-authz/internal/store"
)

// This file is the gate's half of the admin console's second proof.
//
// A `POST /admin/do` is a cookie session plus a signature from the browser's
// device key (hud's doc/plan-admin-console.md §4.3). The cookie reaches hud
// because Traefik copies the auth response's `Set-Cookie` back; the signature is
// a header the client sends, and Traefik drops every client `X-Aivan-*` on its
// way to the backend (doc/traefik-contract.md, "Which headers reach the auth
// hop"). So the header could never arrive, and hud's record read
// `no signature header`.
//
// The answer is the mechanism already in use: the gate verifies the signature
// against the device key it holds, and on success writes the signature into its
// own auth response, which `authResponseHeadersRegex: ^X-Aivan-` copies onto the
// request hud receives. The gate therefore rebuilds hud's canonical, and the
// version line names which of the three it is.
//
// **Why the gate may read a client header here:** this header is not authority,
// it is a proof the gate checks. It is absent from `authRequestHeaders` by
// default, so the gate only sees it when the operator lists it; listing it
// grants nothing, because the value is verified here before it is passed on and
// hud verifies it again. A forged header fails this check.
const HeaderAdminSignature = "X-Aivan-Admin-Signature"

// consolePath is the one route every console mutation arrives on. A signed
// action names it; an action posted there without its signature is the refusal
// hud answers "not signed in" for rather than "needs a signature", which is
// why the gate names that case too.
const consolePath = "/admin/do"

// adminCanonicalVersions are the canonicals a browser signs for a console
// action. Line 1 is the version; the rest is hud's `AdminSignature.canonical`
// (`hud-admin-v1`) or `WorkSignature.canonical` (`hud-work-v1`/`-v2`):
//
//	hud-admin-v1   action, jti, hex(sha256(body)), device, at
//	hud-work-v1/2  action, jti, sha256:<hex>, actor, at
var adminCanonicalVersions = map[string]bool{
	"hud-admin-v1": true,
	"hud-work-v1":  true,
	"hud-work-v2":  true,
}

// The window for the outer signature. hud checks it as well; the gate checks it
// first so a captured signature is not a lasting credential in the place that
// publishes it onward. Five minutes behind and the clock skew ahead are hud's
// `AdminSignature.MAX_AGE` and `MAX_SKEW` restated as constants, because the
// gate cannot import them; `adminsig_test.go` pins both numbers.
const (
	adminSignatureMaxAge  = 300 * time.Second
	adminSignatureMaxSkew = 120 * time.Second
)

// signedAdminRequest reports whether this is the admin console's signed POST.
// It is deliberately narrow: one path, one method, one header. Everything else
// falls through to the session path unchanged, so an ordinary cookie request is
// never asked for a signature.
func signedAdminRequest(r *http.Request, f forwarded) bool {
	return f.Method == http.MethodPost && f.Target == consolePath &&
		strings.TrimSpace(r.Header.Get(HeaderAdminSignature)) != ""
}

// consoleAction is a POST to the console's route that is not the signed arm:
// either it carried no signature header, or it carried no session for the arm
// to attach the signature to. Both are the refusal the console's page cannot
// tell apart from "not signed in" if the gate does not name it.
func consoleAction(r *http.Request, f forwarded) bool {
	return f.Method == http.MethodPost && f.Target == consolePath
}

// adminAction is the part of the body the canonical names. The body is hashed as
// received; these fields are read out of it only after that hash is what the
// signature covers.
type adminAction struct {
	Action string `json:"action"`
	JTI    string `json:"jti"`
	Device string `json:"device_id"`
	At     string `json:"at"`
}

// verifiedAdmin is what a successful check produces: the identity the session
// path would have produced, plus the signature to pass on.
type verifiedAdmin struct {
	identity  *identity
	signature string
	deviceID  [16]byte
}

// verifyAdminSignature runs the gate's half of the action proof. It writes the
// denial itself and returns false when refused, so the caller's only successful
// path is a 200 that carries the header.
func (g *Gate) verifyAdminSignature(w http.ResponseWriter, r *http.Request, f forwarded, m policy.Match) (*verifiedAdmin, bool) {
	header := strings.TrimSpace(r.Header.Get(HeaderAdminSignature))
	raw, ok := g.adminBody(w, r)
	if !ok {
		g.refuse(w, r, http.StatusBadRequest, ReasonBadRequest, f, "body does not parse")
		return nil, false
	}

	var action adminAction
	if err := json.Unmarshal(raw, &action); err != nil || action.Action == "" || action.JTI == "" || action.At == "" {
		g.refuse(w, r, http.StatusBadRequest, ReasonBadRequest, f, "admin body is not the console's shape")
		return nil, false
	}

	// The device is the one the signed body names. It is not taken from
	// `X-Aivan-Device`: that header is the browser's identity request header,
	// which is not in `authRequestHeaders`, so the gate would never see it.
	// The body's value is covered by the signature, and the session's own
	// device is compared against it by the caller.
	deviceID, err := proof.ParseDeviceID(action.Device)
	if err != nil {
		g.deny401(w, r, f, ReasonMalformedProof)
		return nil, false
	}

	signature, err := decodeAdminSignature(header)
	if err != nil {
		g.deny401(w, r, f, ReasonMalformedProof)
		return nil, false
	}

	row, ok := g.adminDevice(w, r, deviceID)
	if !ok {
		return nil, false
	}

	if !adminAtFresh(action.At) {
		g.deny401(w, r, f, ReasonTimestampSkewed)
		return nil, false
	}

	format := proof.FormatDeviceID(deviceID)
	id := newIdentity(format, row.kind, row.userID, row.username, row.roles, ProofSession)

	// The class check is the session path's, so an admin route is decided once.
	if err := CheckClass(id, m); err != nil {
		reason, _ := IsDenial(err)
		if reason == "" {
			reason = ReasonRoleInsufficient
		}
		g.refuse(w, r, http.StatusForbidden, reason, f, classRefusalNote(reason))
		return nil, false
	}

	digest := proof.SHA256Hex(raw)
	actor := "user:" + strconv.FormatInt(row.userID, 10)
	if !verifyAdminCanonical(row.alg, row.publicKey, signature, "hud-admin-v1", action, format, actor, digest) {
		g.deny401(w, r, f, ReasonBadSignature)
		return nil, false
	}

	// A queued action carries the work message inside the body, and the inner
	// signature names the actor instead of the device. It is verified here for
	// the same reason hud verifies it: the message hud publishes is one the
	// signer produced.
	if block, ok := workBlockOf(raw); ok {
		if !block.SignaturePresent || !verifyWorkMsg(block, action, format, actor, row) {
			g.deny401(w, r, f, ReasonBadSignature)
			return nil, false
		}
	}

	return &verifiedAdmin{identity: id, signature: header, deviceID: deviceID}, true
}

// verifyAdminCanonical builds the string for the version and verifies it. An
// unknown version is a refusal, never a fallback.
func verifyAdminCanonical(alg string, key, signature []byte, version string, a adminAction, device, actor, digest string) bool {
	if !adminCanonicalVersions[version] {
		return false
	}
	return proof.Verify(alg, key, []byte(adminCanonical(version, a, device, actor, digest)), signature) == nil
}

// adminCanonical is the string for one of the three versions. It is the
// version, the action, the jti, the body hash (bare hex for hud-admin-v1,
// prefixed for the work messages), the device or the actor, and the instant.
func adminCanonical(version string, a adminAction, device, actor, digest string) string {
	if version == "hud-admin-v1" {
		return strings.Join([]string{version, a.Action, a.JTI, digest, device, a.At}, "\n")
	}
	return strings.Join([]string{version, a.Action, a.JTI, "sha256:" + digest, actor, a.At}, "\n")
}

// workBlock is the queued action's inner message and its signature. `body` is a
// string in the wire shape, so the bytes signed are the bytes received.
type workBlock struct {
	Body      string
	Signature []byte
	Version   string
	// SignaturePresent is true when the outer body named a work block at all,
	// which is what makes a missing inner signature an answer rather than an
	// ordinary session request.
	SignaturePresent bool
}

// workBlockOf reads the block if the body carries one.
func workBlockOf(raw []byte) (workBlock, bool) {
	var outer struct {
		Work *struct {
			Body      string `json:"body"`
			Signature string `json:"signature"`
			Version   string `json:"version"`
		} `json:"work"`
	}
	if err := json.Unmarshal(raw, &outer); err != nil || outer.Work == nil || outer.Work.Body == "" {
		return workBlock{}, false
	}
	signature, err := decodeAdminSignature(outer.Work.Signature)
	if err != nil {
		// A block that names itself but cannot be read is a refusal, so the
		// zero-length signature below fails verification rather than being
		// skipped.
		return workBlock{Body: outer.Work.Body, Version: outer.Work.Version, SignaturePresent: true}, true
	}
	version := outer.Work.Version
	if version == "" {
		version = "hud-work-v1"
	}
	// An empty `signature` is sent when the page holds no signer that names an
	// actor, and it is present because the body said so. Reading it as absent
	// would let that post fall through to the session path, which is the
	// refusal an unsigned action should get.
	present := strings.TrimSpace(outer.Work.Signature) != ""
	return workBlock{Body: outer.Work.Body, Signature: signature, Version: version,
		SignaturePresent: present}, true
}

// verifyWorkMsg checks the inner signature and the facts the two messages share.
func verifyWorkMsg(block workBlock, outer adminAction, device, actor string, row verifyRow) bool {
	var msg struct {
		Action string `json:"action"`
		JTI    string `json:"jti"`
		Actor  string `json:"actor"`
		Device string `json:"device_id"`
		At     string `json:"at"`
	}
	if err := json.Unmarshal([]byte(block.Body), &msg); err != nil {
		return false
	}
	// The inner message describes the same click: one action, one device, one
	// actor. A block that names another is refused rather than ignored.
	if msg.Action != outer.Action || !strings.EqualFold(msg.Device, device) || msg.Actor != actor || msg.JTI == "" {
		return false
	}
	if block.Version != "hud-work-v1" && block.Version != "hud-work-v2" {
		return false
	}
	canonical := strings.Join([]string{block.Version, msg.Action, msg.JTI,
		"sha256:" + proof.SHA256Hex([]byte(block.Body)), msg.Actor, msg.At}, "\n")
	return proof.Verify(row.alg, row.publicKey, []byte(canonical), block.Signature) == nil
}

// decodeAdminSignature accepts the urlsafe, unpadded base64 the browser emits and
// the padded form a test or a curl may send.
func decodeAdminSignature(value string) ([]byte, error) {
	trimmed := strings.TrimRight(value, "=")
	if out, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil {
		return out, nil
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(value, "="))
}

// adminDevice resolves the signing device and its owner. It is the approval
// path's liveness order: a missing row, a revoked device and a pending device are
// refused before the signature is checked, and all three are the one 401 (S14).
func (g *Gate) adminDevice(w http.ResponseWriter, r *http.Request, deviceID [16]byte) (verifyRow, bool) {
	var row verifyRow
	var revoked pgtype.Timestamptz
	// The statement returns public_key, alg, origin, state, revoked_at, user_id.
	err := g.pool.QueryRow(r.Context(), store.StmtDeviceKey, deviceID).
		Scan(&row.publicKey, &row.alg, &row.origin, &row.state, &revoked, &row.userID)
	if errors.Is(err, pgx.ErrNoRows) {
		g.deny401(w, r, forwarded{}, ReasonDevicePending)
		return row, false
	}
	if err != nil {
		g.databaseError(w, r, forwarded{}, err)
		return row, false
	}
	row.id = deviceID
	if revoked.Valid {
		g.deny401(w, r, forwarded{}, ReasonDeviceRevoked)
		return row, false
	}
	if row.state != deviceStateLive {
		g.deny401(w, r, forwarded{}, ReasonDevicePending)
		return row, false
	}
	// The headers hud will read are the session's, so the owner's facts come
	// from the same two reads the cookie path makes: the user and their roles.
	if err := g.adminOwner(r, &row); err != nil {
		g.databaseError(w, r, forwarded{}, err)
		return row, false
	}
	if !row.userActive || !hasOccupant(row.kind) {
		g.refuse(w, r, http.StatusForbidden, ReasonRoleInsufficient, forwarded{}, "admin action needs a person's device")
		return row, false
	}
	return row, true
}

// adminOwner fills the facts the identity headers and the class check need: the
// kind (the class check refuses a device with no occupant), the username, the
// activity flag and the roles.
func (g *Gate) adminOwner(r *http.Request, row *verifyRow) error {
	return g.pool.QueryRow(r.Context(), `
select d.kind, u.username, u.active,
       coalesce(array_agg(g.name order by g.name) filter (where g.name is not null), '{}')
  from authz.devices d
  join public.users u on u.id = d.user_id
  left join public.groups_users gu on gu.user_id = u.id
  left join public.groups g        on g.id = gu.group_id
 where d.id = $1
 group by d.kind, u.id, u.username, u.active`, row.id).
		Scan(&row.kind, &row.username, &row.userActive, &row.roles)
}

// adminBody reads the request body once, under the proof path's ceiling.
func (g *Gate) adminBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Body == nil {
		return nil, true
	}
	r.Body = http.MaxBytesReader(w, r.Body, g.maxBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, false
	}
	return raw, true
}

// adminAtFresh reports whether an ISO 8601 instant is inside the window.
func adminAtFresh(at string) bool {
	instant, err := time.Parse("2006-01-02T15:04:05Z", at)
	if err != nil {
		return false
	}
	now := time.Now()
	return now.Sub(instant) <= adminSignatureMaxAge && instant.Sub(now) <= adminSignatureMaxSkew
}

// finishAdminSignature writes the signature into the auth response for Traefik
// to copy onto the request hud receives, then the identity headers. It is the
// only writer of HeaderAdminSignature, and only after the check passed, so a
// request that never carried one still reaches hud without one.
func (g *Gate) finishAdminSignature(w http.ResponseWriter, r *http.Request, f forwarded, m policy.Match, v *verifiedAdmin) {
	w.Header().Set(HeaderAdminSignature, v.signature)
	g.allow(w, r, f, m, v.identity, http.StatusOK)
}
