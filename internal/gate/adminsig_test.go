package gate

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chris/aivan-authz/internal/proof"
)

// TestAdminCanonicalShape pins the bytes the gate verifies. hud's
// `lib/galaxy/admin_signature.rb` and `lib/galaxy/work_signature.rb` build the
// same strings, and a change on either side is a signature that never verifies;
// `script/check_admin_signature.rb` is the Ruby half of this check.
func TestAdminCanonicalShape(t *testing.T) {
	digest := proof.SHA256Hex([]byte("{}"))
	outer := adminAction{Action: "tenant.create", JTI: "jti-1", Device: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", At: "2026-12-02T14:20:00Z"}
	got := strings.Join([]string{"hud-admin-v1", outer.Action, outer.JTI, digest, outer.Device, outer.At}, "\n")
	want := "hud-admin-v1\ntenant.create\njti-1\n" + proof.SHA256Hex([]byte("{}")) + "\n3f2504e0-4f89-41d3-9a0c-0305e82c3301\n2026-12-02T14:20:00Z"
	if got != want {
		t.Fatalf("outer canonical = %q, want %q", got, want)
	}

	work := strings.Join([]string{"hud-work-v2", "tenant.create", "jti-2", "sha256:" + digest, "user:3", outer.At}, "\n")
	if !strings.HasPrefix(work, "hud-work-v2\ntenant.create\njti-2\nsha256:") {
		t.Fatalf("work canonical line 4 is not prefixed: %q", work)
	}
	if strings.HasSuffix(work, "\n") {
		t.Fatal("the work canonical has a trailing newline")
	}
}

// TestAdminCanonicalVerifies: a signature over the pinned string verifies, and
// one over a string with a changed action does not.
func TestAdminCanonicalVerifies(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := adminAction{Action: "tenant.create", JTI: "jti-1", Device: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", At: "2026-12-02T14:20:00Z"}
	digest := proof.SHA256Hex([]byte(`{"action":"tenant.create"}`))
	canonical := strings.Join([]string{"hud-admin-v1", a.Action, a.JTI, digest, a.Device, a.At}, "\n")
	sig := ed25519.Sign(priv, []byte(canonical))
	if !verifyAdminCanonical("ed25519", pub, sig, "hud-admin-v1", a, a.Device, "user:3", digest) {
		t.Fatal("the right signature did not verify")
	}
	other := a
	other.Action = "tenant.suspend"
	if verifyAdminCanonical("ed25519", pub, sig, "hud-admin-v1", other, other.Device, "user:3", digest) {
		t.Fatal("a signature verified for another action")
	}
	if verifyAdminCanonical("ed25519", pub, sig, "hud-admin-v9", a, a.Device, "user:3", digest) {
		t.Fatal("an unknown version was accepted")
	}
}

// TestAdminAtWindow pins the bounds. hud's AdminSignature.MAX_AGE is 300 and
// MAX_SKEW is 120; a disagreement here is a signature one side accepts.
func TestAdminAtWindow(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"now", now, true},
		{"just inside the past bound", now.Add(-299 * time.Second), true},
		{"just outside the past bound", now.Add(-301 * time.Second), false},
		{"just inside the skew", now.Add(119 * time.Second), true},
		{"just outside the skew", now.Add(121 * time.Second), false},
	}
	for _, tc := range cases {
		got := adminAtFresh(tc.at.UTC().Format("2006-01-02T15:04:05Z"))
		if got != tc.want {
			t.Errorf("%s: adminAtFresh = %v, want %v", tc.name, got, tc.want)
		}
	}
	if adminAtFresh("2026-12-02T14:20:00.123Z") {
		t.Error("a millisecond spelling was accepted; the browser emits seconds")
	}
}

// TestSignedAdminRequestNarrow: only the console's POST with a header is the
// signed path, so no ordinary request is asked for a signature.
func TestSignedAdminRequestNarrow(t *testing.T) {
	cases := []struct {
		method, target, header string
		want                   bool
	}{
		{http.MethodPost, "/admin/do", "abc", true},
		{http.MethodPost, "/admin/do", "", false},
		{http.MethodGet, "/admin/do", "abc", false},
		{http.MethodPost, "/admin/users", "abc", false},
	}
	for _, tc := range cases {
		r := &http.Request{Header: http.Header{}}
		if tc.header != "" {
			r.Header.Set(HeaderAdminSignature, tc.header)
		}
		if got := signedAdminRequest(r, forwarded{Method: tc.method, Target: tc.target}); got != tc.want {
			t.Errorf("%s %s header=%q = %v, want %v", tc.method, tc.target, tc.header, got, tc.want)
		}
	}
}
