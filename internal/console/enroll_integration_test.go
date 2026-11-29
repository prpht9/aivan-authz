//go:build integration

package console_test

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chris/aivan-authz/internal/console"
	"github.com/chris/aivan-authz/internal/proof"
	"github.com/chris/aivan-authz/test/harness"
)

// clearDevices removes the shared fixture's devices and pending records, so a
// test that mints one of its own is not refused by the partial unique index.
func clearDevices(t *testing.T, f fixture) {
	t.Helper()
	harness.Exec(t, f.super, `
		delete from authz.pending_enrollments;
		delete from authz.sessions;
		delete from authz.devices;`)
}

// harnessAge moves a record's expiry into the past, so the expiry path is a
// state rather than a sleep.
func harnessAge(t *testing.T, f fixture, recordID string) {
	t.Helper()
	harness.Exec(t, f.super, fmt.Sprintf(
		`update authz.pending_enrollments set expires_at = now() - interval '1 second' where id = '%s'`,
		recordID))
}

var hudHosts = []string{"aivan-hud.home.arpa", "second.home.arpa"}

// TestEnrollMintsTheFirstCode is the happy path: a code, a record whose digest
// matches it, and a live TTL.
func TestEnrollMintsTheFirstCode(t *testing.T) {
	f := setup(t)
	clearDevices(t, f)

	res, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice",
		Origin:   "aivan-hud.home.arpa",
		Kind:     "browser",
	}, hudHosts, "operator")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	if res.UserID != 1 || res.Username != "alice" {
		t.Errorf("user = %d/%q, want 1/alice", res.UserID, res.Username)
	}
	if !strings.Contains(res.Code, "-") {
		t.Errorf("code %q has no display dashes", res.Code)
	}
	normalised := proof.NormalizeEnrollCode(res.Code)
	if !proof.ValidEnrollCode(normalised) {
		t.Fatalf("code %q does not normalise to a valid code", res.Code)
	}
	if got := time.Until(res.Expires); got > console.EnrollTTL || got < console.EnrollTTL-time.Minute {
		t.Errorf("TTL = %s, want about %s", got, console.EnrollTTL)
	}

	// The row holds the digest of the normalised code, not the code.
	var (
		stored []byte
		kind   string
		origin string
	)
	if err := f.op.QueryRow(context.Background(), `
select code_hash, kind, origin from authz.pending_enrollments where id = $1`,
		res.RecordID).Scan(&stored, &kind, &origin); err != nil {
		t.Fatalf("read record: %v", err)
	}
	want := proof.SHA256Sum([]byte(normalised))
	if !bytes.Equal(stored, want[:]) {
		t.Error("stored digest is not sha256 of the normalised code")
	}
	if kind != "browser" || origin != "aivan-hud.home.arpa" {
		t.Errorf("record = %s/%s", origin, kind)
	}

	// The code is not recoverable from the row.
	if strings.Contains(string(stored), normalised) {
		t.Fatal("the record stores the code itself")
	}
}

// TestEnrollWritesAnAuditRow names the operator and the record.
func TestEnrollWritesAnAuditRow(t *testing.T) {
	f := setup(t)
	clearDevices(t, f)
	res, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-hud.home.arpa",
	}, hudHosts, "some-operator")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	var (
		decision, reason, actor, subject string
	)
	if err := f.op.QueryRow(context.Background(), `
select decision, reason, actor, subject_id::text
  from authz.audit_log where route = 'console' order by id desc limit 1`,
	).Scan(&decision, &reason, &actor, &subject); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if decision != "enroll" || reason != "minted" {
		t.Errorf("audit = %s/%s, want enroll/minted", decision, reason)
	}
	if actor != "some-operator" {
		t.Errorf("actor = %q, want some-operator", actor)
	}
	if subject != res.RecordID {
		t.Errorf("subject = %q, want the record %q", subject, res.RecordID)
	}
}

// TestEnrollRefusesAnUnknownUser keeps a typo a console error rather than a
// record attached to nobody.
func TestEnrollRefusesAnUnknownUser(t *testing.T) {
	f := setup(t)
	_, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "nobody", Origin: "aivan-hud.home.arpa",
	}, hudHosts, "operator")
	if err == nil || !strings.Contains(err.Error(), "no active user") {
		t.Fatalf("err = %v, want a refusal naming the user", err)
	}
}

// TestEnrollRefusesAnOriginOutsideHosts: a typo in the host is refused, so a
// record cannot be minted for a host no gate serves.
func TestEnrollRefusesAnOriginOutsideHosts(t *testing.T) {
	f := setup(t)
	_, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-typo.home.arpa",
	}, hudHosts, "operator")
	if err == nil || !strings.Contains(err.Error(), "is not in AIVAN_HOSTS") {
		t.Fatalf("err = %v, want a refusal naming AIVAN_HOSTS", err)
	}
}

// TestEnrollRefusesALiveDevice: a browser device in this slot already exists,
// which is the partial unique index's rule surfaced as an operator message. The
// message has to name the label and the flag, because a different label is the
// way out and the operator may not know the slot has four columns.
func TestEnrollRefusesALiveDevice(t *testing.T) {
	f := setup(t)
	_, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-hud.home.arpa", Kind: "browser",
	}, hudHosts, "operator")
	if err == nil {
		t.Fatal("Enroll minted a code for a person who already has a browser device")
	}
	for _, want := range []string{
		"already has a live browser device", `labelled "browser"`,
		"authz-admin revoke --device", "--label",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}

// TestEnrollASecondBrowserNeedsALabel is the whole point of the change: one
// person holds a laptop browser and a desktop browser on one origin, and the
// second mint is refused until it is given a label the first does not hold.
func TestEnrollASecondBrowserNeedsALabel(t *testing.T) {
	f := setup(t)
	clearDevices(t, f)

	laptop, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-hud.home.arpa", Kind: "browser", Label: "laptop",
	}, hudHosts, "operator")
	if err != nil {
		t.Fatalf("mint laptop: %v", err)
	}
	if laptop.Label != "laptop" {
		t.Errorf("result label = %q, want laptop", laptop.Label)
	}

	// The same slot again is refused, and the refusal names the label rather
	// than leaving the operator to read a constraint error.
	_, err = console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-hud.home.arpa", Kind: "browser", Label: "laptop",
	}, hudHosts, "operator")
	if err == nil {
		t.Fatal("a second live code was minted for one label")
	}
	if !strings.Contains(err.Error(), `"laptop"`) {
		t.Errorf("error %q does not name the label", err)
	}

	// A different label is a different slot, so it is minted.
	desktop, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-hud.home.arpa", Kind: "browser", Label: "desktop",
	}, hudHosts, "operator")
	if err != nil {
		t.Fatalf("mint desktop beside laptop: %v", err)
	}

	var labels int
	if err := f.op.QueryRow(context.Background(), `
select count(distinct name) from authz.pending_enrollments
 where user_id = 1 and claimed_at is null and expires_at > now()`).Scan(&labels); err != nil {
		t.Fatalf("count labels: %v", err)
	}
	if labels != 2 {
		t.Fatalf("live records hold %d labels, want 2 (laptop %s, desktop %s)",
			labels, laptop.RecordID, desktop.RecordID)
	}
}

// TestEnrollRefusesALabelOverTheLimit: a label that would not fit a device list
// is a typo, and it is refused before the transaction opens, so nothing is left
// behind for the operator to clean up.
func TestEnrollRefusesALabelOverTheLimit(t *testing.T) {
	f := setup(t)
	clearDevices(t, f)

	long := strings.Repeat("x", console.LabelLimit+1)
	_, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-hud.home.arpa", Kind: "browser", Label: long,
	}, hudHosts, "operator")
	if err == nil {
		t.Fatalf("%d-character label was accepted", len(long))
	}
	// The facts, and the same sentence Galaxy::Enrollment raises (plan §8 item 3):
	// the two front doors must refuse the same input the same way.
	for _, want := range []string{"a label may be at most", strconv.Itoa(console.LabelLimit)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}

	// "Before the database is touched" is checked by its observable: no record
	// for this user exists at all, so no insert ran and nothing was rolled back
	// into a row.
	var rows int
	if err := f.op.QueryRow(context.Background(),
		`select count(*) from authz.pending_enrollments where user_id = 1`).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 0 {
		t.Fatalf("%d pending records exist, want 0", rows)
	}
}

// TestEnrollAnEmptyLabelIsTheKind: the default is today's behaviour, so a mint
// with no label writes the kind into the slot and reads back as the kind.
func TestEnrollAnEmptyLabelIsTheKind(t *testing.T) {
	f := setup(t)
	clearDevices(t, f)

	res, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-hud.home.arpa", Kind: "browser", Label: "   ",
	}, hudHosts, "operator")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if res.Label != "browser" {
		t.Errorf("result label = %q, want the kind", res.Label)
	}

	var stored string
	if err := f.op.QueryRow(context.Background(),
		`select name from authz.pending_enrollments where id = $1`, res.RecordID).Scan(&stored); err != nil {
		t.Fatalf("read record: %v", err)
	}
	if stored != "browser" {
		t.Errorf("record name = %q, want the kind", stored)
	}
}

// TestEnrollRefusesASecondLiveCode: an unclaimed record is a code in someone's
// hand. A second one would be a second live code for one slot.
func TestEnrollRefusesASecondLiveCode(t *testing.T) {
	f := setup(t)
	clearDevices(t, f)
	opts := console.EnrollOptions{Username: "alice", Origin: "aivan-hud.home.arpa", Kind: "browser"}

	first, err := console.Enroll(context.Background(), f.op, opts, hudHosts, "operator")
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	_, err = console.Enroll(context.Background(), f.op, opts, hudHosts, "operator")
	if err == nil {
		t.Fatal("a second live code was minted")
	}
	if !strings.Contains(err.Error(), "unclaimed enrollment already exists") {
		t.Errorf("error %q does not name the existing record", err)
	}
	// The message carries the existing expiry, so the operator knows how long
	// to wait without another command.
	if !strings.Contains(err.Error(), first.Expires.UTC().Format(time.RFC3339)) {
		t.Errorf("error %q does not carry the existing expiry", err)
	}
	if !strings.Contains(err.Error(), first.RecordID) {
		t.Errorf("error %q does not name the record", err)
	}
}

// TestEnrollReplacesAnExpiredRecord: an expired unclaimed record cannot be
// claimed and must not block a fresh mint.
func TestEnrollReplacesAnExpiredRecord(t *testing.T) {
	f := setup(t)
	clearDevices(t, f)
	opts := console.EnrollOptions{Username: "alice", Origin: "aivan-hud.home.arpa", Kind: "browser"}

	first, err := console.Enroll(context.Background(), f.op, opts, hudHosts, "operator")
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	harnessAge(t, f, first.RecordID)

	second, err := console.Enroll(context.Background(), f.op, opts, hudHosts, "operator")
	if err != nil {
		t.Fatalf("mint after expiry: %v", err)
	}
	if second.RecordID == first.RecordID {
		t.Fatal("the expired record was reused")
	}

	// The expired row is gone and exactly one live record remains.
	var rows, live int
	if err := f.op.QueryRow(context.Background(), `
select count(*), count(*) filter (where claimed_at is null and expires_at > now())
  from authz.pending_enrollments where user_id = 1`).Scan(&rows, &live); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 || live != 1 {
		t.Fatalf("rows=%d live=%d, want 1 and 1", rows, live)
	}
}

// TestEnrollMintsEveryClaimableKind: a phone and a tablet claim the same
// endpoint a browser does, so the console mints all three. The kind goes on the
// record; the claim takes it from there.
func TestEnrollMintsEveryClaimableKind(t *testing.T) {
	f := setup(t)
	for _, kind := range console.ClaimableKinds {
		clearDevices(t, f)
		res, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
			Username: "alice", Origin: "aivan-hud.home.arpa", Kind: kind,
		}, hudHosts, "operator")
		if err != nil {
			t.Fatalf("%s: Enroll: %v", kind, err)
		}
		if res.Kind != kind {
			t.Errorf("%s: result kind = %q", kind, res.Kind)
		}
		var recorded string
		if err := f.op.QueryRow(context.Background(),
			`select kind from authz.pending_enrollments where id = $1`, res.RecordID).Scan(&recorded); err != nil {
			t.Fatalf("%s: read record: %v", kind, err)
		}
		if recorded != kind {
			t.Errorf("%s: record kind = %q", kind, recorded)
		}
	}
}

// TestEnrollRefusesAKindTheColumnDoesNotHave: a kind the CHECK does not have is
// a typo the console catches before the constraint does, and the message names
// every kind that would have worked. The list is ClaimableKinds, so widening it
// cannot leave the message behind.
func TestEnrollRefusesAKindTheColumnDoesNotHave(t *testing.T) {
	f := setup(t)
	clearDevices(t, f)
	_, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-hud.home.arpa", Kind: "fridge",
	}, hudHosts, "operator")
	if err == nil {
		t.Fatal("fridge was accepted, but authz.devices has no such kind")
	}
	for _, kind := range console.ClaimableKinds {
		if !strings.Contains(err.Error(), kind) {
			t.Errorf("error %q does not name %q", err, kind)
		}
	}
}

// TestWriteEnrollPrintsTheCodeOnce: the printed block carries the code first and
// the resolved label beside the kind, and there is no second path that prints
// the code.
func TestWriteEnrollPrintsTheCodeOnce(t *testing.T) {
	f := setup(t)
	clearDevices(t, f)
	res, err := console.Enroll(context.Background(), f.op, console.EnrollOptions{
		Username: "alice", Origin: "aivan-hud.home.arpa", Label: "laptop",
	}, hudHosts, "operator")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	var out bytes.Buffer
	if err := console.WriteEnroll(&out, res); err != nil {
		t.Fatalf("WriteEnroll: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, res.Code) {
		t.Fatal("output does not print the code")
	}
	if n := strings.Count(text, res.Code); n != 1 {
		t.Fatalf("the code appears %d times, want once", n)
	}
	if !strings.HasPrefix(text, "enrollment code: ") {
		t.Errorf("first line is %q", strings.SplitN(text, "\n", 2)[0])
	}
	// The label is printed after the kind and before the record, which is the
	// order the plan's own sample output uses.
	if !strings.Contains(text, "\nkind: browser\nlabel: laptop\nrecord: ") {
		t.Errorf("output does not print the label between kind and record:\n%s", text)
	}
	if !strings.Contains(text, "/__aivan/enroll") {
		t.Error("output does not say where to enter the code")
	}
}
