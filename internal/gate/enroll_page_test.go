package gate

import (
	"regexp"
	"strings"
	"testing"
)

// The enrollment page has no database to stand up, and these are the facts a
// program reads out of it: the result element a headless card run parses, and
// the one reserved key the CLI and the image both print.

func enrollScript(t *testing.T) string {
	t.Helper()
	return string(EmbeddedPage().JS)
}

// TestPageWritesTheResultElement: aivan-touchscreen's headless run reads
// #aivan-result out of --dump-dom, by id, and needs data-result plus the four
// device fields on a 201.
func TestPageWritesTheResultElement(t *testing.T) {
	js := enrollScript(t)
	if !strings.Contains(js, "RESULT_ID = 'aivan-result'") {
		t.Fatal("app.js does not name the result element")
	}
	if !strings.Contains(js, "createElement('div')") || !strings.Contains(js, "resultEl.id = RESULT_ID") {
		t.Error("app.js does not create the result element")
	}
	for _, want := range []string{"device", "'user-id'", "username", "kind"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js does not record %s in the result", want)
		}
	}
	// Every outcome a program has to tell apart.
	for _, state := range []string{"'enrolled'", "'refused'", "'bad-request'", "'failed'", "'bad-code'", "'lost-key'"} {
		if !strings.Contains(js, state) {
			t.Errorf("app.js never records %s", state)
		}
	}
}

// TestPageResultKeysAreAttributes: the fields are written with setAttribute, so
// a hyphenated key such as 'user-id' is one attribute. `dataset[key] = value`
// throws on a hyphen and the form's catch reports a key failure instead, after
// the device has already been claimed.
func TestPageResultKeysAreAttributes(t *testing.T) {
	js := enrollScript(t)
	if strings.Contains(js, "resultEl.dataset[") {
		t.Error("app.js writes a result field through dataset, which throws on 'user-id'")
	}
	if !strings.Contains(js, "resultEl.setAttribute('data-' + key, value)") {
		t.Error("app.js does not write the result fields as data- attributes")
	}
}

// TestPageResultIsSetAsText: a sentence from the browser or the gate is text,
// never markup.
func TestPageResultIsSetAsText(t *testing.T) {
	js := enrollScript(t)
	if strings.Contains(js, "resultEl.innerHTML") {
		t.Error("app.js writes the result as markup")
	}
	if !strings.Contains(js, "resultEl.textContent = text") {
		t.Error("app.js does not set the result as text")
	}
}

// TestReservedKeyIsTheCLIs: the CLI prints this key and the page compares it;
// aivan-touchscreen's cli test pins the same string.
func TestReservedKeyIsTheCLIs(t *testing.T) {
	const want = "zswVB9wd3XKVlRwpCIjwla25BE0bc9aW5t8GXWg71Pw"
	if !strings.Contains(enrollScript(t), "'"+want+"'") {
		t.Error("app.js does not carry the reserved key")
	}
	if !strings.Contains(string(EmbeddedPage().Card), "'"+want+"'") {
		t.Error("the card module does not carry the reserved key")
	}
}

// TestPageClaimsOnItsOwnWhenAsked: aivan-touchscreen's headless run loads the
// page with ?code= and &auto=1, so nobody presses Enroll. The page submits
// the prefilled form itself; a page a person opened still waits for them.
func TestPageClaimsOnItsOwnWhenAsked(t *testing.T) {
	js := enrollScript(t)
	if !strings.Contains(js, "params.get('auto') === '1' && els.code.value") {
		t.Error("app.js does not auto-submit a prefilled code when auto=1 is set")
	}
	if !strings.Contains(js, "els.form.requestSubmit()") {
		t.Error("app.js does not submit the form from the hidden page")
	}
}

// TestPageClaimsTheKindItWasGiven keeps the fallback honest: a kind the page
// does not know is never sent.
func TestPageClaimsTheKindItWasGiven(t *testing.T) {
	js := enrollScript(t)
	m := regexp.MustCompile(`const KINDS = \[([^\]]*)\]`).FindStringSubmatch(js)
	if m == nil {
		t.Fatal("app.js has no kind list")
	}
	for _, k := range []string{"'browser'", "'panel'"} {
		if !strings.Contains(m[1], k) {
			t.Errorf("the kind list lacks %s", k)
		}
	}
}
