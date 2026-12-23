package gate

import (
	"encoding/json"
	"net/http"
)

// CheckPath is the gate's read-only decision: what Verify would answer for this
// request, as JSON and without a response of its own.
//
// It is on the gate's own router because it is not a decision for one request.
// An application's router asks it for an incoming request to choose its own
// page for a lapsed session, and a supervisor asks it for a credential it is
// about to store, so neither has to read a denial body to know what the gate
// thinks. The gate's own router is reached without forwardAuth, so the request
// it sees is the client's: Check refuses the identity headers as input.
const CheckPath = "/__aivan/check"

// checkResponse is the whole body. `allowed` is the decision and `reason` the
// word the decision record would carry; they are independent of each other so a
// caller can name a refusal without a table of reasons.
type checkResponse struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// Check answers GET only. A GET has no body to consume and no CSRF question,
// and it is the one verb every caller has: a router's forwardAuth call and a
// supervisor's probe are both plain.
func (g *Gate) Check(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", http.MethodGet)
		g.refuse(w, r, http.StatusMethodNotAllowed, ReasonMethodNotAllowed, forwarded{}, "check is GET")
		return
	}
	reason, allowed := g.Decide(r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(checkResponse{Allowed: allowed, Reason: string(reason)})
}
