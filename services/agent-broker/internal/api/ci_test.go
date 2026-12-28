package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/myles-coleman/agent-security/services/agent-broker/internal/publish"
	"github.com/myles-coleman/agent-security/services/agent-broker/internal/rules"
)

func TestPRChecksEndpointScopesBySandboxAndSlug(t *testing.T) {
	r := newRepoT(t)
	s, _ := patchServer(t, r)
	fp := &fakePublisher{checksReport: publish.ChecksReport{
		Repo: "nixos", Ref: "agent/" + testSandboxUID + "/my-slug",
		PR:     publish.PRInfo{Number: 7, HeadSHA: "abc"},
		Checks: []publish.CheckInfo{{Name: "test", Conclusion: "failure"}},
	}}
	s.Publisher = fp

	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, requestWithIdentity(t, "/v1/repos/nixos/prs/my-slug/checks", validSAN))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	wantRef := "agent/" + testSandboxUID + "/my-slug"
	if fp.checksRef != wantRef {
		t.Errorf("publisher ref = %q, want %q", fp.checksRef, wantRef)
	}
	var got publish.ChecksReport
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.PR.Number != 7 || len(got.Checks) != 1 || got.Checks[0].Name != "test" {
		t.Errorf("report = %+v", got)
	}
}

func TestPRChecksRequiresIdentityAndValidSlug(t *testing.T) {
	r := newRepoT(t)
	s, _ := patchServer(t, r)
	s.Publisher = &fakePublisher{}

	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, requestWithIdentity(t, "/v1/repos/nixos/prs/my-slug/checks", ""))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, requestWithIdentity(t, "/v1/repos/nixos/prs/Bad_Slug/checks", validSAN))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad slug status = %d, want 422 (body %s)", rec.Code, rec.Body.String())
	}
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["rule_id"] != rules.InvalidRef {
		t.Errorf("rule_id = %q, want %q", body["rule_id"], rules.InvalidRef)
	}
}

func TestPRChecksPRNotFoundForwarded(t *testing.T) {
	r := newRepoT(t)
	s, _ := patchServer(t, r)
	s.Publisher = &fakePublisher{checksErr: rules.New(rules.PRNotFound, "no open pull request exists for this ref")}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, requestWithIdentity(t, "/v1/repos/nixos/prs/my-slug/checks", validSAN))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body %s)", rec.Code, rec.Body.String())
	}
}

func TestPatchUpdateRequiresSlug(t *testing.T) {
	r := newRepoT(t)
	s, _ := patchServer(t, r)
	s.Publisher = &fakePublisher{}
	body := validPatchBody(t, r)
	body["update"] = true
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, liveRequest(t, "/v1/patches", body, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "slug is required") {
		t.Errorf("body = %s", rec.Body.String())
	}
}

func TestPatchUpdatePRNotFoundForwarded(t *testing.T) {
	r := newRepoT(t)
	s, _ := patchServer(t, r)
	s.Publisher = &fakePublisher{prErr: rules.New(rules.PRNotFound, "no open pull request exists for this ref")}
	body := validPatchBody(t, r)
	body["update"] = true
	body["slug"] = "test-slug"
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, liveRequest(t, "/v1/patches", body, true))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body %s)", rec.Code, rec.Body.String())
	}
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["rule_id"] != rules.PRNotFound {
		t.Errorf("rule_id = %q, want %q", out["rule_id"], rules.PRNotFound)
	}
}
