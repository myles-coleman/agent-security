package ghttp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/myles-coleman/agent-security/services/agent-broker/internal/publish"
)

func TestRESTUpdateDraftPR(t *testing.T) {
	h := newRESTHarness(t)
	in := publish.DraftPR{Title: "updated", Body: "new body"}
	if err := h.rest.UpdateDraftPR(context.Background(), restRepo, 9, in); err != nil {
		t.Fatalf("UpdateDraftPR: %v", err)
	}
	assertSingleToken(t, h, restRepo, "pull_requests", "write")
	rec := findRequest(t, h, "PATCH", "/repos/"+restOwner+"/"+restRepo+"/pulls/9")
	var body map[string]string
	if err := json.Unmarshal(rec.body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 2 || body["title"] != in.Title || body["body"] != in.Body {
		t.Errorf("update body = %v, want exactly title/body", body)
	}
}

func TestRESTListCheckRuns(t *testing.T) {
	h := newRESTHarness(t)
	runs, err := h.rest.ListCheckRuns(context.Background(), restRepo, "head123")
	if err != nil {
		t.Fatalf("ListCheckRuns: %v", err)
	}
	if len(runs) != 1 || runs[0].ID != 101 || runs[0].Name != "verify" || runs[0].Conclusion != "failure" {
		t.Fatalf("runs = %+v", runs)
	}
	if runs[0].AnnotationCount != 1 || runs[0].DetailsURL == "" {
		t.Errorf("run fields = %+v", runs[0])
	}
	assertSingleToken(t, h, restRepo, "checks", "read")
}

func TestRESTListCheckAnnotations(t *testing.T) {
	h := newRESTHarness(t)
	anns, err := h.rest.ListCheckAnnotations(context.Background(), restRepo, 101)
	if err != nil {
		t.Fatalf("ListCheckAnnotations: %v", err)
	}
	if len(anns) != 1 || anns[0].Path != "docs/a.txt" || anns[0].Message != "bad line" {
		t.Fatalf("annotations = %+v", anns)
	}
	assertSingleToken(t, h, restRepo, "checks", "read")
}

func TestRESTJobLogUnzips(t *testing.T) {
	h := newRESTHarness(t)
	log, err := h.rest.JobLog(context.Background(), restRepo, 202)
	if err != nil {
		t.Fatalf("JobLog: %v", err)
	}
	if log != "line one\nline two\n" {
		t.Errorf("log = %q", log)
	}
	assertSingleToken(t, h, restRepo, "actions", "read")
}
