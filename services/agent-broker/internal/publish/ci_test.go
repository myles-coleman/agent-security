package publish

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/myles-coleman/agent-security/services/agent-broker/internal/rules"
)

type fakeCIReader struct {
	pr          *PullRequest
	prErr       error
	runs        []CheckRun
	runsErr     error
	annotations map[int64][]CheckAnnotation
	annErr      error
	logs        map[int64]string
	logErr      error
	logCalls    []int64
}

func (f *fakeCIReader) FindOpenPRByHead(context.Context, string, string) (*PullRequest, error) {
	return f.pr, f.prErr
}
func (f *fakeCIReader) ListCheckRuns(context.Context, string, string) ([]CheckRun, error) {
	return f.runs, f.runsErr
}
func (f *fakeCIReader) ListCheckAnnotations(_ context.Context, _ string, id int64) ([]CheckAnnotation, error) {
	return f.annotations[id], f.annErr
}
func (f *fakeCIReader) JobLog(_ context.Context, _ string, id int64) (string, error) {
	f.logCalls = append(f.logCalls, id)
	return f.logs[id], f.logErr
}

func TestCIChecksReport(t *testing.T) {
	pr := &PullRequest{Number: 4, URL: "https://example/pr/4", HeadSHA: "head123", Draft: true}
	reader := &fakeCIReader{
		pr: pr,
		runs: []CheckRun{
			{ID: 1, Name: "test", Status: "completed", Conclusion: "failure", DetailsURL: "https://github.com/o/r/actions/runs/9/job/77", AnnotationCount: 1},
			{ID: 2, Name: "lint", Status: "completed", Conclusion: "success", DetailsURL: "https://github.com/o/r/actions/runs/9/job/78"},
		},
		annotations: map[int64][]CheckAnnotation{1: {{Path: "a.go", StartLine: 2, Message: "token=supersecret failed"}}},
		logs:        map[int64]string{77: "line1\nline2 failure detail\n"},
	}
	svc := &CIService{GitHub: reader}
	report, err := svc.Checks(context.Background(), "homelab-cluster", "agent/4a22ef3b-312b-4624-8e64-9a3060579091/slug")
	if err != nil {
		t.Fatalf("Checks: %v", err)
	}
	if report.PR.Number != 4 || report.PR.HeadSHA != "head123" {
		t.Errorf("PR = %+v", report.PR)
	}
	if len(report.Checks) != 2 || report.Checks[0].Name != "lint" || report.Checks[1].Name != "test" {
		t.Fatalf("checks = %+v", report.Checks)
	}
	if len(report.Checks[1].Annotations) != 1 || strings.Contains(report.Checks[1].Annotations[0].Message, "supersecret") {
		t.Errorf("annotations not redacted: %+v", report.Checks[1].Annotations)
	}
	if !strings.Contains(report.Checks[1].LogExcerpt, "failure detail") {
		t.Errorf("missing log excerpt: %q", report.Checks[1].LogExcerpt)
	}
	if len(reader.logCalls) != 1 || reader.logCalls[0] != 77 {
		t.Errorf("log calls = %v, want only job 77", reader.logCalls)
	}
	if report.Checks[0].LogExcerpt != "" {
		t.Errorf("successful check got a log excerpt: %q", report.Checks[0].LogExcerpt)
	}
}

func TestCIChecksMissingPR(t *testing.T) {
	svc := &CIService{GitHub: &fakeCIReader{}}
	_, err := svc.Checks(context.Background(), "nixos", "agent/4a22ef3b-312b-4624-8e64-9a3060579091/slug")
	wantRejection(t, err, rules.PRNotFound)
}

func TestCIChecksLogErrorIsNonFatal(t *testing.T) {
	reader := &fakeCIReader{
		pr:     &PullRequest{Number: 1, HeadSHA: "h"},
		runs:   []CheckRun{{ID: 1, Name: "x", Conclusion: "failure", DetailsURL: "https://github.com/o/r/actions/runs/1/job/2"}},
		logErr: errors.New("log unavailable"),
	}
	svc := &CIService{GitHub: reader}
	report, err := svc.Checks(context.Background(), "nixos", "agent/4a22ef3b-312b-4624-8e64-9a3060579091/slug")
	if err != nil {
		t.Fatalf("Checks: %v", err)
	}
	if len(report.Checks) != 1 || report.Checks[0].LogExcerpt != "" {
		t.Errorf("report = %+v", report)
	}
}

func TestCIChecksBoundsRunsAndAnnotations(t *testing.T) {
	runs := make([]CheckRun, maxCIrunChecks+3)
	for i := range runs {
		runs[i] = CheckRun{ID: int64(i + 1), Name: "run", Status: "completed", Conclusion: "success"}
	}
	svc := &CIService{GitHub: &fakeCIReader{pr: &PullRequest{Number: 1, HeadSHA: "h"}, runs: runs}}
	report, err := svc.Checks(context.Background(), "nixos", "agent/4a22ef3b-312b-4624-8e64-9a3060579091/slug")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Checks) != maxCIrunChecks || !report.Truncated {
		t.Errorf("checks=%d truncated=%v, want %d/true", len(report.Checks), report.Truncated, maxCIrunChecks)
	}
}
