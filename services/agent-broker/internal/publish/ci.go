// Package publish: read-only CI feedback for an agent's own draft PR.
//
// The snapshot is fetched by the publisher (the only component with a GitHub
// App credential) and returned to the validator over mTLS. Log excerpts are
// bounded and redacted; the sandbox never receives a GitHub token.
package publish

import (
	"context"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	"github.com/myles-coleman/agent-security/services/agent-broker/internal/audit"
	"github.com/myles-coleman/agent-security/services/agent-broker/internal/refname"
	"github.com/myles-coleman/agent-security/services/agent-broker/internal/rules"
)

const (
	maxCIrunChecks          = 50
	maxCIAnnotationsPerRun  = 20
	maxCILogExcerptBytes    = 16 << 10
	maxCITotalLogExcerpt    = 64 << 10
	maxCITotalAnnotationOps = 20
)

// PRInfo is the narrow pull-request view returned to the sandbox so it can
// correlate its own ref with the open draft PR and its current head SHA.
type PRInfo struct {
	Number  int    `json:"number"`
	URL     string `json:"url"`
	State   string `json:"state"`
	Draft   bool   `json:"draft"`
	HeadSHA string `json:"head_sha"`
	BaseSHA string `json:"base_sha"`
}

// CheckAnnotation is one GitHub check-run annotation (test failure location).
type CheckAnnotation struct {
	Path      string `json:"path,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Level     string `json:"level,omitempty"`
	Title     string `json:"title,omitempty"`
	Message   string `json:"message"`
}

// CheckRun mirrors the GitHub check-run fields the CI report needs.
type CheckRun struct {
	ID              int64
	Name            string
	Status          string
	Conclusion      string
	DetailsURL      string
	HTMLURL         string
	AnnotationCount int
	OutputTitle     string
	OutputSummary   string
}

// CheckInfo is one bounded check result in the sandbox-facing report.
type CheckInfo struct {
	Name          string            `json:"name"`
	Status        string            `json:"status"`
	Conclusion    string            `json:"conclusion"`
	URL           string            `json:"url,omitempty"`
	OutputTitle   string            `json:"output_title,omitempty"`
	OutputSummary string            `json:"output_summary,omitempty"`
	Annotations   []CheckAnnotation `json:"annotations,omitempty"`
	LogExcerpt    string            `json:"log_excerpt,omitempty"`
}

// ChecksReport is the validator's response for GET /v1/repos/{repo}/prs/{slug}/checks.
type ChecksReport struct {
	Repo      string      `json:"repo"`
	Ref       string      `json:"ref"`
	PR        PRInfo      `json:"pr"`
	Checks    []CheckInfo `json:"checks"`
	Truncated bool        `json:"truncated,omitempty"`
}

// CIReader is the read-only GitHub surface used by CIService.
type CIReader interface {
	FindOpenPRByHead(ctx context.Context, repo, ref string) (*PullRequest, error)
	ListCheckRuns(ctx context.Context, repo, headSHA string) ([]CheckRun, error)
	ListCheckAnnotations(ctx context.Context, repo string, checkRunID int64) ([]CheckAnnotation, error)
	JobLog(ctx context.Context, repo string, jobID int64) (string, error)
}

// CIService turns an agent ref into a bounded PR/check/log snapshot.
type CIService struct {
	GitHub CIReader
	Log    *slog.Logger
}

// PR returns the open PR for ref or a pr-not-found rejection.
func (s *CIService) PR(ctx context.Context, repo, ref string) (PRInfo, error) {
	if err := refname.Validate(ref); err != nil {
		return PRInfo{}, rules.New(rules.InvalidRef, "ref must be agent/<sandbox-uid>/<slug>")
	}
	if s.GitHub == nil {
		return PRInfo{}, rules.New(rules.PublishUnavailable, "CI reader is not configured")
	}
	pr, err := s.GitHub.FindOpenPRByHead(ctx, repo, "refs/heads/"+ref)
	if err != nil {
		return PRInfo{}, err
	}
	if pr == nil {
		return PRInfo{}, rules.New(rules.PRNotFound, "no open pull request exists for this ref")
	}
	return PRInfoFromPullRequest(pr), nil
}

// PRInfoFromPullRequest normalizes a GitHub pull request to the wire shape.
func PRInfoFromPullRequest(pr *PullRequest) PRInfo {
	state := pr.State
	if state == "" {
		state = "open"
	}
	return PRInfo{
		Number:  pr.Number,
		URL:     pr.URL,
		State:   state,
		Draft:   pr.Draft,
		HeadSHA: pr.HeadSHA,
		BaseSHA: pr.BaseSHA,
	}
}

var jobDetailsURLRe = regexp.MustCompile(`/actions/runs/\d+/job/(\d+)`)

func jobIDFromDetailsURL(details string) int64 {
	m := jobDetailsURLRe.FindStringSubmatch(details)
	if len(m) != 2 {
		return 0
	}
	var id int64
	for _, r := range m[1] {
		id = id*10 + int64(r-'0')
	}
	return id
}

func isFailedConclusion(conclusion string) bool {
	switch strings.ToLower(conclusion) {
	case "failure", "timed_out", "cancelled", "startup_failure", "action_required":
		return true
	default:
		return false
	}
}

func tailExcerpt(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return strings.TrimSpace(text)
	}
	tail := text[len(text)-limit:]
	if i := strings.IndexAny(tail, "\n"); i >= 0 && i < len(tail)-1 {
		tail = tail[i+1:]
	}
	return strings.TrimSpace(tail)
}

// Checks returns the PR, check runs, up to 20 annotations per relevant run, and
// a bounded redacted log tail for failed Actions jobs.
func (s *CIService) Checks(ctx context.Context, repo, ref string) (ChecksReport, error) {
	if s.GitHub == nil {
		return ChecksReport{}, rules.New(rules.PublishUnavailable, "CI reader is not configured")
	}
	pr, err := s.PR(ctx, repo, ref)
	if err != nil {
		return ChecksReport{}, err
	}
	if pr.HeadSHA == "" {
		return ChecksReport{Repo: repo, Ref: ref, PR: pr}, nil
	}
	runs, err := s.GitHub.ListCheckRuns(ctx, repo, pr.HeadSHA)
	if err != nil {
		return ChecksReport{}, err
	}
	if len(runs) > maxCIrunChecks {
		runs = runs[:maxCIrunChecks]
	}
	report := ChecksReport{Repo: repo, Ref: ref, PR: pr, Truncated: len(runs) == maxCIrunChecks}
	annotationOps := 0
	remainingLog := maxCITotalLogExcerpt
	sort.SliceStable(runs, func(i, j int) bool {
		if runs[i].Name == runs[j].Name {
			return runs[i].ID < runs[j].ID
		}
		return runs[i].Name < runs[j].Name
	})
	for _, run := range runs {
		info := CheckInfo{
			Name:          run.Name,
			Status:        run.Status,
			Conclusion:    run.Conclusion,
			URL:           run.HTMLURL,
			OutputTitle:   run.OutputTitle,
			OutputSummary: audit.Redact(run.OutputSummary),
		}
		if run.AnnotationCount > 0 && annotationOps < maxCITotalAnnotationOps {
			annotations, err := s.GitHub.ListCheckAnnotations(ctx, repo, run.ID)
			if err != nil {
				if s.Log != nil {
					s.Log.Warn("fetch check annotations", "repo", repo, "check", run.Name, "err", err)
				}
			} else {
				annotationOps++
				if len(annotations) > maxCIAnnotationsPerRun {
					annotations = annotations[:maxCIAnnotationsPerRun]
					report.Truncated = true
				}
				for i := range annotations {
					annotations[i].Message = audit.Redact(annotations[i].Message)
					if annotations[i].Title != "" {
						annotations[i].Title = audit.Redact(annotations[i].Title)
					}
				}
				info.Annotations = annotations
			}
		}
		if isFailedConclusion(run.Conclusion) && remainingLog > 0 {
			if jobID := jobIDFromDetailsURL(run.DetailsURL); jobID > 0 {
				logText, err := s.GitHub.JobLog(ctx, repo, jobID)
				if err != nil {
					if s.Log != nil {
						s.Log.Warn("fetch job log", "repo", repo, "check", run.Name, "job", jobID, "err", err)
					}
				} else {
					limit := min(maxCILogExcerptBytes, remainingLog)
					excerpt := tailExcerpt(audit.Redact(logText), limit)
					info.LogExcerpt = excerpt
					remainingLog -= len(excerpt)
					if remainingLog <= 0 {
						report.Truncated = true
					}
				}
			}
		}
		report.Checks = append(report.Checks, info)
	}
	return report, nil
}
