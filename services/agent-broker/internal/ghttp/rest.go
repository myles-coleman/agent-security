// Package ghttp: the REST client used by the publisher (spec 30, FR-39, FR-40).
//
// Every operation mints exactly one installation token, narrowed to one
// repository and one permission set, and never caches it. The client can list,
// find, create, close and delete branches; it deliberately has no method for
// merging, reviewing, tagging, marking ready for review, or dispatching a
// workflow.
package ghttp

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/myles-coleman/agent-security/services/agent-broker/internal/publish"
)

// REST implements publish.GitHub against the GitHub REST API.
type REST struct {
	Owner   string
	Tokens  *AppClient
	BaseURL string
	HTTP    *http.Client
	Log     *slog.Logger
}

var _ publish.GitHub = (*REST)(nil)

// ghPR mirrors the pull-request fields the broker uses.
type ghPR struct {
	Number int `json:"number"`
	Head   struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		SHA string `json:"sha"`
	} `json:"base"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	User    struct {
		Login string `json:"login"`
	} `json:"user"`
	CreatedAt time.Time `json:"created_at"`
	Draft     bool      `json:"draft"`
}

func (p ghPR) pullRequest() publish.PullRequest {
	// GitHub reports head.ref as the bare branch name (agent/<uid>/<slug>), not
	// the full ref. Normalize once here so every caller sees refs/heads/....
	return publish.PullRequest{
		Number:    p.Number,
		Head:      "refs/heads/" + strings.TrimPrefix(p.Head.Ref, "refs/heads/"),
		HeadSHA:   p.Head.SHA,
		BaseSHA:   p.Base.SHA,
		URL:       p.HTMLURL,
		State:     p.State,
		Author:    p.User.Login,
		CreatedAt: p.CreatedAt,
		Draft:     p.Draft,
	}
}

// ListOpenAgentPRs lists open pull requests and keeps only agent/* heads. It
// follows Link rel="next" so the quota count cannot be truncated by pagination.
func (r *REST) ListOpenAgentPRs(ctx context.Context, repo string) ([]publish.PullRequest, error) {
	token, err := r.token(ctx, repo, map[string]string{"pull_requests": "read"})
	if err != nil {
		return nil, err
	}

	endpoint := r.apiBase() + "/repos/" + url.PathEscape(r.Owner) + "/" + url.PathEscape(repo) +
		"/pulls?state=open&per_page=100"

	var out []publish.PullRequest
	for endpoint != "" {
		resp, err := r.do(ctx, http.MethodGet, endpoint, token, nil)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("ghttp: list pull requests returned status %d", resp.StatusCode)
		}
		var page []ghPR
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&page)
		next := nextLink(resp.Header.Get("Link"))
		resp.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("ghttp: decode pull requests: %w", decodeErr)
		}
		for _, pr := range page {
			pull := pr.pullRequest()
			if strings.HasPrefix(pull.Head, "refs/heads/agent/") {
				out = append(out, pull)
			}
		}
		endpoint = next
	}
	return out, nil
}

// FindOpenPRByHead returns the open agent PR for ref, or nil.
func (r *REST) FindOpenPRByHead(ctx context.Context, repo, ref string) (*publish.PullRequest, error) {
	prs, err := r.ListOpenAgentPRs(ctx, repo)
	if err != nil {
		return nil, err
	}
	for i := range prs {
		if prs[i].Head == ref {
			found := prs[i]
			return &found, nil
		}
	}
	return nil, nil
}

// CreateDraftPR opens a draft PR. Head is sent without the refs/heads/ prefix,
// as the REST API expects.
func (r *REST) CreateDraftPR(ctx context.Context, repo string, in publish.DraftPR) (publish.PullRequest, error) {
	token, err := r.token(ctx, repo, map[string]string{"pull_requests": "write"})
	if err != nil {
		return publish.PullRequest{}, err
	}

	payload := struct {
		Title string `json:"title"`
		Head  string `json:"head"`
		Base  string `json:"base"`
		Body  string `json:"body"`
		Draft bool   `json:"draft"`
	}{
		Title: in.Title,
		Head:  strings.TrimPrefix(in.Head, "refs/heads/"),
		Base:  in.Base,
		Body:  in.Body,
		Draft: true,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return publish.PullRequest{}, fmt.Errorf("ghttp: encode pull request: %w", err)
	}

	endpoint := r.apiBase() + "/repos/" + url.PathEscape(r.Owner) + "/" + url.PathEscape(repo) + "/pulls"
	resp, err := r.do(ctx, http.MethodPost, endpoint, token, raw)
	if err != nil {
		return publish.PullRequest{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return publish.PullRequest{}, fmt.Errorf("ghttp: create pull request returned status %d", resp.StatusCode)
	}

	var created ghPR
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&created); err != nil {
		return publish.PullRequest{}, fmt.Errorf("ghttp: decode created pull request: %w", err)
	}
	return created.pullRequest(), nil
}

// UpdateDraftPR refreshes the title/body of an existing agent PR. It never
// changes draft state, base, or merge metadata.
func (r *REST) UpdateDraftPR(ctx context.Context, repo string, number int, in publish.DraftPR) error {
	token, err := r.token(ctx, repo, map[string]string{"pull_requests": "write"})
	if err != nil {
		return err
	}
	payload := struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}{Title: in.Title, Body: in.Body}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("ghttp: encode pull request update: %w", err)
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d",
		r.apiBase(), url.PathEscape(r.Owner), url.PathEscape(repo), number)
	resp, err := r.do(ctx, http.MethodPatch, endpoint, token, raw)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("ghttp: update pull request returned status %d", resp.StatusCode)
	}
	return nil
}

// ClosePR closes a PR with exactly {"state":"closed"}.
func (r *REST) ClosePR(ctx context.Context, repo string, number int) error {
	token, err := r.token(ctx, repo, map[string]string{"pull_requests": "write"})
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d",
		r.apiBase(), url.PathEscape(r.Owner), url.PathEscape(repo), number)
	resp, err := r.do(ctx, http.MethodPatch, endpoint, token, []byte(`{"state":"closed"}`))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("ghttp: close pull request returned status %d", resp.StatusCode)
	}
	return nil
}

// DeleteBranch deletes exactly one ref under git/refs/heads. Slashes stay path
// separators; each segment is escaped separately.
func (r *REST) DeleteBranch(ctx context.Context, repo, ref string) error {
	branch, err := branchPath(ref)
	if err != nil {
		return err
	}
	token, err := r.token(ctx, repo, map[string]string{"contents": "write"})
	if err != nil {
		return err
	}
	endpoint := r.apiBase() + "/repos/" + url.PathEscape(r.Owner) + "/" + url.PathEscape(repo) +
		"/git/refs/heads/" + branch
	resp, err := r.do(ctx, http.MethodDelete, endpoint, token, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ghttp: delete branch returned status %d", resp.StatusCode)
	}
	return nil
}

// Login returns the App bot's login. Installation tokens are not authorised on
// GET /user, so the login is derived from the App slug: GitHub names App bots
// <slug>[bot].
func (r *REST) Login(ctx context.Context) (string, error) {
	if r.Tokens == nil {
		return "", fmt.Errorf("ghttp: app client is not configured")
	}
	slug, err := r.Tokens.AppSlug(ctx)
	if err != nil {
		return "", err
	}
	return slug + "[bot]", nil
}

func (r *REST) token(ctx context.Context, repo string, permissions map[string]string) (string, error) {
	if r.Tokens == nil {
		return "", fmt.Errorf("ghttp: app client is not configured")
	}
	tok, err := r.Tokens.TokenForRepo(ctx, r.Owner, repo, permissions)
	if err != nil {
		return "", err
	}
	return tok.Value, nil
}

func (r *REST) apiBase() string {
	if r.BaseURL != "" {
		return strings.TrimRight(r.BaseURL, "/")
	}
	return defaultAPIBase
}

func (r *REST) do(ctx context.Context, method, endpoint, token string, body []byte) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, fmt.Errorf("ghttp: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := r.HTTP
	if client == nil {
		client = &http.Client{Timeout: apiTimeout}
	}
	if r.Log != nil {
		// The URL and method are safe; the token never reaches a log line.
		r.Log.Debug("github request", "method", method, "url", endpoint)
	}
	return client.Do(req)
}

// ListCheckRuns returns check runs for a commit (checks:read token).
func (r *REST) ListCheckRuns(ctx context.Context, repo, headSHA string) ([]publish.CheckRun, error) {
	if headSHA == "" {
		return nil, fmt.Errorf("ghttp: head sha is empty")
	}
	token, err := r.token(ctx, repo, map[string]string{"checks": "read"})
	if err != nil {
		return nil, err
	}
	endpoint := r.apiBase() + "/repos/" + url.PathEscape(r.Owner) + "/" + url.PathEscape(repo) +
		"/commits/" + url.PathEscape(headSHA) + "/check-runs?per_page=100&filter=latest"
	var out []publish.CheckRun
	for page := 0; page < 5 && endpoint != ""; page++ {
		resp, err := r.do(ctx, http.MethodGet, endpoint, token, nil)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("ghttp: list check runs returned status %d", resp.StatusCode)
		}
		var decoded struct {
			CheckRuns []struct {
				ID         int64  `json:"id"`
				Name       string `json:"name"`
				Status     string `json:"status"`
				Conclusion string `json:"conclusion"`
				DetailsURL string `json:"details_url"`
				HTMLURL    string `json:"html_url"`
				Output     struct {
					Title            string `json:"title"`
					Summary          string `json:"summary"`
					AnnotationsCount int    `json:"annotations_count"`
				} `json:"output"`
			} `json:"check_runs"`
		}
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&decoded)
		next := nextLink(resp.Header.Get("Link"))
		resp.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("ghttp: decode check runs: %w", decodeErr)
		}
		for _, run := range decoded.CheckRuns {
			out = append(out, publish.CheckRun{
				ID:              run.ID,
				Name:            run.Name,
				Status:          run.Status,
				Conclusion:      run.Conclusion,
				DetailsURL:      run.DetailsURL,
				HTMLURL:         run.HTMLURL,
				AnnotationCount: run.Output.AnnotationsCount,
				OutputTitle:     run.Output.Title,
				OutputSummary:   run.Output.Summary,
			})
		}
		endpoint = next
	}
	return out, nil
}

// ListCheckAnnotations returns annotations for one check run (checks:read token).
func (r *REST) ListCheckAnnotations(ctx context.Context, repo string, checkRunID int64) ([]publish.CheckAnnotation, error) {
	token, err := r.token(ctx, repo, map[string]string{"checks": "read"})
	if err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/check-runs/%d/annotations?per_page=100",
		r.apiBase(), url.PathEscape(r.Owner), url.PathEscape(repo), checkRunID)
	resp, err := r.do(ctx, http.MethodGet, endpoint, token, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ghttp: list check annotations returned status %d", resp.StatusCode)
	}
	var raw []struct {
		Path            string `json:"path"`
		StartLine       int    `json:"start_line"`
		EndLine         int    `json:"end_line"`
		AnnotationLevel string `json:"annotation_level"`
		Title           string `json:"title"`
		Message         string `json:"message"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("ghttp: decode check annotations: %w", err)
	}
	out := make([]publish.CheckAnnotation, 0, len(raw))
	for _, a := range raw {
		out = append(out, publish.CheckAnnotation{
			Path:      a.Path,
			StartLine: a.StartLine,
			EndLine:   a.EndLine,
			Level:     a.AnnotationLevel,
			Title:     a.Title,
			Message:   a.Message,
		})
	}
	return out, nil
}

// JobLog downloads one Actions job log (actions:read token), unzipping the
// archive GitHub serves and bounding the returned text.
func (r *REST) JobLog(ctx context.Context, repo string, jobID int64) (string, error) {
	token, err := r.token(ctx, repo, map[string]string{"actions": "read"})
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/actions/jobs/%d/logs",
		r.apiBase(), url.PathEscape(r.Owner), url.PathEscape(repo), jobID)
	resp, err := r.do(ctx, http.MethodGet, endpoint, token, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ghttp: job log returned status %d", resp.StatusCode)
	}
	const maxRaw = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRaw+1))
	if err != nil {
		return "", fmt.Errorf("ghttp: read job log: %w", err)
	}
	if len(raw) > maxRaw {
		return "", fmt.Errorf("ghttp: job log exceeds %d bytes", maxRaw)
	}
	if len(raw) >= 4 && bytes.HasPrefix(raw, []byte("PK\x03\x04")) {
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return "", fmt.Errorf("ghttp: open job log zip: %w", err)
		}
		var out bytes.Buffer
		for _, file := range zr.File {
			if file.FileInfo().IsDir() {
				continue
			}
			rc, err := file.Open()
			if err != nil {
				return "", fmt.Errorf("ghttp: open job log entry: %w", err)
			}
			remaining := maxRaw - out.Len()
			if remaining <= 0 {
				rc.Close()
				break
			}
			_, copyErr := io.Copy(&out, io.LimitReader(rc, int64(remaining)))
			rc.Close()
			if copyErr != nil {
				return "", fmt.Errorf("ghttp: read job log entry: %w", copyErr)
			}
		}
		return out.String(), nil
	}
	return string(raw), nil
}

// nextLink extracts the rel="next" URL from an RFC 8288 Link header.
func nextLink(header string) string {
	for _, part := range strings.Split(header, ",") {
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		start := strings.Index(part, "<")
		end := strings.Index(part, ">")
		if start >= 0 && end > start {
			return part[start+1 : end]
		}
	}
	return ""
}

// branchPath strips refs/heads/ and escapes every remaining segment separately.
func branchPath(ref string) (string, error) {
	const prefix = "refs/heads/"
	if !strings.HasPrefix(ref, prefix) {
		return "", fmt.Errorf("ghttp: ref is not under refs/heads")
	}
	parts := strings.Split(strings.TrimPrefix(ref, prefix), "/")
	if len(parts) == 0 {
		return "", fmt.Errorf("ghttp: ref has no branch path")
	}
	escaped := make([]string, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", fmt.Errorf("ghttp: ref has an empty component")
		}
		escaped[i] = url.PathEscape(part)
	}
	return strings.Join(escaped, "/"), nil
}
