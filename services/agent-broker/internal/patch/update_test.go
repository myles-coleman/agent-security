package patch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type refStubHistory struct {
	tip  string
	data []byte
}

func (s refStubHistory) FetchHistory(context.Context, string) (string, []byte, error) {
	return s.tip, s.data, nil
}
func (s refStubHistory) FetchHistoryRef(context.Context, string, string) (string, []byte, error) {
	return s.tip, s.data, nil
}

// TestApplyUpdateFastForwardsExistingPR builds a PR head commit, submits a full
// replacement patch against main base, and verifies the resulting commit has the
// PR head as parent and a bundle that verifies against history+branch.
func TestApplyUpdateFastForwardsExistingPR(t *testing.T) {
	f := newFixture(t)
	ref := "agent/4a22ef3b-312b-4624-8e64-9a3060579091/test-slug"

	// Create the initial PR commit C1 on top of base.
	work := filepath.Join(t.TempDir(), "pr")
	git(t, filepath.Dir(work), "clone", "-q", f.src, work)
	git(t, work, "checkout", "-q", "-b", "pr-work", f.base)
	writeFile(t, filepath.Join(work, "docs/pr.txt"), "first pr change\n")
	git(t, work, "add", "-A")
	git(t, work, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "initial pr")
	c1 := strings.TrimSpace(git(t, work, "rev-parse", "HEAD"))

	// Put C1 under the agent ref in the fixture repo and make a history bundle
	// containing both main and the agent branch.
	git(t, f.src, "fetch", "-q", work, "pr-work:refs/heads/"+ref)
	histPath := filepath.Join(t.TempDir(), "history-ref.bundle")
	git(t, f.src, "bundle", "create", histPath, "HEAD", "refs/heads/"+ref)
	hist, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatal(err)
	}

	patchText := makePatch(t, f, func(repo string) {
		writeFile(t, filepath.Join(repo, "docs/pr.txt"), "updated pr change\n")
		writeFile(t, filepath.Join(repo, "docs/extra.txt"), "extra\n")
	})
	req := request(f, patchText)
	req.UpdateParent = c1

	app := newApplier(t, f)
	app.History = refStubHistory{tip: f.tip, data: hist}
	res, err := app.Apply(context.Background(), req)
	if err != nil {
		t.Fatalf("Apply update: %v", err)
	}
	if len(res.Bundle) == 0 {
		t.Fatal("empty update bundle")
	}

	// Verify the emitted commit in a clean repo that has main and the agent ref.
	verifyDir := filepath.Join(t.TempDir(), "verify")
	git(t, filepath.Dir(verifyDir), "init", "-q", verifyDir)
	git(t, verifyDir, "-c", "protocol.file.allow=always", "fetch", "-q", histPath, "HEAD")
	git(t, verifyDir, "-c", "protocol.file.allow=always", "fetch", "-q", histPath, "refs/heads/"+ref+":refs/agent/current")
	outPath := filepath.Join(t.TempDir(), "out.bundle")
	if err := os.WriteFile(outPath, res.Bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, verifyDir, "-c", "protocol.file.allow=always", "fetch", "-q", outPath, "refs/heads/"+ref+":refs/agent/update")
	parents := strings.Fields(strings.TrimSpace(git(t, verifyDir, "rev-list", "--parents", "-n", "1", "refs/agent/update")))
	if len(parents) != 2 || parents[1] != c1 {
		t.Fatalf("update commit %s parents = %v, want single parent %s", res.CommitSHA, parents, c1)
	}
	if got := strings.TrimSpace(git(t, verifyDir, "rev-parse", "refs/agent/update")); got != res.CommitSHA {
		t.Fatalf("bundled commit = %s, want %s", got, res.CommitSHA)
	}
	if got := strings.TrimSpace(git(t, verifyDir, "show", "refs/agent/update:docs/pr.txt")); got != "updated pr change" {
		t.Errorf("docs/pr.txt = %q", got)
	}
}
