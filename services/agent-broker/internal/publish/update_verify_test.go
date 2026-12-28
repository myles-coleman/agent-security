package publish

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/myles-coleman/agent-security/services/agent-broker/internal/canon"
	"github.com/myles-coleman/agent-security/services/agent-broker/internal/commitmeta"
	"github.com/myles-coleman/agent-security/services/agent-broker/internal/rules"
)

type refHistoryStub struct {
	tip     string
	history []byte
	calls   int
}

func (h *refHistoryStub) FetchHistory(context.Context, string) (string, []byte, error) {
	return h.tip, h.history, nil
}
func (h *refHistoryStub) FetchHistoryRef(context.Context, string, string) (string, []byte, error) {
	h.calls++
	return h.tip, h.history, nil
}

// TestVerifyUpdateFastForward verifies the publisher's re-derivation for a
// follow-up commit whose parent is the current agent branch head rather than main.
func TestVerifyUpdateFastForward(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not available")
	}
	f := newMainFixture(t)
	fx := newAgentFixture(t, f, defaultAgentOpts(t))

	// Put the first agent commit under its ref in the source repo and build a
	// history bundle containing main + that branch.
	bundlePath := filepath.Join(t.TempDir(), "first.bundle")
	if err := os.WriteFile(bundlePath, fx.bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	mustGit(t, f.src, "-c", "protocol.file.allow=always", "fetch", "-q", bundlePath,
		"refs/heads/"+fx.ref+":refs/heads/"+fx.ref)
	histPath := filepath.Join(t.TempDir(), "history-ref.bundle")
	mustGit(t, f.src, "bundle", "create", histPath, "HEAD", "refs/heads/"+fx.ref)
	hist, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatal(err)
	}

	// Build a second commit on top of fx.commit.
	work := filepath.Join(t.TempDir(), "work")
	mustGit(t, filepath.Dir(work), "clone", "-q", f.src, work)
	mustGit(t, work, "checkout", "-q", "--detach", fx.commit)
	writeTestFile(t, filepath.Join(work, "docs", "a.txt"), "updated\n")
	mustGit(t, work, "add", "-A")
	meta := commitmeta.Metadata{Repo: "nixos", Ref: fx.ref, Title: "update", Body: "why"}
	trailer, err := commitmeta.Encode(meta)
	if err != nil {
		t.Fatal(err)
	}
	mustGit(t, work, "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
		"commit", "-q", "-m", "test: update\n\n"+trailer)
	c2 := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))
	tree := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD^{tree}"))
	mustGit(t, work, "update-ref", "refs/heads/"+fx.ref, c2)
	outPath := filepath.Join(t.TempDir(), "update.bundle")
	mustGit(t, work, "bundle", "create", outPath, "refs/heads/"+fx.ref, "HEAD", "^"+fx.commit)
	outBundle, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := canon.Hash("nixos", fx.ref, c2, tree, meta.Title, meta.Body)
	if err != nil {
		t.Fatal(err)
	}

	h := &refHistoryStub{tip: f.tip, history: hist}
	v := &GitVerifier{GitBin: gitBin, WorkDir: t.TempDir(), History: h}
	got, err := v.Verify(context.Background(), PublishRequest{
		Repo:          "nixos",
		Bundle:        outBundle,
		BundleSHA256:  canon.BundleSHA256(outBundle),
		CanonicalHash: hash,
		Update:        true,
		Ref:           fx.ref,
	})
	if err != nil {
		t.Fatalf("Verify update: %v", err)
	}
	if h.calls != 1 {
		t.Errorf("FetchHistoryRef calls = %d, want 1", h.calls)
	}
	if got.BaseCommit != fx.commit || got.CommitSHA != c2 || got.TreeSHA != tree {
		t.Errorf("Verified = %+v, want parent=%s commit=%s tree=%s", got, fx.commit, c2, tree)
	}
	foundA := false
	for _, f := range got.Files {
		if f.Path == "docs/a.txt" {
			foundA = true
		}
	}
	if !foundA {
		t.Errorf("Files = %+v, want full PR diff including docs/a.txt", got.Files)
	}

	// A non-fast-forward update (parent main base instead of PR head) is rejected.
	nf := newAgentFixture(t, f, agentOpts{
		Meta:        commitmeta.Metadata{Repo: "nixos", Ref: fx.ref, Title: "nope", Body: "nope"},
		IncludeMeta: true,
		Mutate: func(repo string) {
			writeTestFile(t, filepath.Join(repo, "docs", "a.txt"), "not based on pr\n")
		},
		Message: "test: non-ff",
	})
	req := nf.request("nixos")
	req.Update = true
	req.Ref = fx.ref
	_, err = v.Verify(context.Background(), req)
	wantRejection(t, err, rules.StaleBase)
}
