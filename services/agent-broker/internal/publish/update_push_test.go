package publish

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/myles-coleman/agent-security/services/agent-broker/internal/commitmeta"
	"github.com/myles-coleman/agent-security/services/agent-broker/internal/rules"
)

func TestGitPusherPushUpdateFastForward(t *testing.T) {
	f := newMainFixture(t)
	fx := newAgentFixture(t, f, defaultAgentOpts(t))
	root, remote := newBareRemote(t, f)
	tokens := &pushTokens{}
	p := newPushPusher(t, root, tokens)

	if err := p.Push(context.Background(), "nixos", fx.ref, fx.commit, fx.bundle); err != nil {
		t.Fatalf("initial Push: %v", err)
	}

	// Build a second commit on top of the pushed PR head.
	work := filepath.Join(t.TempDir(), "work")
	mustGit(t, filepath.Dir(work), "clone", "-q", remote, work)
	mustGit(t, work, "checkout", "-q", fx.ref)
	writeTestFile(t, filepath.Join(work, "docs", "a.txt"), "v2\n")
	mustGit(t, work, "add", "-A")
	trailer, err := commitmeta.Encode(commitmeta.Metadata{Repo: "nixos", Ref: fx.ref, Title: "update", Body: "why"})
	if err != nil {
		t.Fatal(err)
	}
	mustGit(t, work, "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
		"commit", "-q", "-m", "test: update\n\n"+trailer)
	c2 := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))
	mustGit(t, work, "update-ref", "refs/heads/"+fx.ref, c2)
	outPath := filepath.Join(t.TempDir(), "update.bundle")
	mustGit(t, work, "bundle", "create", outPath, "refs/heads/"+fx.ref, "HEAD", "^"+fx.commit)
	bundle, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := p.PushUpdate(context.Background(), "nixos", fx.ref, fx.commit, c2, bundle); err != nil {
		t.Fatalf("PushUpdate: %v", err)
	}
	if got := strings.TrimSpace(mustGit(t, filepath.Dir(remote), "--git-dir", remote, "rev-parse", "refs/heads/"+fx.ref)); got != c2 {
		t.Errorf("remote ref = %s, want %s", got, c2)
	}
	if tokens.calls != 2 || tokens.perms["contents"] != "write" {
		t.Errorf("token calls=%d perms=%v", tokens.calls, tokens.perms)
	}

	// Reusing the old expected head must fail without moving the branch.
	err = p.PushUpdate(context.Background(), "nixos", fx.ref, fx.commit, c2, bundle)
	wantRejection(t, err, rules.StaleBase)
	if got := strings.TrimSpace(mustGit(t, filepath.Dir(remote), "--git-dir", remote, "rev-parse", "refs/heads/"+fx.ref)); got != c2 {
		t.Errorf("remote ref after stale update = %s, want %s", got, c2)
	}
}
