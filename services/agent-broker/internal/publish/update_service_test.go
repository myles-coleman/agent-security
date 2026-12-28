package publish

import (
	"context"
	"testing"

	"github.com/myles-coleman/agent-security/services/agent-broker/internal/rules"
)

func TestPublishUpdateFastForwardsExistingPR(t *testing.T) {
	verified := sampleVerified("nixos")
	gh := &fakeGitHub{findPR: &PullRequest{
		Number: 12, Head: "refs/heads/" + verified.Ref, HeadSHA: verified.BaseCommit,
		URL: "https://github.com/myles-coleman/nixos/pull/12", Draft: true,
	}}
	pusher := &fakePusher{}
	svc := newTestService(&fakeVerifier{result: verified}, gh, pusher, allowAllQuotas(nil))

	res, err := svc.Publish(context.Background(), PublishRequest{
		Repo: "nixos", Bundle: []byte("bundle"), Update: true, Ref: verified.Ref,
	})
	if err != nil {
		t.Fatalf("Publish update: %v", err)
	}
	if pusher.updateCalls != 1 || pusher.expectedHead != verified.BaseCommit || pusher.commitSHA != verified.CommitSHA {
		t.Errorf("PushUpdate calls=%d expected=%q commit=%q", pusher.updateCalls, pusher.expectedHead, pusher.commitSHA)
	}
	if gh.createInput.Title != "" {
		t.Errorf("update created a new PR: %+v", gh.createInput)
	}
	if gh.updateCalls != 1 || gh.updateNumber != 12 {
		t.Errorf("UpdateDraftPR calls=%d number=%d", gh.updateCalls, gh.updateNumber)
	}
	if res.Number != 12 || res.URL != "https://github.com/myles-coleman/nixos/pull/12" {
		t.Errorf("result = %+v", res)
	}
}

func TestPublishUpdateMissingPRRejected(t *testing.T) {
	verified := sampleVerified("nixos")
	gh := &fakeGitHub{}
	pusher := &fakePusher{}
	svc := newTestService(&fakeVerifier{result: verified}, gh, pusher, allowAllQuotas(nil))
	_, err := svc.Publish(context.Background(), PublishRequest{Repo: "nixos", Bundle: []byte("bundle"), Update: true, Ref: verified.Ref})
	wantRejection(t, err, rules.PRNotFound)
	if pusher.calls != 0 {
		t.Errorf("push calls = %d, want 0", pusher.calls)
	}
}

func TestPublishUpdateStaleHeadRejected(t *testing.T) {
	verified := sampleVerified("nixos")
	gh := &fakeGitHub{findPR: &PullRequest{Number: 12, Head: "refs/heads/" + verified.Ref, HeadSHA: "other", Draft: true}}
	pusher := &fakePusher{}
	svc := newTestService(&fakeVerifier{result: verified}, gh, pusher, allowAllQuotas(nil))
	_, err := svc.Publish(context.Background(), PublishRequest{Repo: "nixos", Bundle: []byte("bundle"), Update: true, Ref: verified.Ref})
	wantRejection(t, err, rules.StaleBase)
	if pusher.calls != 0 {
		t.Errorf("push calls = %d, want 0", pusher.calls)
	}
}
