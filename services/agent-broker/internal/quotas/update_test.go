package quotas

import (
	"context"
	"testing"
)

func TestCheckUpdateSkipsOpenPRCeiling(t *testing.T) {
	l := New(Limits{})
	l.OpenPRs = func(context.Context, string) (int, error) { return 100, nil }
	if err := l.CheckUpdate(testSandboxID, 10); err != nil {
		t.Fatalf("CheckUpdate = %v, want nil even with open PRs at ceiling", err)
	}
	if err := l.CheckUpdate(testSandboxID, 17<<20); err == nil {
		t.Fatal("CheckUpdate accepted an oversized bundle")
	}
}
