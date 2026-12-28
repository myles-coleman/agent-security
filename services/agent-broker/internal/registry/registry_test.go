package registry

import (
	"reflect"
	"strings"
	"testing"
)

var wantRepos = []string{
	"ai-artifacts-vault",
	"game-panel",
	"game-proxies",
	"homelab-cluster",
	"homelab-terraform",
	"mexico-trip",
	"nixos",
}

func TestEmbeddedExactSet(t *testing.T) {
	r, err := Embedded()
	if err != nil {
		t.Fatalf("Embedded(): %v", err)
	}
	if got := r.Names(); !reflect.DeepEqual(got, wantRepos) {
		t.Fatalf("Names() = %v, want %v", got, wantRepos)
	}
	for _, name := range wantRepos {
		repo, ok := r.Lookup(name)
		if !ok {
			t.Errorf("repo %q missing", name)
			continue
		}
		if !repo.Served {
			t.Errorf("repo %q served = false, want true", name)
		}
		if !repo.Patchable {
			t.Errorf("repo %q patchable = false, want true", name)
		}
		if len(repo.Allow) == 0 || len(repo.Deny) == 0 {
			t.Errorf("repo %q must have allow and deny entries", name)
		}
		if strings.TrimSpace(repo.BlastRadius) == "" {
			t.Errorf("repo %q must have blast-radius text", name)
		}
	}
}

func TestAgentSecurityAndUnknownAbsent(t *testing.T) {
	r, err := Embedded()
	if err != nil {
		t.Fatalf("Embedded(): %v", err)
	}
	for _, name := range []string{"agent-security", "agent-broker", "", "dotfiles"} {
		if r.Served(name) || r.Patchable(name) {
			t.Errorf("repo %q must not be served or patchable", name)
		}
		if _, ok := r.Lookup(name); ok {
			t.Errorf("repo %q must not exist in registry", name)
		}
	}
}

func TestExplicitBooleanFieldsRequired(t *testing.T) {
	cases := []string{
		"default: deny\nrepos:\n  x:\n    patchable: true\n    allow: [\"a\"]\n    blast_radius: b\n",
		"default: deny\nrepos:\n  x:\n    served: true\n    allow: [\"a\"]\n    blast_radius: b\n",
		"default: deny\nrepos:\n  x:\n    served: true\n    patchable: true\n    allow: [\"a\"]\n",
	}
	for i, data := range cases {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("case %d: Parse accepted missing explicit field", i)
		}
	}
}

func TestBlastRadiusPerRepo(t *testing.T) {
	r, err := Embedded()
	if err != nil {
		t.Fatalf("Embedded(): %v", err)
	}
	checks := map[string]string{
		"nixos":              "deploy-rs",
		"homelab-cluster":    "ArgoCD reconciliation",
		"homelab-terraform":  "Terragrunt units",
		"ai-artifacts-vault": "vault-write",
		"game-panel":         "GHCR",
		"game-proxies":       "terragrunt run-all apply",
		"mexico-trip":        "arm64 image",
	}
	for repo, want := range checks {
		if got := r.BlastRadius(repo); !strings.Contains(got, want) {
			t.Errorf("BlastRadius(%q) = %q, want substring %q", repo, got, want)
		}
	}
}
