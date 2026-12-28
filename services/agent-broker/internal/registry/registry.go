// Package registry parses the embedded seven-repository registry (spec 35,
// FR-14..FR-20). The registry is the single source of truth for served and
// patchable repositories, path-policy globs, and PR blast-radius text.
package registry

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	policyfs "github.com/myles-coleman/agent-security/services/agent-broker/policy"
)

// Repo is one registry entry.
type Repo struct {
	Name        string
	Served      bool
	Patchable   bool
	Allow       []string
	Deny        []string
	BlastRadius string
}

// Registry is the validated set of repository entries.
type Registry struct {
	repos map[string]Repo
}

type rawRepo struct {
	Served      *bool    `yaml:"served"`
	Patchable   *bool    `yaml:"patchable"`
	Allow       []string `yaml:"allow"`
	Deny        []string `yaml:"deny"`
	BlastRadius string   `yaml:"blast_radius"`
}

type rawRegistry struct {
	Version string             `yaml:"version"`
	Default string             `yaml:"default"`
	Repos   map[string]rawRepo `yaml:"repos"`
}

// Parse validates and returns a Registry from YAML bytes.
func Parse(data []byte) (*Registry, error) {
	var raw rawRegistry
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("registry: decode: %w", err)
	}
	if raw.Default != "deny" {
		return nil, fmt.Errorf("registry: default must be deny, got %q", raw.Default)
	}
	if len(raw.Repos) == 0 {
		return nil, fmt.Errorf("registry: no repositories declared")
	}

	r := &Registry{repos: make(map[string]Repo, len(raw.Repos))}
	for name, entry := range raw.Repos {
		if strings.TrimSpace(name) == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
			return nil, fmt.Errorf("registry: invalid repository name %q", name)
		}
		if entry.Served == nil {
			return nil, fmt.Errorf("registry: repo %q missing explicit served field", name)
		}
		if entry.Patchable == nil {
			return nil, fmt.Errorf("registry: repo %q missing explicit patchable field", name)
		}
		if len(entry.Allow) == 0 {
			return nil, fmt.Errorf("registry: repo %q has no allow list", name)
		}
		if strings.TrimSpace(entry.BlastRadius) == "" {
			return nil, fmt.Errorf("registry: repo %q has no blast_radius text", name)
		}
		r.repos[name] = Repo{
			Name:        name,
			Served:      *entry.Served,
			Patchable:   *entry.Patchable,
			Allow:       append([]string(nil), entry.Allow...),
			Deny:        append([]string(nil), entry.Deny...),
			BlastRadius: strings.Join(strings.Fields(entry.BlastRadius), " "),
		}
	}
	return r, nil
}

var embedded = sync.OnceValues(func() (*Registry, error) {
	return Parse(policyfs.YAML)
})

// Embedded parses the compiled-in registry once.
func Embedded() (*Registry, error) {
	return embedded()
}

// Lookup returns the entry for name.
func (r *Registry) Lookup(name string) (Repo, bool) {
	if r == nil {
		return Repo{}, false
	}
	repo, ok := r.repos[name]
	return repo, ok
}

// Served reports whether name is served to the sandbox bundle endpoint.
func (r *Registry) Served(name string) bool {
	repo, ok := r.Lookup(name)
	return ok && repo.Served
}

// Patchable reports whether name accepts patch submissions.
func (r *Registry) Patchable(name string) bool {
	repo, ok := r.Lookup(name)
	return ok && repo.Patchable
}

// BlastRadius returns the PR-body blast-radius text for name, or a safe default.
func (r *Registry) BlastRadius(name string) string {
	repo, ok := r.Lookup(name)
	if !ok || repo.BlastRadius == "" {
		return "merging applies the change to the served repository; review the changed paths above."
	}
	return repo.BlastRadius
}

// Names returns all declared repository names in sorted order.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	names := make([]string, 0, len(r.repos))
	for name := range r.repos {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Entries returns all entries sorted by name.
func (r *Registry) Entries() []Repo {
	names := r.Names()
	out := make([]Repo, 0, len(names))
	for _, name := range names {
		out = append(out, r.repos[name])
	}
	return out
}
