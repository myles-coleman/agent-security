package publish

import "github.com/myles-coleman/agent-security/services/agent-broker/internal/registry"

func servedRepo(repo string) bool {
	r, err := registry.Embedded()
	return err == nil && r.Served(repo)
}

func patchableRepo(repo string) bool {
	r, err := registry.Embedded()
	return err == nil && r.Patchable(repo)
}
