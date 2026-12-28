// Package policyfs embeds the canonical repository registry and allowlist into the broker images.
//
// The same file is served at GET /v1/policy and read by the manual collector, so
// there is exactly one registry/policy in the system (FR-14..FR-17).
package policyfs

import _ "embed"

// YAML is the contents of policy/repos.yaml.
//
//go:embed repos.yaml
var YAML []byte
