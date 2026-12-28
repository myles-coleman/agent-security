// Package limits holds the shared bundle and history limits used by the
// validator and publisher (spec 35, FR-24/FR-25).
package limits

const (
	// DefaultMaxBundleBytes is the aligned maximum for both agent-facing
	// bundles and full-history bundles. The validator, publisher, patch applier,
	// and verifier all read this value.
	DefaultMaxBundleBytes int64 = 64 << 20 // 64 MiB

	// DefaultCacheMaxBytes is the validator's global cache byte budget.
	DefaultCacheMaxBytes int64 = 128 << 20 // 128 MiB
)

// MaxBundleBytes is the process-wide aligned bundle/history maximum. Flags may
// raise it at startup from measured bundle sizes; requests never mutate it.
var MaxBundleBytes = DefaultMaxBundleBytes

// MaxHistoryBytes is kept as a distinct name for the history path, but stays
// aligned to MaxBundleBytes by default so the two limits cannot drift.
var MaxHistoryBytes = DefaultMaxBundleBytes
