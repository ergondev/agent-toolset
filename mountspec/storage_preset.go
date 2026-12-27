package mountspec

import "slices"

// ErgonStorageFixedMounts are the canonical container mount roots owned by
// ergondev/agent-resource (writable XFS workspaces, ephemeral scratch, host
// cache mounts) and ergondev/agent-depot (shared caches, durable bucket-backed
// artefacts, build-cache relay sockets, and external drive/partition mounts via
// external-mounts-v1 / FileDeck). Both the generic agent-resource defaults
// (/cache, /artefacts) and the Ergon runtime paths (/var/cache/ergon,
// /var/lib/ergon/artefacts, /run/ergon/cache, /external) are reserved.
//
// Read-only OCI toolset layers, image volumes, and toolset-private CachePath
// entries (such as /var/cache/media-gpu) must never overlap these roots.
var ErgonStorageFixedMounts = []string{
	"/workspace",
	"/scratch",
	"/cache",
	"/artefacts",
	"/external",
	"/var/cache/ergon",
	"/var/lib/ergon/artefacts",
	"/run/ergon/cache",
}

// ErgonStorageReservedEnv are the canonical environment variable keys and
// trailing-wildcard prefix patterns owned by ergondev/agent-resource and
// ergondev/agent-depot for ephemeral scratch, shared caches, durable artefact
// mounts, and external drive/partition mounts (FileDeck / external-mounts-v1).
// Toolset layers and toolset env maps must not override these keys.
var ErgonStorageReservedEnv = []string{
	"AGENT_SCRATCH_DIR",
	"AGENT_SCRATCH_EPHEMERAL",
	"ERGON_SCRATCH_DIR",
	"ERGON_SCRATCH_EPHEMERAL",
	"ERGON_SCRATCH_QUOTA_BYTES",
	"ERGON_SCRATCH_RECLAIM_THRESHOLD_PCT",
	"ERGON_SCRATCH_SOFT_QUOTA_PCT",
	"ERGON_SCRATCH_TTL_SECONDS",
	"AGENT_DEPOT_URL",
	"AGENT_DEPOT_CACHE_URL",
	"AGENT_DEPOT_BUILD_CACHE_URL",
	"AGENT_DEPOT_ARTEFACTS_DIR",
	"AGENT_DEPOT_ARTEFACTS_URL",
	"AGENT_DEPOT_FILEDECK_URL",
	"FILEDECK_*",
	"AGENT_DEPOT_EXTERNAL_*",
}

// ApplyErgonStorageDefaults idempotently merges ErgonStorageFixedMounts into
// cat.FixedMounts and ErgonStorageReservedEnv into cat.ReservedEnv without
// duplicating existing entries. It is a no-op if cat is nil.
func ApplyErgonStorageDefaults(cat *Catalogue) {
	if cat == nil {
		return
	}
	for _, m := range ErgonStorageFixedMounts {
		if !slices.Contains(cat.FixedMounts, m) {
			cat.FixedMounts = append(cat.FixedMounts, m)
		}
	}
	for _, k := range ErgonStorageReservedEnv {
		if !slices.Contains(cat.ReservedEnv, k) {
			cat.ReservedEnv = append(cat.ReservedEnv, k)
		}
	}
}
