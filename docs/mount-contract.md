# Mount Contract Specification

The `mountspec` package and `toolset-mount` CLI define a consumer-agnostic declarative contract for attaching read-only OCI image-volume layers to toolsets and sessions.

## Concepts

- **Layer (`LayerSpec`)**: A single immutable, digest-pinned OCI image (`@sha256:<64 lowercase hex>`) mounted read-only at a normalised absolute `mountPath`. Layers can export relative `path` entries, fixed `env` variables, and selectable `default` variables. Both `env` and `default` values support `${LAYER}` substitution with the layer's `mountPath`.
- **Toolset (`ToolsetSpec`)**: A named combination of layers, `defaults` bindings (mapping an env key to the layer in the toolset that provides it), an optional `basePath`, optional `imageVolumes`, `imagePaths`, `cachePath`, `env`, and `gpu` mode (`""`, `"none"`, `"optional"`, or `"required"`).
- **Catalogue (`Catalogue`)**: The root document containing `layers`, `toolsets`, `fixedMounts`, `runtimeImagePaths`, `defaultBasePath`, `localBinMarker` (default `"/usr/local/bin"`), `reservedEnv`, `layerPrefix` (default `"layer-"`), and `volumePrefix` (default `"toolset-"`).

## Validation Rules

- **Layer names**: Lowercase RFC 1123 DNS label (`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`), maximum 55 characters (`LayerNameMax`).
- **Toolset names**: `^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`, maximum 63 characters (`ToolsetNameMax`).
- **Image volume names**: Lowercase DNS label where `len(volumePrefix + name) <= 63`.
- **References**: Layer references must include a repository name and end with `@sha256:<64 lowercase hex>`.
- **Paths**:
  - `mountPath`, `cachePath`, `fixedMounts`, `runtimeImagePaths`, `imagePaths`, and `localBinMarker` must be normalised absolute paths without `:`, `..`, NUL, or trailing slashes, and must not be `/`.
  - Layer `path` entries must be normalised relative paths without `:`, `..`, NUL, or leading `/`, and must not be `.`.
  - Overlap checks treat identical paths and ancestor/descendant pairs (such as `/opt/foo` and `/opt/foo/bar`) as overlapping. Sibling prefixes (such as `/opt/foo` and `/opt/foobar`) do not overlap.
- **Environment variables**:
  - Keys must match `^[A-Za-z_][A-Za-z0-9_]*$`.
  - Reserved keys and trailing-wildcard prefix patterns (such as `FILEDECK_*`) listed in `reservedEnv` cannot be set by layers, defaults, or toolsets.
  - A layer cannot define the same key in both `env` and `default`.
  - Two layers attached together cannot own the same `env` key.
  - A toolset `defaults` entry must name a layer present in the resolved layer list that offers that key in `default`, and must not clash with any layer `env` key.
- **Session layers (`ResolveSessionLayers`)**:
  - Deduplicates requested layer names while preserving order.
  - Rejects extra layers whose `mountPath` overlaps `runtimeImagePaths`, toolset `imagePaths`, or any directory in the effective base `PATH`.

## Deterministic `PATH` Precedence

`ComposeLayers` builds `PATH` in the following order:

1. Toolset layer `path` entries (joined with each layer's `mountPath`), in toolset list order.
2. Effective base `PATH` entries up to and including `localBinMarker` (if present; otherwise none).
3. Session extra layer `path` entries (joined with each layer's `mountPath`), in requested order.
4. Remaining effective base `PATH` entries (or all of them if `localBinMarker` is absent).

## Kubernetes OCI `image` Volume Mapping

Each resolved layer produces:

```json
{
  "volumes": [
    {
      "name": "layer-cli",
      "image": {
        "reference": "ghcr.io/example/layer-cli:1.0.0@sha256:0123...",
        "pullPolicy": "IfNotPresent"
      }
    }
  ],
  "volumeMounts": [
    {
      "name": "layer-cli",
      "mountPath": "/opt/cli",
      "readOnly": true
    }
  ]
}
```

The `agentLayers` summary lists every mounted layer in order as `<name>@<tag>` when the reference has a tag, or `<name>@sha256-<first 12 hex chars>` (19 characters total for the tag portion) when untagged.

## Example Catalogue

```json
{
  "layers": {
    "cli": {
      "reference": "ghcr.io/example/layer-cli:1.0.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "mountPath": "/opt/cli",
      "path": ["bin"],
      "env": {
        "CLI_HOME": "${LAYER}"
      },
      "default": {
        "TOOL_CONFIG": "${LAYER}/etc/default.conf"
      }
    }
  },
  "toolsets": {
    "base": {
      "layers": ["cli"],
      "defaults": {
        "TOOL_CONFIG": "cli"
      },
      "basePath": "/usr/local/bin:/usr/bin:/bin",
      "gpu": "none"
    }
  },
  "fixedMounts": ["/etc", "/var/run"],
  "runtimeImagePaths": ["/usr/share"],
  "reservedEnv": ["PATH", "HOME"]
}
```

## Automated CI/CD Baking Handoff

Automated baking pipelines can capture a deterministic build summary from `layer` and `append` and atomically record the resulting digest-pinned reference in `catalogue.json`.

### Machine-readable build output (`-json`)

Pass `-json` to `layer` or `append`. Human-readable progress logs are sent to `stderr`, and `stdout` receives only a valid JSON object:

```json
{
  "schema_version": 1,
  "command": "layer",
  "target_ref": "ghcr.io/example/layer-cli:1.0.0",
  "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "pinned_ref": "ghcr.io/example/layer-cli@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "platform": "linux/amd64",
  "layer_count": 1,
  "total_bytes": 1048576
}
```

### Atomic catalogue update (`toolset-mount upsert`)

Use `toolset-mount upsert` to insert or update a toolset entry, validate the full catalogue, and write deterministic JSON (sorted keys with a single trailing newline) atomically via a temporary file rename:

```sh
pinned_ref=$(agent-toolset layer -spec layer.yaml -work "$WORK" -json | jq -r '.pinned_ref')

toolset-mount upsert \
  -catalogue catalogue.json \
  -toolset my-toolset \
  -reference "$pinned_ref" \
  -mount-path /opt/my-toolset
```

You can also pass a full `ToolsetSpec` JSON document via `-entry entry.json`, and write to a separate destination with `-out <path>`. References supplied via `-reference` must be digest-pinned (`@sha256:<64 lowercase hex>`).

## Unified Storage, Shared Cache, and Artefact Alignment

`mountspec` manages **strictly read-only**, digest-pinned OCI image-volume layers. Writable workspaces, ephemeral scratch, node/cluster shared caches, and bucket-backed artefacts are owned by sibling runtime layers (`ergondev/agent-resource` and `ergondev/agent-depot`).

To guarantee zero overlap between read-only OCI toolset layers and unified storage mounts, call `mountspec.ApplyErgonStorageDefaults(cat)` (or declare the same entries directly in `catalogue.json`):

- **Canonical `fixedMounts`** (`mountspec.ErgonStorageFixedMounts`):
  - `/workspace` — writable workspace mount
  - `/scratch` — writable ephemeral scratch mount (volatile)
  - `/cache` and `/var/cache/ergon` — node-shared / cluster-shared build and package caches
  - `/artefacts` and `/var/lib/ergon/artefacts` — durable bucket-backed artefacts
  - `/external` — external drives and partitions (`/external/{mount_id}`, `external-mounts-v1` / FileDeck)
  - `/run/ergon/cache` — host build-cache relay sockets (also protected by built-in `/run`)
- **Canonical `reservedEnv`** (`mountspec.ErgonStorageReservedEnv`):
  - `AGENT_SCRATCH_DIR`, `AGENT_SCRATCH_EPHEMERAL`
  - `ERGON_SCRATCH_DIR`, `ERGON_SCRATCH_EPHEMERAL`, `ERGON_SCRATCH_QUOTA_BYTES`, `ERGON_SCRATCH_RECLAIM_THRESHOLD_PCT`, `ERGON_SCRATCH_SOFT_QUOTA_PCT`, `ERGON_SCRATCH_TTL_SECONDS`
  - `AGENT_DEPOT_URL`, `AGENT_DEPOT_CACHE_URL`, `AGENT_DEPOT_BUILD_CACHE_URL`, `AGENT_DEPOT_ARTEFACTS_DIR`, `AGENT_DEPOT_ARTEFACTS_URL`, `AGENT_DEPOT_FILEDECK_URL`
  - `FILEDECK_*`, `AGENT_DEPOT_EXTERNAL_*`
- **`ToolsetSpec.CachePath`**: remains a single toolset-scoped writable cache path (for example `/var/cache/media-gpu`) that does not overlap `/cache`, `/var/cache/ergon`, or other fixed mounts.
