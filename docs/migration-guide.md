# Migration Guide: Legacy `data-images` to `ergondev/agent-toolset`

This guide maps legacy `data-images` builders, shell wrappers, and bespoke mount scripts to `ergondev/agent-toolset` (`v0.2.0` and later).

## Side-by-Side Command Mapping

| Legacy `data-images` / Script | `ergondev/agent-toolset` Equivalent | Notes |
| --- | --- | --- |
| `data-images -root DIR -manifest FILE -ref REF [-label K=V] [-dry-run] [-level N] [-jobs N]` | `data-images -root DIR -manifest FILE -ref REF [-label K=V] [-dry-run] [-level N] [-jobs N]` | Identical flags and manifest directives (`exclude`, `exclude-path`, `include`, `allow`, `layer`, relative path prefixes, `.`). |
| `data-images layer -spec FILE [-work DIR] [-dry-run [-check] [-out FILE]] [-registry HOST] [-insecure] [-verify-remote]` | Same command | Default `-registry` is now `ghcr.io`. Manifest annotation key changed to `dev.ergondev.layer.yaml`. |
| `data-images layer-check -spec FILE -tar FILE [-work DIR]` | Same command | Unpacks tar into a temporary folder under `-work` or `$WORK` and runs the `check` command. |
| `data-images layer-info -spec FILE` | Same command | Prints `name=`, `version=`, `mountPath=`, and `scan=` from the parsed `layer.yaml`. |
| `data-images append -spec FILE [-list FILE] [-registry HOST] [-insecure] [-dry-run]` | Same command | Required artefact layer annotations changed to `dev.ergondev.layer.{diffid,files,bytes,list-sha256}`. |
| `tree-manifest.py <root> <out> [--depth N] [--split PATH]... [--exclude GLOB]...` | `scripts/tree-manifest.py` | Identical behaviour. Always excludes `.ready`, `.lock`, `.blobs`, `.key`, and `.progress`. |
| `push-data-image tree <dir> <repo> <tag> [tree-manifest flags]` | `scripts/push-data-image [--registry HOST] tree <dir> <repo> <tag> [tree-manifest flags]` | Pass the registry via `--registry HOST`, `OCI_REGISTRY`, or `REGISTRY`. |
| `push-data-image layer <layer.yaml>` | `scripts/push-data-image [--registry HOST] layer <layer.yaml> [layer flags...]` | Forwards extra flags such as `-out FILE`, `-check`, `-insecure`, and `-verify-remote` to `data-images layer`. |
| Consumer-specific wrapper subcommands and bespoke manifest generators | Custom manifest file + `data-images -root ... -manifest ...` | Keep domain-specific allow-lists and layer layouts in the consuming repository. |
| Bespoke mount/env composition scripts | `github.com/ergondev/agent-toolset/mountspec` or `cmd/toolset-mount` | Declarative JSON catalogue validation and deterministic Kubernetes OCI `image` volume composition. |

## Parity and Breaking Differences

1. **OCI annotation namespace**
   - `layer` writes `dev.ergondev.layer.yaml` to the manifest.
   - `append` verifies these annotations on the artefact layer:
     - `dev.ergondev.layer.diffid`
     - `dev.ergondev.layer.files`
     - `dev.ergondev.layer.bytes`
     - `dev.ergondev.layer.list-sha256`
   - Legacy artefact layers published with a previous vendor annotation prefix will fail `append` checks. Rebuild them with `ergondev/agent-toolset` or re-publish with the `dev.ergondev.layer.*` annotations.

2. **Registry defaults and credentials**
   - `data-images layer` defaults `-registry` to `ghcr.io` when omitted.
   - `scripts/push-data-image` reads `OCI_REGISTRY` (or `REGISTRY`) unless `--registry HOST` is set.
   - Pass credentials directly via `REGISTRY_USER` and `REGISTRY_PASSWORD` (or Docker credential config / anonymous access). The wrapper no longer parses host-specific secret files or legacy `REGISTRY_PUSH_*` variables.

3. **Resource limiting**
   - `scripts/push-data-image` uses `nice -n 15` and `ionice -c3` when available instead of `systemd-run`. If your host requires cgroup memory limits, wrap the `scripts/push-data-image` call in your own `systemd-run` scope or container resource limits.

4. **Parallelism**
   - `scripts/push-data-image tree` defaults `JOBS=2` (override with the `JOBS` environment variable). `data-images` itself defaults `-jobs 3`.

5. **Dry-run forwarding**
   - `DRY_RUN=1 scripts/push-data-image layer spec.yaml -out out.tar` now forwards extra flags (including `-out`, `-check`, `-insecure`, and `-verify-remote`) to `data-images layer`.

## Migrating to `catalogue-v1.schema.json`

Replace ad-hoc shell/Python mount lists with a declarative catalogue validated against [schemas/catalogue-v1.schema.json](../schemas/catalogue-v1.schema.json) (JSON Schema Draft 2020-12).

### Key Requirements

- **Digest pinning**: Every `layers.<name>.reference` must include a repository and end with `@sha256:<64 lowercase hex>`. Unpinned tags are rejected.
- **Volume naming**:
  - Layer names: lowercase RFC 1123 DNS label, maximum 55 characters (`LayerNameMax`).
  - With default `layerPrefix` (`"layer-"`), full volume names stay within Kubernetes' 63-character limit.
  - Toolset `imageVolumes` names are checked with `volumePrefix` (default `"toolset-"`).
- **Normalised paths**:
  - `mountPath`, `cachePath`, `fixedMounts`, `runtimeImagePaths`, `imagePaths`, and `localBinMarker` must be absolute, normalised paths without `:`, `..`, NUL, control characters, or trailing slashes, and must not be `/`.
  - Layer `path` entries must be relative, normalised paths without `:`, `..`, NUL, or leading `/`, and must not be `.`.
- **Protected mount paths (built-in hardening)**:
  - `mountspec` always rejects overlaps with `/proc`, `/sys`, `/dev`, `/etc`, `/run`, and `/var/run` (`BuiltInProtectedMounts`), even if `fixedMounts` is empty.
  - Overlap checks treat exact matches and ancestor/descendant paths as conflicts. Sibling prefixes (such as `/opt/foo` and `/opt/foobar`) are allowed.
- **Reserved environment variables (built-in hardening)**:
  - `mountspec` always reserves `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, and `LD_AUDIT` (`BuiltInReservedEnv`), even if `reservedEnv` is empty.
  - Add consumer-specific protected keys (for example `HOME` or runtime tokens) to `reservedEnv`.
- **Strict JSON decoding**:
  - `toolset-mount` rejects unknown fields, non-object top-level JSON, trailing data, and catalogue files larger than 10 MiB (`MaxCatalogueBytes`).

### Environment and Mount Override Patterns

- **Fixed layer environment (`env`)**: Owned exclusively by that layer. Two layers attached to the same toolset/session cannot own the same key. Supports `${LAYER}` expansion to `mountPath`.
- **Selectable defaults (`default` + `defaults`)**: Offer alternative providers for the same key (for example a default SDK or config path) in each layer's `default` map. Select the active provider in the toolset's `defaults` map (`"TOOL_CONFIG": "provider-layer"`).
- **Toolset-level `env`**: Sets extra environment variables that do not conflict with `reservedEnv`, layer `env`, or `defaults`.
- **Deterministic `PATH` order**:
  1. Toolset layer `path` entries (joined with `mountPath`).
  2. Effective `basePath` entries up to and including `localBinMarker` (default `/usr/local/bin`).
  3. Session extra layer `path` entries (from `-layer` / `ResolveSessionLayers`).
  4. Remaining `basePath` entries (or all entries if `localBinMarker` is absent).
- **Custom prefixes and markers**: Override `layerPrefix`, `volumePrefix`, and `localBinMarker` at the catalogue root when integrating with an existing pod controller.

## CI/CD Consumption Guide

### 1. Import the Go module

```sh
go get github.com/ergondev/agent-toolset@v0.2.0
```

```go
import "github.com/ergondev/agent-toolset/mountspec"
```

Call `mountspec.ValidateCatalogue(cat)` in CI checks and `mountspec.ResolveSessionLayers` + `mountspec.ComposeLayers` in pod or container renderers.

### 2. Install CLIs pinned to a release tag

```sh
go install github.com/ergondev/agent-toolset@v0.2.0
go install github.com/ergondev/agent-toolset/cmd/toolset-mount@v0.2.0
```

### 3. Deterministic verification in CI

Validate your catalogue and confirm composed output stays deterministic:

```sh
toolset-mount validate -catalogue ./catalogue.json
toolset-mount compose -catalogue ./catalogue.json -toolset base -layer extra
```

Verify layer specs without pushing to a registry:

```sh
WORK=./work agent-toolset layer -spec ./layers/example/layer.yaml -dry-run -check
```

Add `-verify-remote` with `-dry-run` to fail if the target tag already exists in the registry with a different digest.

Verify tree manifests and layer counts before publishing:

```sh
DRY_RUN=1 WORK=./work scripts/push-data-image tree ./assets my-data-image 1.0.0 --depth 1
```
