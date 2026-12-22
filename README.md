<p align="center">
  <img src="favicon.svg" alt="agent-toolset logo" width="72" height="72">
</p>

# agent-toolset

Layered `FROM scratch` OCI data and software image builder. It packages large directory trees and pinned upstream archives into deterministic OCI layers without Docker or BuildKit, and appends delta layers by digest using registry blob mounts.

## Components

- **Go CLI (`main.go`, `layer.go`, `append.go`)**:
  - Default mode: build and push a multi-layer `FROM scratch` OCI image from a manifest file and root directory.
  - `layer` subcommand: download a source archive from a `layer.yaml` spec, verify its SHA-256 checksum, and push `layer-<name>:<version>` without overwriting existing tags.
  - `append` subcommand: verify a published OCI artefact layer against pinned metadata and mount its blob onto a base image digest to publish a new tag.
- **`scripts/tree-manifest.py`**: generate a deterministic manifest splitting a directory tree into layers (default depth 1) with optional `--split` and `--exclude` rules.
- **`scripts/push-data-image`**: shell wrapper to build the Go binary and run `tree` or `layer` pushes with `--registry` / `OCI_REGISTRY` and `DRY_RUN=1` support.

## Usage

### Build from source

```sh
go build -o data-images .
```

### Push a directory tree as layers

```sh
WORK=/path/to/work OCI_REGISTRY=ghcr.io/example \
  scripts/push-data-image tree ./assets data-image 1.0.0 --depth 1
```

Preview layers without pushing:

```sh
DRY_RUN=1 WORK=/path/to/work \
  scripts/push-data-image tree ./assets data-image 1.0.0
```

### Build and push a pinned layer spec

```sh
./data-images layer -spec ./layers/example/layer.yaml -work /path/to/work -registry ghcr.io/example
```

Use `-dry-run` to stream from the staged tree and print its digest without pushing; add `-out FILE` to also write a tar file.

### Append a delta layer by digest

```sh
./data-images append -spec ./deltas/1.0.0-r1.yaml -registry ghcr.io/example
```

## Development

```sh
go vet ./...
go test -race ./...
python3 -m py_compile scripts/tree-manifest.py
bash -n scripts/push-data-image
```

## License

See [LICENSE](LICENSE).
