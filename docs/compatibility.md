# Compatibility Manifest

Each `ergondev/*` repository releases on its own semantic version cadence (`independent_versioning: true`). The root [compatibility.json](../compatibility.json) file records the repository version, exported contract versions, and compatible peer version ranges.

## Schema

[schemas/compatibility-v1.schema.json](../schemas/compatibility-v1.schema.json) (JSON Schema Draft 2020-12) defines the manifest structure:

- `schema_version`: Integer schema version. Must be `1`.
- `repository`: Repository identifier in `owner/name` format.
- `version`: Current semantic version of this repository.
- `independent_versioning`: Boolean indicating whether the repository releases independently of its peers.
- `contracts`: Map of exported contract IDs (for example `layer-builder-v1`, `mountspec-v1`, `catalogue-v1`) to `{ version, schema?, stability }`.
  - `schema` is an optional repository-relative path to the contract JSON Schema.
  - `stability` is one of `stable`, `beta`, `alpha`, `experimental`, or `deprecated`.
- `peers`: Map of peer repository identifiers to `{ version_range, tested_version?, role, required }`.
  - `version_range` uses space-separated semver comparators (for example `>=0.1.0 <1.0.0`), or `*`.
  - `tested_version` records the latest peer semantic version verified against this repository.
  - `role` describes the relationship (for example `consumer`, `provider`, or `orchestrator`).
  - `required` indicates whether this repository requires the peer to build or run.

## Independent Versioning

Repositories do not bump versions in lockstep:

- A patch or minor release in `ergondev/agent-toolset` does not require a matching release in `ergondev/agent-foundry` or `ergondev/ergon`.
- Breaking changes to an exported contract require a new major version (or a new contract ID such as `catalogue-v2`) and a corresponding update to peer `version_range` values.
- Consumers pin against the contract ID and `version_range` rather than assuming equal repository versions.

## How Consumers Look Up Compatible Versions

1. Read `compatibility.json` at the target tag or commit of `ergondev/agent-toolset`.
2. Check the `contracts` map to confirm the required contract ID, semantic version, and `stability`.
3. If the contract includes a `schema` path, validate configuration documents against that JSON Schema.
4. Check the `peers` map for your repository entry and verify that your version falls inside `version_range` (and compare against `tested_version` when present).

## Updating on Release

When preparing a release of `ergondev/agent-toolset`:

1. Update `version` in `compatibility.json` to match the new release tag (without a leading `v`).
2. Update any modified entry in `contracts` (version, schema path, or stability).
3. Update `peers.<repo>.version_range` and `peers.<repo>.tested_version` if compatibility changed or a newer peer release was verified.
4. Run validation before opening the release PR or tagging:

```sh
go test -race ./...
```

`compat_test.go` runs automatically as part of `go test -race ./...` and verifies schema metadata, required fields, semver syntax, contract schema file paths, peer range syntax, and that every `tested_version` satisfies its `version_range`.
