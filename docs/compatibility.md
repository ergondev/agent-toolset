# Independent Versioning and Peer Compatibility

Each repository in the `ergondev/*` ecosystem tags and releases versions independently without waiting for a coordinated release wave.

To keep consumers and CI pipelines aligned across repositories, the root [`compatibility.json`](../compatibility.json) manifest follows the canonical `agent-foundry.compatibility.v1` schema defined in `ergondev/agent-foundry` (`schemas/compatibility-v1.schema.json`).

## Manifest Structure

- `schemaVersion`: Always `"agent-foundry.compatibility.v1"`.
- `repository`: Canonical `owner/repo` identifier (`ergondev/agent-toolset`).
- `version`: Current released SemVer version of this repository.
- `nextVersion`: Planned next SemVer release target (strictly greater than `version`).
- `contracts`: Contracts published by this repository, each with `schemaVersion`, `version`, `schemaPath`, and `specPath` (nullable).
- `peers`: Sibling repositories with their `repository`, Cargo/SemVer `versionRange` (comma-separated comparators such as `>=0.1.0, <1.0.0`), and shared `contracts`.

## Consumer Lookup

1. Read `compatibility.json` at the target tag or commit of `ergondev/agent-toolset`.
2. Check `contracts["catalogue-v1"]` or `contracts["compatibility-v1"]` for the contract version and schema path.
3. Verify that your pinned versions of peer repositories (such as `ergondev/agent-foundry` and `ergondev/ergon`) satisfy each peer's `versionRange` using standard Cargo/SemVer comparator rules (`semver::VersionReq`).

## Release Workflow

When preparing a new release of `ergondev/agent-toolset`:

1. Update `version` and `nextVersion` in `compatibility.json`.
2. Update any contract versions or peer `versionRange` entries if a breaking or minimum-version change occurred.
3. Run `go test -race ./...` (which executes `compat_test.go` on every PR and tag) to verify schema compliance, SemVer ordering, contract file paths, and peer comparator syntax.
