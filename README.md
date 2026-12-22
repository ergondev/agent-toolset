# agent-toolset

`ergondev/agent-toolset` is a generic layered OCI toolset and data-image builder. It provides read-only runtime image-volume mount layers for Agent Foundry pods.

## Overview

- Builds modular OCI layers that bundle CLI tools, runtimes, and static data.
- Mounts toolsets into Agent Foundry pods as read-only image volumes.
- Keeps base runtime images small and decouples tool updates from pod builds.

## Licence

This project uses the [MIT License](LICENSE). Copyright (c) 2026 Ergon.
