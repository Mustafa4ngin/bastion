# Bastion

A lightweight capability-based access control library for C.

## Overview

Bastion provides a capability model for fine-grained access control within C applications. It is designed for systems that need to restrict what code can do with references to resources, such as in sandboxed environments, multi-tenant services, or secure plugin architectures.

Capabilities in Bastion are 64-bit values that combine a generation number, a slot index, and a set of rights. The library manages a growable table of objects and supports common operations such as:

- Creating and deriving capabilities
- Sending and receiving capabilities through ports (message channels)
- Revocation via generation bumping
- Pinning and leasing of live references
- Table growth and compaction with carried capability tracking

The implementation focuses on correctness, auditability, and integration with existing C codebases.

## Features

- Pure C11, no external dependencies
- Portable design with minimal platform requirements
- Explicit move/copy semantics for capability transfer
- Support for namespacing and region-based memory objects
- Snapshot and restore for checkpointing capability state

## Building

```bash
make
```

Or use the provided build script if integrating with fuzzing infrastructure.

The library produces `libbastion.a` and a public header in `include/bastion/bastion.h`.

## Usage

```c
#include <bastion/bastion.h>

bastion_ctx *ctx = bastion_ctx_create();
// ... create objects and capabilities
bastion_ctx_destroy(ctx);
```

See the header for the full API.

## Project Structure

- `include/bastion/bastion.h` — Public API
- `src/` — Core implementation (context, table, ports, capabilities, revocation, etc.)
- `fuzz/` — Optional fuzzing harnesses (for testing)
- `corpus/` — Seed corpus for fuzzing

## License

See LICENSE file if present, or contact the authors.

## Contributing

Contributions are welcome. Please open issues or pull requests for bug fixes, new features, or improvements to documentation and tests.
