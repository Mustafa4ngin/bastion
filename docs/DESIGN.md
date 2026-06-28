# Bastion Capability System Design

Core components:
- Slot table with freelist, growth, reindex supporting carried caps and derivation parents.
- Ports as ring buffers with epoch, movemask, carried capabilities.
- Epochs, hazards, leases for safe lifetime management.
- Derivation trees for cascading revocation.
- Snapshots for state capture/restore.
- Multi-pass audits and pressure cycles for maintenance and compaction.

Public API focuses on safe capability operations: create, derive, send/recv via ports, revoke, lease, audit.

All operations are designed to be auditable and support fuzzing for deep bugs.
