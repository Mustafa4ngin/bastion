# Bastion

A capability-based access control library for C.

Bastion provides 64-bit capabilities (gen/slot/rights), slot tables with freelist+reindex, ports with rings and carried caps, epochs, hazards, leases, derivation trees, snapshots, multi-pass audits and pressure cycles.

## Features
- Pure C11
- Growable tables with carried capability tracking and parent derivation
- Ports (rings) with epoch and movemask
- Revocation, leasing, hazard tracking
- Full snapshot/restore
- Audit passes and pressure cycles

## Build
make or use .clusterfuzzlite/build.sh for fuzz.

## Fuzz
5 libFuzzer targets in fuzz/.
