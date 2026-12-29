# go.etcd.io/bbolt

| | |
|---|---|
| License | MIT |
| Used in | `internal/audit/store` (the audit log) and `internal/vault/jobstore` (the release authority's jobs on disk, [ADR 0026](../adr/0026-the-job-queue-on-disk.md)). No contract, chain, session, key or policy package imports it |
| Brings with it | `golang.org/x/sys` |
| Version | the one in `go.mod` |

## What it is for

The audit log is append-only and survives a crash (rule R-5 of
[the doctrine](../doctrine/README.md)). The store under it has to give:

1. one writer and many readers on disk, under a file lock the operating system
   enforces, so that a second process cannot damage the log of the first;
2. crash consistency: every event for which `Append` returned success is there
   after a loss of power;
3. an order of events that closing and opening again does not change, so that the
   hash chain of `internal/audit/chain` reads the same;
4. no server and no network: it runs inside the daemon.

bbolt is an embedded key/value store: a B+tree in a memory-mapped file, with
transactions for a single writer, a sequence number for each bucket, which gives
the order of the events, and a lock taken at `Open`. etcd keeps its data in it.

## Alternatives

| Alternative | Why not |
|---|---|
| A file of JSON lines | crash consistency and the lock between processes would be ours to write |
| BadgerDB | a log-structured store for a write rate the log does not have, with background goroutines and more dependencies than the depth cap allows |
| SQLite (mattn/go-sqlite3) | needs cgo, and the programs are built without it (`CGO_ENABLED=0`): a C library would widen what an attested measurement stands for |
| Pebble | as BadgerDB, with a larger set of dependencies |

## What comes with it

`golang.org/x/sys`, the Go project's package of operating-system calls. bbolt
takes its file lock with it (`flock` on Unix, `LockFileEx` on Windows). It has no
network and no cryptography.

## Upgrades

Dependabot asks for a patch or a minor version once a week, and it goes through
the gate like any change. `TestBBoltStore_CrashAndReopen_PreservesAllEvents`
(`internal/audit/store/store_test.go`) is in the gate. A major version is
reviewed as a new dependency.

The log is used through the interface `Store` (`internal/audit/store/store.go`):
another store under it changes that package alone.
