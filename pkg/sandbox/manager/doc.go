// Package manager orchestrates the end-to-end lifecycle of Docker-less local
// MySQL and MariaDB sandboxes.
//
// It coordinates verified engine binary resolution, pre-initialized golden
// datadir templates, Copy-on-Write snapshots, native OS process supervision,
// and hardened SQL dump loading under non-nested per-instance file locks.
// Embedders construct a Manager via New(sandbox.Options{...}) and may plug in
// a custom LoadGate and SelfCmd prefix.
package manager
