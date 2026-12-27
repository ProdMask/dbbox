// Package loader implements safe streaming SQL dump loading for local MySQL
// and MariaDB sandboxes.
//
// It combines an optional pre-load LoadGate hook with a two-scope stateful SQL
// stream sanitizer that blocks client-escape directives (such as system, \!,
// source, and \.) while preserving DELIMITER-delimited routines, triggers,
// comments, and string literals across plain .sql and gzipped .sql.gz inputs.
package loader
