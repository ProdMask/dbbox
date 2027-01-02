// Package snapshot implements quiesced Copy-on-Write (CoW) snapshot save,
// restore, verification, and crash-recovery reconciliation for local sandbox
// datadirs.
//
// Platform backends automatically select macOS APFS clonefile, Linux ioctl
// FICLONE, or Windows ReFS FSCTL_DUPLICATE_EXTENTS_TO_FILE, falling back
// transparently to parallel file copying on filesystems without CoW support.
package snapshot
