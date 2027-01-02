package snapshot

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestCloneErrorsThatMeanCopyInstead(t *testing.T) {
	// ZFS 2.2 answers EAGAIN for a file that is not on the disk yet.
	for _, err := range []error{unix.EAGAIN, unix.EBUSY, unix.ETXTBSY, unix.EOPNOTSUPP, unix.EXDEV, unix.EINVAL} {
		if !isFICloneFallbackErr(err) {
			t.Errorf("clone fails for good with %v", err)
		}
	}
	for _, err := range []error{unix.EAGAIN, unix.EBUSY, unix.EINVAL} {
		if shouldDisableFIClone(err) {
			t.Errorf("%v of one file turns cloning off for all", err)
		}
	}
	// A copy would only hide or repeat these.
	for _, err := range []error{unix.ENOSPC, unix.EDQUOT, unix.EIO} {
		if isFICloneFallbackErr(err) {
			t.Errorf("a copy is tried after %v", err)
		}
	}
	if !isCopyFileRangeFallbackErr(unix.EAGAIN) {
		t.Error("copy_file_range fails for good with EAGAIN")
	}
}
