//go:build unix

package supervisor

import (
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// surviveBrokenPipe keeps this process alive when nobody reads its stdout any more: the
// caller can be killed just before it gets the report that the server runs. The signal
// is caught and not ignored, because the server would inherit that.
func surviveBrokenPipe() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
}

// closeInheritedFiles closes the descriptors above 2 that a shell or test tool
// left open for its children. Somebody may be waiting for their end or for a
// lock on them, but this process and its server run on. Files that Go opens have
// the close-on-exec flag, so they are not taken for inherited ones.
func closeInheritedFiles() {
	for _, path := range []string{"/proc/self/fd", "/dev/fd"} {
		dir, err := os.Open(path)
		if err != nil {
			continue
		}
		names, _ := dir.Readdirnames(-1)
		_ = dir.Close()
		for _, name := range names {
			fd, err := strconv.Atoi(name)
			if err != nil || fd <= 2 {
				continue
			}
			if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && flags&unix.FD_CLOEXEC == 0 {
				_ = unix.Close(fd)
			}
		}
		return
	}
}
