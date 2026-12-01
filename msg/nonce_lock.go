//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package msg

import (
	"os"
	"syscall"
)

// lockFile takes an exclusive lock that lasts until file is closed or its
// process exits, so a crash cannot leave it held. It also fails if this
// process already has the file open elsewhere.
func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
